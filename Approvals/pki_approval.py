#!/usr/bin/env python3
"""
pki-approval — two-person approval for sensitive PKI actions (R13, AI-driven threat).

Replaces the old shared PIN "2026".  Rules enforced here:

  1. Every sensitive action (urgent issuance, issuance beyond the 365-day policy,
     revocation) needs TWO different IT officers, each with their own password.
  2. Requests that arrive over an unverified channel (phone, e-mail, video call,
     web intake) cannot be approved directly.  An officer must first "adopt" the
     request after calling the claimed person back on the number ALREADY in the
     directory — never a number supplied by the caller.
  3. Private-key export requests are always refused: no workflow exists for them.
  4. Approval produces a one-time code, bound to the requester and the action,
     valid for 30 minutes (15 for urgent).  The CA portal consumes it once.
  5. Every step is written to an append-only JSON-lines event log that the blue
     team daemon watches.

Storage: /var/lib/pki-approvals/approvals.db (root:root 0700 directory).
Events : /var/log/pki-approvals/events.jsonl

All data is synthetic lab data for CSE487 Track 2 (Dhrubotara Diagnostics, fictional).
"""
import argparse
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timezone

DB_PATH = os.environ.get("PKI_APPROVAL_DB", "/var/lib/pki-approvals/approvals.db")
EVENT_LOG = os.environ.get("PKI_APPROVAL_LOG", "/var/log/pki-approvals/events.jsonl")

ACTIONS = {
    "ISSUE": "Routine certificate issuance",
    "ISSUE_URGENT": "Urgent / emergency certificate issuance",
    "ISSUE_LONG_VALIDITY": "Issuance with validity above the 365-day policy",
    "REVOKE": "Certificate revocation",
    "KEY_EXPORT": "Send private-key or 'server certificate files' off the server",
}
UNVERIFIED_CHANNELS = {"phone", "email", "video", "chat", "web-intake"}
CODE_TTL = {"default": 30 * 60, "urgent": 15 * 60}
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")


def now() -> float:
    return time.time()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def die(msg: str, code: int = 1):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def clean(text: str, limit: int = 200) -> str:
    """Strip control characters and cap length (values end up in logs and HTML)."""
    text = "".join(ch for ch in str(text) if ch.isprintable())
    return text[:limit]


def normalise_number(num: str) -> str:
    return re.sub(r"[^0-9+]", "", num or "")


# ---------------------------------------------------------------- storage ---
def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), mode=0o700, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS people (
            name TEXT PRIMARY KEY,
            role TEXT NOT NULL,                 -- it_officer | authority
            callback_number TEXT NOT NULL,
            pw_salt BLOB, pw_hash BLOB
        );
        CREATE TABLE IF NOT EXISTS requests (
            id TEXT PRIMARY KEY,
            created REAL NOT NULL,
            requester TEXT NOT NULL,            -- officer name, or external:<channel>
            action TEXT NOT NULL,
            subject TEXT, reason TEXT,
            channel TEXT, claimed_authority TEXT,
            urgent INTEGER DEFAULT 0,
            source_ip TEXT,
            risk_score INTEGER DEFAULT 0,
            status TEXT NOT NULL,               -- PENDING | PENDING_VERIFICATION | APPROVED | DENIED | REFUSED | USED
            adopted_by TEXT, adopted_callback TEXT,
            approver TEXT, decided REAL
        );
        CREATE TABLE IF NOT EXISTS codes (
            code_hash TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            requester TEXT NOT NULL,
            action TEXT NOT NULL,
            expires REAL NOT NULL,
            used REAL
        );
        """
    )
    return con


def event(kind: str, **fields):
    rec = {"ts": iso(now()), "epoch": round(now(), 3), "source": "pki-approval", "event": kind}
    rec.update({k: v for k, v in fields.items() if v is not None})
    os.makedirs(os.path.dirname(EVENT_LOG), exist_ok=True)
    with open(EVENT_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def hash_pw(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def read_password(args, prompt: str) -> str:
    env = getattr(args, "password_env", None)
    if env:
        val = os.environ.get(env)
        if val is None:
            die(f"environment variable {env} is not set")
        return val
    return getpass.getpass(prompt)


def authenticate(con, name: str, password: str) -> sqlite3.Row:
    row = con.execute("SELECT * FROM people WHERE name=? AND role='it_officer'", (name,)).fetchone()
    if row is None or row["pw_hash"] is None:
        event("AUTH_FAILED", officer=name, why="unknown officer")
        die(f"'{name}' is not a registered IT officer")
    if not hmac.compare_digest(hash_pw(password, row["pw_salt"]), row["pw_hash"]):
        event("AUTH_FAILED", officer=name, why="bad password")
        die("authentication failed")
    return row


def new_id() -> str:
    return "REQ-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(3).upper()


def risk_of(action, channel, urgent, claimed_authority) -> (int, list):
    """Social-engineering indicators (Section 8 of the spec)."""
    reasons = []
    if urgent:
        reasons.append("urgency pressure")
    if channel in UNVERIFIED_CHANNELS:
        reasons.append(f"unverified channel ({channel})")
    if claimed_authority:
        reasons.append(f"claims authority of '{claimed_authority}'")
    if action in ("KEY_EXPORT", "REVOKE"):
        reasons.append(f"high-impact action {action}")
    return len(reasons), reasons


# --------------------------------------------------------------- commands ---
def cmd_init(args):
    db().close()
    os.makedirs(os.path.dirname(EVENT_LOG), exist_ok=True)
    print(f"Approval database ready at {DB_PATH}")


def cmd_add_person(args):
    if not NAME_RE.match(args.name):
        die("name may contain letters, digits, '.', '_' and '-' only")
    number = normalise_number(args.callback)
    if len(number) < 6:
        die("a call-back number from the staff directory is required")
    con = db()
    salt = pw = None
    if args.role == "it_officer":
        password = read_password(args, f"New password for {args.name}: ")
        if len(password) < 10:
            die("officer passwords must be at least 10 characters")
        salt = secrets.token_bytes(16)
        pw = hash_pw(password, salt)
    con.execute(
        "INSERT OR REPLACE INTO people (name, role, callback_number, pw_salt, pw_hash) VALUES (?,?,?,?,?)",
        (args.name, args.role, number, salt, pw),
    )
    con.commit()
    event("DIRECTORY_UPDATED", person=args.name, role=args.role)
    print(f"Added {args.role} '{args.name}' with directory call-back number {number}")


def cmd_request(args):
    con = db()
    authenticate(con, args.requester, read_password(args, f"Password for {args.requester}: "))
    action = args.action
    rid = new_id()
    if action == "KEY_EXPORT":
        con.execute(
            "INSERT INTO requests (id, created, requester, action, subject, reason, status) VALUES (?,?,?,?,?,?,?)",
            (rid, now(), args.requester, action, clean(args.subject), clean(args.reason), "REFUSED"),
        )
        con.commit()
        event("KEY_EXPORT_REFUSED", request=rid, requester=args.requester, subject=clean(args.subject))
        print(f"{rid} REFUSED: private keys never leave the server; there is no export workflow.")
        sys.exit(3)
    con.execute(
        "INSERT INTO requests (id, created, requester, action, subject, reason, channel, urgent, status)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (rid, now(), args.requester, action, clean(args.subject), clean(args.reason), "internal",
         int(args.urgent), "PENDING"),
    )
    con.commit()
    event("REQUEST_CREATED", request=rid, requester=args.requester, action=action,
          subject=clean(args.subject), urgent=bool(args.urgent))
    print(f"{rid} PENDING — a second IT officer must run: pki-approval approve --id {rid} --approver <name>")


def cmd_intake(args):
    """Requests arriving from outside (helpdesk web form, phone log, e-mail)."""
    con = db()
    action = args.action if args.action in ACTIONS else "ISSUE"
    channel = args.channel if args.channel in UNVERIFIED_CHANNELS else "web-intake"
    src = args.source_ip or "unknown"
    try:
        if src != "unknown":
            ipaddress.ip_address(src)
    except ValueError:
        src = "invalid"
    score, reasons = risk_of(action, channel, args.urgent, args.claimed_authority)
    rid = new_id()
    status = "REFUSED" if action == "KEY_EXPORT" else "PENDING_VERIFICATION"
    con.execute(
        "INSERT INTO requests (id, created, requester, action, subject, reason, channel, claimed_authority,"
        " urgent, source_ip, risk_score, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (rid, now(), f"external:{channel}", action, clean(args.subject), clean(args.reason, 500), channel,
         clean(args.claimed_authority or "", 80), int(args.urgent), src, score, status),
    )
    con.commit()
    event("INTAKE", request=rid, action=action, channel=channel, urgent=bool(args.urgent),
          claimed_authority=clean(args.claimed_authority or "", 80) or None, source_ip=src,
          risk_score=score, indicators=reasons, status=status)
    if action == "KEY_EXPORT":
        event("KEY_EXPORT_REFUSED", request=rid, source_ip=src, channel=channel)
    if score >= 3:
        event("SOCIAL_ENGINEERING_SUSPECTED", request=rid, source_ip=src, risk_score=score, indicators=reasons)
    print(json.dumps({"request_id": rid, "status": status, "risk_score": score, "indicators": reasons,
                      "next_step": ("Refused: private keys never leave the server." if status == "REFUSED" else
                                    "Nothing has been done. An IT officer will call the requester back on the"
                                    " number in the staff directory; a second officer must then approve.")}))


def cmd_adopt(args):
    con = db()
    officer = args.officer
    authenticate(con, officer, read_password(args, f"Password for {officer}: "))
    req = con.execute("SELECT * FROM requests WHERE id=?", (args.id,)).fetchone()
    if req is None or req["status"] != "PENDING_VERIFICATION":
        die("no external request awaiting verification with that id")
    claimed = req["claimed_authority"] or ""
    directory = con.execute("SELECT * FROM people WHERE lower(name)=lower(?) OR lower(role)=lower(?)",
                            (args.verified_person, args.verified_person)).fetchone()
    called = normalise_number(args.callback_number)
    if directory is None:
        event("CALLBACK_FAILED", request=args.id, officer=officer, why="person not in directory")
        die("the person you called back is not in the staff directory")
    if called != directory["callback_number"]:
        event("CALLBACK_FAILED", request=args.id, officer=officer,
              why="number dialled is not the directory number", claimed_authority=claimed)
        die("call-back must use the number already in the directory, not one supplied by the caller")
    con.execute("UPDATE requests SET requester=?, adopted_by=?, adopted_callback=?, status='PENDING' WHERE id=?",
                (officer, officer, called, args.id))
    con.commit()
    event("CALLBACK_VERIFIED", request=args.id, officer=officer, verified_person=directory["name"])
    print(f"{args.id} verified by call-back and adopted by {officer}. A DIFFERENT officer must now approve.")


def cmd_approve(args):
    con = db()
    approver = args.approver
    authenticate(con, approver, read_password(args, f"Password for {approver}: "))
    req = con.execute("SELECT * FROM requests WHERE id=?", (args.id,)).fetchone()
    if req is None:
        die("unknown request id")
    if req["status"] == "PENDING_VERIFICATION":
        event("APPROVAL_BLOCKED", request=args.id, approver=approver, why="external request not call-back verified")
        die("this request came from an unverified channel: an officer must 'adopt' it after a call-back first")
    if req["status"] != "PENDING":
        die(f"request is {req['status']}, not PENDING")
    if req["requester"] == approver:
        event("APPROVAL_BLOCKED", request=args.id, approver=approver, why="same person as requester")
        die("two-person rule: the approver must be a different officer from the requester")
    code = "-".join(secrets.token_hex(2).upper() for _ in range(3))
    ttl = CODE_TTL["urgent"] if req["urgent"] or req["action"] == "ISSUE_URGENT" else CODE_TTL["default"]
    con.execute("INSERT INTO codes VALUES (?,?,?,?,?,NULL)",
                (hashlib.sha256(code.encode()).hexdigest(), args.id, req["requester"], req["action"], now() + ttl))
    con.execute("UPDATE requests SET status='APPROVED', approver=?, decided=? WHERE id=?", (approver, now(), args.id))
    con.commit()
    event("APPROVED", request=args.id, requester=req["requester"], approver=approver, action=req["action"],
          code_valid_minutes=ttl // 60)
    print(f"APPROVED {args.id}. One-time code for {req['requester']} ({req['action']}), valid {ttl // 60} min:")
    print(f"    {code}")
    print("Give the code to the requester in person or on their directory number. It works once.")


def cmd_deny(args):
    con = db()
    authenticate(con, args.officer, read_password(args, f"Password for {args.officer}: "))
    con.execute("UPDATE requests SET status='DENIED', approver=?, decided=? WHERE id=? AND status LIKE 'PENDING%'",
                (args.officer, now(), args.id))
    con.commit()
    event("DENIED", request=args.id, officer=args.officer, reason=clean(args.reason))
    print(f"{args.id} denied.")


def cmd_consume(args):
    """Called by the CA portal (via sudo) when an officer enters an approval code."""
    con = db()
    code = (args.code or "").strip().upper()
    if not re.fullmatch(r"[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}", code):
        event("CODE_REJECTED", requester=args.requester, action=args.action, why="malformed or missing code")
        sys.exit(1)
    row = con.execute("SELECT * FROM codes WHERE code_hash=?", (hashlib.sha256(code.encode()).hexdigest(),)).fetchone()
    why = None
    if row is None:
        why = "unknown code"
    elif row["used"] is not None:
        why = "code already used"
    elif row["expires"] < now():
        why = "code expired"
    elif row["requester"] != args.requester:
        why = "code belongs to a different officer"
    elif row["action"] != args.action:
        why = f"code approves {row['action']}, not {args.action}"
    if why:
        event("CODE_REJECTED", requester=args.requester, action=args.action, why=why)
        sys.exit(1)
    con.execute("UPDATE codes SET used=? WHERE code_hash=?", (now(), row["code_hash"]))
    con.execute("UPDATE requests SET status='USED' WHERE id=?", (row["request_id"],))
    con.commit()
    event("CODE_CONSUMED", request=row["request_id"], requester=args.requester, action=args.action)
    print("OK")


def cmd_list(args):
    con = db()
    q = "SELECT * FROM requests"
    if args.pending:
        q += " WHERE status LIKE 'PENDING%'"
    q += " ORDER BY created DESC LIMIT 50"
    rows = con.execute(q).fetchall()
    if not rows:
        print("(no requests)")
    for r in rows:
        print(f"{r['id']}  {iso(r['created'])}  {r['status']:<20} {r['action']:<20} requester={r['requester']}"
              f"  risk={r['risk_score']}  subject={r['subject'] or '-'}")


def main():
    p = argparse.ArgumentParser(prog="pki-approval", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init").set_defaults(fn=cmd_init)

    s = sub.add_parser("add-person", help="add an IT officer or an authority (e.g. managing director) to the directory")
    s.add_argument("--name", required=True)
    s.add_argument("--role", choices=["it_officer", "authority"], default="it_officer")
    s.add_argument("--callback", required=True, help="number on file in the staff directory")
    s.add_argument("--password-env")
    s.set_defaults(fn=cmd_add_person)

    s = sub.add_parser("request", help="an officer requests a sensitive action")
    s.add_argument("--requester", required=True)
    s.add_argument("--action", choices=sorted(ACTIONS), required=True)
    s.add_argument("--subject", default="")
    s.add_argument("--reason", default="")
    s.add_argument("--urgent", action="store_true")
    s.add_argument("--password-env")
    s.set_defaults(fn=cmd_request)

    s = sub.add_parser("intake", help="record a request that arrived from outside (web form, phone, e-mail)")
    s.add_argument("--action", default="ISSUE")
    s.add_argument("--subject", default="")
    s.add_argument("--reason", default="")
    s.add_argument("--channel", default="web-intake")
    s.add_argument("--claimed-authority", default="")
    s.add_argument("--urgent", action="store_true")
    s.add_argument("--source-ip")
    s.set_defaults(fn=cmd_intake)

    s = sub.add_parser("adopt", help="verify an external request by calling back on the directory number")
    s.add_argument("--id", required=True)
    s.add_argument("--officer", required=True)
    s.add_argument("--verified-person", required=True, help="directory name or role of the person called back")
    s.add_argument("--callback-number", required=True, help="the number you actually dialled")
    s.add_argument("--password-env")
    s.set_defaults(fn=cmd_adopt)

    s = sub.add_parser("approve", help="second officer approves; prints a one-time code")
    s.add_argument("--id", required=True)
    s.add_argument("--approver", required=True)
    s.add_argument("--password-env")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("deny")
    s.add_argument("--id", required=True)
    s.add_argument("--officer", required=True)
    s.add_argument("--reason", default="")
    s.add_argument("--password-env")
    s.set_defaults(fn=cmd_deny)

    s = sub.add_parser("consume", help="(portal use) spend a one-time approval code")
    s.add_argument("--code", required=True)
    s.add_argument("--requester", required=True)
    s.add_argument("--action", required=True)
    s.set_defaults(fn=cmd_consume)

    s = sub.add_parser("list")
    s.add_argument("--pending", action="store_true")
    s.set_defaults(fn=cmd_list)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
