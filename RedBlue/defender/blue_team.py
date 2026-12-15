#!/usr/bin/env python3
"""
Dhrubotara blue team — automated detection and response for the PKI lab (CSE487 Track 2).

Runs on the Server VM as a systemd service. Every 2 seconds it reads new lines from the
logs the PKI controls already write, turns them into named detections tied to a test ID,
and responds:

  Source                                         Detections
  /var/log/apache2/error.log (+ upload vhost)    TLS_DOWNGRADE_ATTEMPT, WEAK_CIPHER_ATTEMPT, TLS_SCAN_DETECTED,
                                                 MTLS_NO_CERT, MTLS_UNTRUSTED_CA, MTLS_EXPIRED_CERT,
                                                 MTLS_REVOKED_CERT, MTLS_WRONG_TYPE
  /var/log/dhrubotara-upload.log                 MTLS_WRONG_TYPE (EKU check in PHP), upload accepted
  /var/log/pki-approvals/events.jsonl            SOCIAL_ENGINEERING_SUSPECTED, KEY_EXPORT_REFUSED, CALLBACK_FAILED,
                                                 APPROVAL_BLOCKED, APPROVAL_CODE_REJECTED
  /var/log/dhrubotara-reports/verify.jsonl       FORGED_REPORT_DETECTED, REVOKED_SIGNER_REPORT
  /var/log/pki-audit/issuance.log                AUDIT_CHAIN_BROKEN (hash chain), portal AI_THREAT_BLOCKED / POLICY_ALERT
  ~/pki/*subca/index.txt  (CA databases)         OUT_OF_POLICY_CERT  -> automatic revocation + CRL + OCSP reload
  deployed certificates                          EXPIRY_WARNING

  Responses: per-IP containment with UFW after N distinct attack detections (released after M minutes),
  automatic revocation of out-of-policy certificates, a public "forged report" bulletin of SHA-256
  hashes, officer alerts, and a live JSON state file for the SOC dashboard.

Usage:
  blue_team.py                      # run forever (systemd)
  blue_team.py --once               # one pass (tests)
  blue_team.py --sandbox ...        # no ufw / no systemctl; for testing without VMs
"""
import argparse
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

# ------------------------------------------------------------------ catalogue ---
# type: (severity, test id, requirement, control that stopped it, plain-English sentence)
DETECTIONS = {
    "TLS_DOWNGRADE_ATTEMPT": ("medium", "TC-10", "R5", "TLS 1.2/1.3 only", "tried to connect with an old TLS version; the server refused"),
    "WEAK_CIPHER_ATTEMPT":   ("medium", "TC-17", "R5", "ECDHE+AEAD suites only", "offered only weak cipher suites; the server refused"),
    "TLS_SCAN_DETECTED":     ("medium", "TC-18", "R5", "TLS policy", "ran a TLS configuration scan (many refused handshakes in a short time)"),
    "MTLS_NO_CERT":          ("high",   "TC-06", "R6", "SSLVerifyClient require", "tried to upload with no branch certificate; refused, nothing stored"),
    "MTLS_UNTRUSTED_CA":     ("high",   "TC-02", "R6", "Dhrubotara CA chain only", "presented a certificate from an untrusted CA; refused, nothing stored"),
    "MTLS_EXPIRED_CERT":     ("high",   "TC-07", "R6/R7", "validity check", "presented an EXPIRED branch certificate; refused, nothing stored"),
    "MTLS_REVOKED_CERT":     ("critical", "TC-07", "R6/R7", "CRL check", "presented a REVOKED branch certificate (likely stolen device); refused, nothing stored"),
    "MTLS_WRONG_TYPE":       ("high",   "TC-07", "R4/R6", "EKU clientAuth required", "presented a server certificate as a client certificate; refused, nothing stored"),
    "FORGED_REPORT_DETECTED": ("critical", "TC-11", "R8", "PAdES signature check", "a forged or edited lab report was checked; it failed verification"),
    "REVOKED_SIGNER_REPORT": ("high",   "TC-12", "R7/R8", "CRL check on signer", "a report signed with a revoked pathologist key was checked; flagged"),
    "SOCIAL_ENGINEERING_SUSPECTED": ("critical", "TC-13", "R13", "two-person rule + call-back", "urgent request claiming authority over an unverified channel"),
    "KEY_EXPORT_REFUSED":    ("critical", "TC-13", "R9/R13", "keys never leave the server", "someone asked for private-key / certificate files; refused"),
    "CALLBACK_FAILED":       ("high",   "TC-21", "R13", "directory call-back", "an officer tried to verify a request with a number that is not in the directory"),
    "APPROVAL_BLOCKED":      ("high",   "TC-21", "R13", "two-person rule", "an approval was attempted by the requester or for an unverified request"),
    "APPROVAL_CODE_REJECTED": ("medium", "TC-13", "R13", "one-time approval codes", "an invalid, reused or someone else's approval code was entered"),
    "PORTAL_GUARD_BLOCKED":  ("high",   "TC-13", "R13/X4", "portal approval guard", "the CA portal blocked an urgent or long-validity request without approval"),
    "OUT_OF_POLICY_CERT":    ("critical", "TC-05", "R4/X4", "CA database watcher", "a certificate outside the certificate policy appeared in the CA database"),
    "AUDIT_CHAIN_BROKEN":    ("critical", "TC-22", "X4", "hash-chained audit log", "the issuance audit log hash chain no longer verifies"),
    "EXPIRY_WARNING":        ("low",    "TC-10", "R7", "expiry monitor", "a deployed certificate expires soon"),
}
ATTACK_TYPES = {k for k in DETECTIONS if k not in ("EXPIRY_WARNING", "AUDIT_CHAIN_BROKEN")}
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

MTLS_ERRORS = {  # OpenSSL X509_V_ERR codes as logged by mod_ssl AH02276
    "2": "MTLS_UNTRUSTED_CA", "18": "MTLS_UNTRUSTED_CA", "19": "MTLS_UNTRUSTED_CA", "20": "MTLS_UNTRUSTED_CA",
    "21": "MTLS_UNTRUSTED_CA", "7": "MTLS_UNTRUSTED_CA",
    "10": "MTLS_EXPIRED_CERT", "9": "MTLS_EXPIRED_CERT",
    "23": "MTLS_REVOKED_CERT",
    "26": "MTLS_WRONG_TYPE",
}
RE_APACHE = re.compile(r"^\[(?P<ts>[^\]]+)\] \[(?P<mod>[^\]]+)\] \[pid (?P<pid>\d+)(?::tid \d+)?\](?: \[client (?P<ip>[0-9a-fA-F:.]+?)(?::\d+)?\])? (?P<msg>.*)$")
RE_VERIFY = re.compile(r"AH02276: Certificate Verification: Error \((?P<code>\d+)\): (?P<why>[^\[]+)\[subject: (?P<subj>[^/]+)")
RE_UPLOAD = re.compile(r"\[(?P<kind>REFUSED|ACCEPTED|MTLS-OK)\] ip=(?P<ip>\S+) dn=\"(?P<dn>[^\"]*)\"(?: reason=\"(?P<reason>[^\"]*)\")?")


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or utcnow()).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# --------------------------------------------------------------- log tailing ---
class Tail:
    """Follow a log file across rotation; start at the end unless from_start."""

    def __init__(self, path, from_start=False):
        self.path, self.pos, self.inode = path, None, None
        self.from_start = from_start
        self.primed = False          # True once we have looked at the file (or seen it missing)

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self.primed = True       # anything written later is new
            return []
        if self.inode != st.st_ino or (self.pos is not None and st.st_size < self.pos):
            start_at_end = not self.from_start and not self.primed and self.pos is None
            self.inode = st.st_ino
            self.pos = st.st_size if start_at_end else 0
            self.primed = True
        if st.st_size == self.pos:
            return []
        with open(self.path, "r", errors="replace") as fh:
            fh.seek(self.pos)
            data = fh.read()
            self.pos = fh.tell()
        return [l for l in data.splitlines() if l.strip()]


# ------------------------------------------------------------------- engine ---
class BlueTeam:
    def __init__(self, a):
        self.a = a
        self.sandbox = a.sandbox
        os.makedirs(a.state_dir, exist_ok=True)
        self.det_log = os.path.join(a.state_dir, "detections.jsonl")
        self.state_file = a.state_json
        self.allow = [ipaddress.ip_network(n) for n in a.allowlist]
        fs = a.from_start
        self.apache = [Tail(p, fs) for p in a.apache_logs]
        self.upload = Tail(a.upload_log, fs)
        self.approvals = Tail(a.approval_log, fs)
        self.reports = Tail(a.report_log, fs)
        self.audit = Tail(a.audit_log, fs)
        self.pid_client = {}                       # Apache pid -> last client ip (SSL Library Error lines lack it)
        self.recent = deque(maxlen=300)
        self.last_by_key = {}
        self.counts = defaultdict(int)
        self.by_ip = defaultdict(lambda: deque(maxlen=200))  # ip -> (epoch, type)
        self.handshake_fail = defaultdict(lambda: deque(maxlen=500))
        self.scan_flagged = {}
        self.contained = {}                         # ip -> release epoch
        self.revoked_by_blue = []
        self.forged_hashes = {}
        self.ca_seen = self._load_ca_baseline()
        self.audit_checked_lines = 0
        self.expiry_last = 0
        self.started = time.time()
        self.controls = {}
        self._load_existing()

    # ---------------------------------------------------------------- output
    def emit(self, dtype, src_ip=None, evidence="", response=None, extra=None):
        sev, tc, req, control, sentence = DETECTIONS[dtype]
        # Aggregate bursts (e.g. a TLS scan) into one detection with a repeat counter
        key = (dtype, src_ip)
        last = self.last_by_key.get(key)
        if last is not None and time.time() - last["epoch_last"] < self.a.dedup_seconds and dtype not in (
                "OUT_OF_POLICY_CERT", "FORGED_REPORT_DETECTED", "SOCIAL_ENGINEERING_SUSPECTED", "KEY_EXPORT_REFUSED"):
            last["repeat"] = last.get("repeat", 1) + 1
            last["epoch_last"] = round(time.time(), 3)
            self.counts[dtype] += 1
            with open(self.det_log, "a") as fh:   # every occurrence stays in the evidence log
                fh.write(json.dumps({"id": last["id"], "repeat_of": last["id"], "ts": iso(), "epoch": round(time.time(), 3),
                                     "type": dtype, "severity": sev, "tc": tc, "src_ip": src_ip,
                                     "evidence": evidence[:200], "response": last["response"]}) + "\n")
            if src_ip and dtype in ATTACK_TYPES:
                self.by_ip[src_ip].append((time.time(), dtype))
            return last
        summary = f"{src_ip}: {sentence}" if src_ip else sentence[0].upper() + sentence[1:]
        det = {
            "id": f"D-{self._next_seq():05d}",
            "ts": iso(), "epoch": round(time.time(), 3), "type": dtype, "severity": sev,
            "tc": tc, "requirement": req, "control": control, "src_ip": src_ip,
            "summary": summary, "evidence": evidence[:400], "epoch_last": round(time.time(), 3), "repeat": 1,
            "response": response or ("logged and shown on the SOC dashboard" if sev in ("low", "medium")
                                     else "logged, SOC alerted"),
        }
        if extra:
            det.update(extra)
        self.counts[dtype] += 1
        self.recent.append(det)
        self.last_by_key[key] = det
        with open(self.det_log, "a") as fh:
            fh.write(json.dumps(det) + "\n")
        colour = {"low": "\033[0;37m", "medium": "\033[1;33m", "high": "\033[0;31m", "critical": "\033[1;31m"}[sev]
        print(f"{colour}[{det['ts'][11:19]}] {sev.upper():8} {dtype:28} {tc:6} {det['summary']}\033[0m", flush=True)
        if dtype in ATTACK_TYPES and src_ip:
            self.by_ip[src_ip].append((time.time(), dtype))
            self._maybe_contain(src_ip)
        return det

    def _next_seq(self):
        self.seq = getattr(self, "seq", 0) + 1
        return self.seq

    def _load_existing(self):
        if os.path.exists(self.det_log) and not self.a.reset:
            with open(self.det_log) as fh:
                for line in fh:
                    try:
                        d = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    self.counts[d["type"]] += 1
                    if d.get("repeat_of"):
                        continue
                    self.recent.append(d)
                    self.seq = getattr(self, "seq", 0) + 1
        elif self.a.reset and os.path.exists(self.det_log):
            os.rename(self.det_log, self.det_log + f".{int(time.time())}")

    # ------------------------------------------------------------ containment
    def _allowed(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in n for n in self.allow)

    def _maybe_contain(self, ip):
        if self.a.contain_after <= 0 or ip in self.contained or self._allowed(ip):
            return
        window = time.time() - self.a.contain_window
        kinds = {t for (e, t) in self.by_ip[ip] if e >= window}
        if len(kinds) < self.a.contain_after:
            return
        release = time.time() + self.a.contain_minutes * 60
        self.contained[ip] = release
        cmd = ["ufw", "insert", "1", "deny", "from", ip, "comment", "blue-team auto-contain"]
        result = "simulated (sandbox)" if self.sandbox else self._run(cmd)
        self.emit_response("CONTAINED", ip, f"{len(kinds)} different attack types in {self.a.contain_window}s "
                           f"({', '.join(sorted(kinds))}); UFW deny for {self.a.contain_minutes} min: {result}")

    def _release_expired(self):
        for ip, until in list(self.contained.items()):
            if time.time() >= until:
                result = "simulated (sandbox)" if self.sandbox else self._run(["ufw", "delete", "deny", "from", ip])
                del self.contained[ip]
                self.emit_response("RELEASED", ip, f"containment window over: {result}")

    def emit_response(self, kind, ip, text):
        rec = {"id": f"A-{int(time.time()*1000) % 10**8:08d}", "ts": iso(), "epoch": round(time.time(), 3),
               "type": kind, "severity": "info", "src_ip": ip, "summary": text, "tc": "-", "requirement": "R12",
               "control": "blue-team response", "response": text}
        self.recent.append(rec)
        with open(self.det_log, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        print(f"\033[1;36m[{rec['ts'][11:19]}] RESPONSE {kind:28}        {ip}: {text}\033[0m", flush=True)

    def _run(self, cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            return "ok" if p.returncode == 0 else f"failed: {(p.stderr or p.stdout).strip()[:120]}"
        except Exception as e:  # noqa: BLE001
            return f"failed: {e}"

    # ------------------------------------------------------------- parsers
    def parse_apache(self, line):
        m = RE_APACHE.match(line)
        if not m:
            return
        pid, ip, msg = m["pid"], m["ip"], m["msg"]
        if ip:
            self.pid_client[pid] = ip
        else:
            ip = self.pid_client.get(pid)
        v = RE_VERIFY.search(msg)
        if v:
            dtype = MTLS_ERRORS.get(v["code"], "MTLS_UNTRUSTED_CA")
            self.emit(dtype, ip, f"mod_ssl: error {v['code']} {v['why'].strip()} subject={v['subj'].strip()}",
                      extra={"cert_subject": v["subj"].strip()})
            self._mark_handshake_fail(ip)
            return
        if "SSL Library Error" in msg:
            if "unsupported protocol" in msg or "wrong version number" in msg or "version too low" in msg:
                self.emit("TLS_DOWNGRADE_ATTEMPT", ip, msg.split("SSL Library Error: ")[-1])
            elif "no shared cipher" in msg or "no suitable signature algorithm" in msg:
                self.emit("WEAK_CIPHER_ATTEMPT", ip, msg.split("SSL Library Error: ")[-1])
            elif "peer did not return a certificate" in msg:
                self.emit("MTLS_NO_CERT", ip, msg.split("SSL Library Error: ")[-1])
            self._mark_handshake_fail(ip)

    def _mark_handshake_fail(self, ip):
        if not ip:
            return
        q = self.handshake_fail[ip]
        q.append(time.time())
        recent = [t for t in q if t >= time.time() - 30]
        if len(recent) >= self.a.scan_threshold and time.time() - self.scan_flagged.get(ip, 0) > 120:
            self.scan_flagged[ip] = time.time()
            self.emit("TLS_SCAN_DETECTED", ip, f"{len(recent)} refused TLS handshakes in 30 s")

    def parse_upload(self, line):
        m = RE_UPLOAD.search(line)
        if not m:
            return
        if m["kind"] == "REFUSED":
            self.emit("MTLS_WRONG_TYPE" if "EKU" in (m["reason"] or "") or "Wrong certificate type" in (m["reason"] or "")
                      else "MTLS_UNTRUSTED_CA", m["ip"], line.strip())

    def parse_approval(self, line):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            return
        ev, ip = e.get("event"), e.get("source_ip")
        if ev == "SOCIAL_ENGINEERING_SUSPECTED":
            self.emit("SOCIAL_ENGINEERING_SUSPECTED", ip, f"request {e.get('request')}: " + "; ".join(e.get("indicators", [])),
                      response="nothing executed; request parked until call-back on directory number + second officer; "
                               "both IT officers alerted", extra={"request": e.get("request")})
        elif ev == "KEY_EXPORT_REFUSED":
            self.emit("KEY_EXPORT_REFUSED", ip, f"request {e.get('request')} via {e.get('channel', 'internal')}",
                      response="refused automatically (no export workflow exists); officers alerted")
        elif ev == "CALLBACK_FAILED":
            self.emit("CALLBACK_FAILED", ip, f"{e.get('officer')}: {e.get('why')}")
        elif ev == "APPROVAL_BLOCKED":
            self.emit("APPROVAL_BLOCKED", ip, f"{e.get('approver')}: {e.get('why')}")
        elif ev == "CODE_REJECTED":
            self.emit("APPROVAL_CODE_REJECTED", ip, f"{e.get('requester')} {e.get('action')}: {e.get('why')}")

    def parse_report(self, line):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            return
        v, ip = e.get("verdict"), e.get("source_ip")
        if v in ("TAMPERED", "UNTRUSTED", "WRONG_KEY_TYPE"):
            h = e.get("sha256")
            self.forged_hashes[h] = {"first_seen": iso(), "verdict": v, "file": e.get("file")}
            self._publish_bulletin()
            self.emit("FORGED_REPORT_DETECTED", ip, f"{v}: {e.get('file')} sha256={str(h)[:16]}… {e.get('detail') or ''}",
                      response="hash added to the public forged-report bulletin; employers/doctors told to re-check",
                      extra={"verdict": v, "sha256": h})
        elif v == "REVOKED_SIGNER":
            self.emit("REVOKED_SIGNER_REPORT", ip, f"{e.get('file')} signer={e.get('signer')}",
                      response="flagged amber; lab to re-sign with a new key", extra={"verdict": v})

    def parse_audit(self, line):
        if "EVENT=AI_THREAT_BLOCKED" in line or "EVENT=POLICY_ALERT" in line:
            self.emit("PORTAL_GUARD_BLOCKED", None, line[:300])

    def _publish_bulletin(self):
        if not self.a.bulletin:
            return
        try:
            tmp = self.a.bulletin + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"updated": iso(), "note": "SHA-256 of report files that FAILED verification. "
                           "If your copy matches, it is forged.", "forged": self.forged_hashes}, fh, indent=1)
            os.replace(tmp, self.a.bulletin)
        except OSError:
            pass

    # ------------------------------------------------------- CA database watch
    def _ca_dirs(self):
        return sorted(d for d in glob.glob(os.path.join(self.a.pki, "*subca")) if os.path.isfile(os.path.join(d, "index.txt")))

    def _read_index(self, d):
        rows = []
        try:
            with open(os.path.join(d, "index.txt")) as fh:
                for line in fh:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) >= 6:
                        rows.append(parts)
        except OSError:
            pass
        return rows

    def _load_ca_baseline(self):
        base_file = os.path.join(self.a.state_dir, "ca_baseline.json")
        if os.path.exists(base_file) and not self.a.rebaseline:
            return set(json.load(open(base_file)))
        seen = {f"{os.path.basename(d)}:{r[3]}" for d in self._ca_dirs() for r in self._read_index(d)}
        json.dump(sorted(seen), open(base_file, "w"))
        print(f"[blue] CA baseline recorded: {len(seen)} existing certificates will not be re-audited", flush=True)
        return seen

    def _approved_serials(self):
        """Serials the portal logged as ISSUED (it only issues after its own guard checks)."""
        out = set()
        try:
            with open(self.a.audit_log, errors="replace") as fh:
                for line in fh:
                    m = re.search(r"EVENT=ISSUED serial=([0-9A-Fa-f]+)", line)
                    if m:
                        out.add(m.group(1).upper())
        except OSError:
            pass
        return out

    def check_ca(self):
        approved = None
        for d in self._ca_dirs():
            tier = os.path.basename(d)
            for r in self._read_index(d):
                key = f"{tier}:{r[3]}"
                if key in self.ca_seen:
                    continue
                self.ca_seen.add(key)
                if r[0] != "V":
                    continue
                if approved is None:
                    approved = self._approved_serials()
                problems = self._policy_problems(d, r[3], approved)
                if problems:
                    serial = r[3]
                    response = self._auto_revoke(d, serial) if self.a.auto_revoke else "alert only (auto-revoke off)"
                    self.emit("OUT_OF_POLICY_CERT", None, f"{tier} serial {serial} subject {r[5]}: " + "; ".join(problems),
                              response=response, extra={"serial": serial, "tier": tier, "problems": problems})
        json.dump(sorted(self.ca_seen), open(os.path.join(self.a.state_dir, "ca_baseline.json"), "w"))

    def _policy_problems(self, cadir, serial, approved):
        pem = os.path.join(cadir, "newcerts", f"{serial}.pem")
        if not os.path.exists(pem):
            return []
        txt = subprocess.run(["openssl", "x509", "-in", pem, "-noout", "-text", "-dates", "-ext", "subjectAltName"],
                             capture_output=True, text=True).stdout
        probs = []
        nb = re.search(r"notBefore=(.+)", txt); na = re.search(r"notAfter=(.+)", txt)
        try:
            fmt = "%b %d %H:%M:%S %Y %Z"
            days = (datetime.strptime(" ".join(na.group(1).split()), fmt) -
                    datetime.strptime(" ".join(nb.group(1).split()), fmt)).days
            if days > self.a.max_days:
                probs.append(f"validity {days} days > policy {self.a.max_days}")
        except Exception:  # noqa: BLE001
            pass
        for name in re.findall(r"DNS:([^,\s]+)", txt):
            if not (name.endswith(".test") or name == "localhost"):
                probs.append(f"name '{name}' is outside the reserved .test namespace")
        if "CA:TRUE" in txt:
            probs.append("leaf certificate marked CA:TRUE")
        if "Code Signing" in txt or "Any Extended Key Usage" in txt:
            probs.append("forbidden EKU (codeSigning/anyExtendedKeyUsage)")
        if "TLS Web Server Authentication" in txt and "E-mail Protection" in txt:
            probs.append("mixes server and document-signing EKUs")
        m = re.search(r"Public-Key: \((\d+) bit\)", txt)
        if m and "rsaEncryption" in txt and int(m.group(1)) < 2048:
            probs.append(f"RSA key {m.group(1)} bits < 2048")
        if probs and serial.upper() not in approved:
            probs.append("no portal ISSUED audit entry (issued outside the approved workflow)")
        return probs

    def _auto_revoke(self, cadir, serial):
        cnf = os.path.join(cadir, "openssl.cnf")
        pem = os.path.join(cadir, "newcerts", f"{serial}.pem")
        tier = os.path.basename(cadir).replace("subca", "")
        steps = []
        p = subprocess.run(["openssl", "ca", "-config", cnf, "-revoke", pem, "-crl_reason", "cessationOfOperation"],
                           capture_output=True, text=True)
        steps.append("revoked" if p.returncode == 0 else f"revoke failed: {p.stderr.strip()[-120:]}")
        crl_local = os.path.join(cadir, "crl", f"{tier}subca.crl")
        p = subprocess.run(["openssl", "ca", "-config", cnf, "-gencrl", "-out", crl_local], capture_output=True, text=True)
        if p.returncode == 0:
            steps.append("CRL regenerated")
            try:
                shutil.copy(crl_local, os.path.join(self.a.crl_web, f"{tier}subca.crl"))
                steps.append("CRL published")
            except OSError as e:
                steps.append(f"publish failed: {e}")
        for helper in ("/usr/local/bin/rebuild_combined_crl.sh",):
            if os.access(helper, os.X_OK):
                steps.append("mTLS CRL bundle rebuilt" if self._run([helper]) == "ok" else "bundle rebuild failed")
        if not self.sandbox:
            if os.access("/usr/local/bin/reload_ocsp.sh", os.X_OK):
                self._run(["/usr/local/bin/reload_ocsp.sh", tier]); steps.append(f"OCSP {tier} reloaded")
            self._run(["systemctl", "reload", "apache2"]); steps.append("Apache reloaded")
        if os.access("/usr/local/bin/pki_audit_log.sh", os.X_OK):
            self._run(["/usr/local/bin/pki_audit_log.sh", "BLUE_AUTO_REVOKE", f"serial={serial} tier={tier}"])
        self._restore_ownership(cadir)
        self.revoked_by_blue.append({"serial": serial, "tier": tier, "ts": iso()})
        return "AUTO-REVOKED: " + ", ".join(steps)

    @staticmethod
    def _restore_ownership(cadir):
        """openssl ca rewrites index.txt etc.; keep them owned like the CA directory so the portal can still issue."""
        st = os.stat(cadir)
        for pat in ("index.txt*", "crlnumber*", "serial*", "crl/*"):
            for f in glob.glob(os.path.join(cadir, pat)):
                try:
                    os.chown(f, st.st_uid, st.st_gid)
                    os.chmod(f, 0o664)
                except OSError:
                    pass

    # ----------------------------------------------------------- audit chain
    def check_audit_chain(self):
        try:
            with open(self.a.audit_log, "rb") as fh:
                lines = fh.read().split(b"\n")
        except OSError:
            return
        lines = [l for l in lines if l]
        if len(lines) <= self.audit_checked_lines:
            return
        start = max(1, self.audit_checked_lines)
        for i in range(start, len(lines)):
            m = re.search(rb"PREV=([0-9a-f]{64}|GENESIS)", lines[i])
            if not m:
                continue
            expect = hashlib.sha256(lines[i - 1] + b"\n").hexdigest().encode()
            if m.group(1) != expect:
                self.emit("AUDIT_CHAIN_BROKEN", None, f"line {i + 1}: PREV does not match SHA-256 of line {i}",
                          response="log preserved as evidence; officers alerted")
                break
        self.audit_checked_lines = len(lines)

    # ----------------------------------------------------------------- expiry
    def check_expiry(self):
        if time.time() - self.expiry_last < 3600:
            return
        self.expiry_last = time.time()
        for path in self.a.watch_certs:
            for f in glob.glob(path):
                p = subprocess.run(["openssl", "x509", "-in", f, "-noout", "-enddate", "-subject",
                                    "-checkend", str(self.a.expiry_days * 86400)], capture_output=True, text=True)
                if p.returncode == 1 and "notAfter" in p.stdout:
                    end = re.search(r"notAfter=(.+)", p.stdout).group(1)
                    self.emit("EXPIRY_WARNING", None, f"{os.path.basename(f)} expires {end}",
                              response=f"IT officers warned {self.a.expiry_days} days ahead")

    # ------------------------------------------------------- control health
    def check_controls(self):
        def port(p):
            import socket
            s = socket.socket(); s.settimeout(0.3)
            try:
                s.connect(("127.0.0.1", p)); return True
            except OSError:
                return False
            finally:
                s.close()
        h = {"https_443": port(443), "ocsp_8888": port(8888), "ocsp_8889": port(8889), "tsa_8318": port(8318)}
        crl = os.path.join(self.a.crl_web, "rootca.crl")
        if os.path.exists(crl):
            out = subprocess.run(["openssl", "crl", "-in", crl, "-noout", "-nextupdate"], capture_output=True, text=True).stdout
            h["root_crl_next_update"] = out.strip().split("=", 1)[-1]
        h["root_key_on_server"] = os.path.exists(os.path.join(self.a.pki, "rootca", "private", "rootca.key"))
        try:
            h["uploads_stored"] = len(os.listdir(self.a.upload_dir))
        except OSError:
            h["uploads_stored"] = None
        self.controls = h

    # ------------------------------------------------------------------ state
    def write_state(self):
        by_sev = defaultdict(int)
        for d in self.recent:
            by_sev[d.get("severity", "info")] += 1
        attackers = defaultdict(lambda: {"detections": 0, "types": set(), "first": None, "last": None})
        for d in self.recent:
            ip = d.get("src_ip")
            if ip and d.get("type") in ATTACK_TYPES:
                a = attackers[ip]; a["detections"] += 1; a["types"].add(d["type"])
                a["first"] = a["first"] or d["ts"]; a["last"] = d["ts"]
        state = {
            "generated": iso(), "uptime_s": int(time.time() - self.started), "sandbox": self.sandbox,
            "totals": dict(self.counts), "by_severity": dict(by_sev),
            "attackers": {ip: {**v, "types": sorted(v["types"]), "contained": ip in self.contained}
                          for ip, v in attackers.items()},
            "contained": {ip: iso(datetime.fromtimestamp(t, timezone.utc)) for ip, t in self.contained.items()},
            "auto_revoked": self.revoked_by_blue[-20:], "forged_reports": len(self.forged_hashes),
            "controls": self.controls, "recent": list(self.recent)[-120:], "catalogue": {
                k: {"severity": v[0], "tc": v[1], "req": v[2], "control": v[3]} for k, v in DETECTIONS.items()},
        }
        if not self.state_file:
            return
        try:
            tmp = self.state_file + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(state, fh)
            os.replace(tmp, self.state_file)
        except OSError as e:
            print(f"[blue] cannot write state: {e}", file=sys.stderr)

    # ------------------------------------------------------------------- loop
    def tick(self):
        for t in self.apache:
            for l in t.lines():
                self.parse_apache(l)
        for l in self.upload.lines():
            self.parse_upload(l)
        for l in self.approvals.lines():
            self.parse_approval(l)
        for l in self.reports.lines():
            self.parse_report(l)
        for l in self.audit.lines():
            self.parse_audit(l)
        self.check_ca()
        self.check_audit_chain()
        self.check_expiry()
        self.check_controls()
        self._release_expired()
        self.write_state()

    def run(self):
        print(f"[blue] Dhrubotara blue team watching {len(self.apache)} Apache logs, upload, approvals, reports, "
              f"audit log and {len(self._ca_dirs())} CA databases. Containment after {self.a.contain_after} attack "
              f"types per IP{' (SIMULATED)' if self.sandbox else ''}.", flush=True)
        # prime tails so we start at end-of-file
        for t in self.apache + [self.upload, self.approvals, self.reports, self.audit]:
            t.lines() if not self.a.from_start else None
        while True:
            self.tick()
            if self.a.once:
                break
            time.sleep(self.a.interval)


def main():
    home = os.environ.get("PKI_HOME", os.path.expanduser("~"))
    ap = argparse.ArgumentParser(description="Dhrubotara automated blue team")
    ap.add_argument("--pki", default=os.path.join(home, "pki"))
    ap.add_argument("--apache-logs", nargs="+", default=["/var/log/apache2/error.log", "/var/log/apache2/upload-ssl-error.log"])
    ap.add_argument("--upload-log", default="/var/log/dhrubotara-upload.log")
    ap.add_argument("--upload-dir", default="/var/www/upload/received")
    ap.add_argument("--approval-log", default="/var/log/pki-approvals/events.jsonl")
    ap.add_argument("--report-log", default="/var/log/dhrubotara-reports/verify.jsonl")
    ap.add_argument("--audit-log", default="/var/log/pki-audit/issuance.log")
    ap.add_argument("--crl-web", default="/var/www/html/crl")
    ap.add_argument("--state-dir", default="/var/log/dhrubotara-blue")
    ap.add_argument("--state-json", default="/var/www/html/soc/state.json")
    ap.add_argument("--bulletin", default="/var/www/doctor/forged-reports.json")
    ap.add_argument("--watch-certs", nargs="*", default=["/etc/ssl/certs/wildcard-*-chain.pem", "/etc/ssl/certs/*.dhrubotara.test-chain.pem"])
    ap.add_argument("--allowlist", nargs="*", default=["127.0.0.0/8", "::1/128"],
                    help="networks never contained (add the Server VM and the host here)")
    ap.add_argument("--contain-after", type=int, default=12,
                    help="distinct attack types per IP before UFW containment (0 = never). 12 lets the full campaign "
                         "finish first, then the attacker is cut off; use 4 to show early containment")
    ap.add_argument("--contain-window", type=int, default=600)
    ap.add_argument("--contain-minutes", type=int, default=15)
    ap.add_argument("--scan-threshold", type=int, default=12)
    ap.add_argument("--max-days", type=int, default=398)
    ap.add_argument("--expiry-days", type=int, default=14)
    ap.add_argument("--no-auto-revoke", dest="auto_revoke", action="store_false")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--dedup-seconds", type=float, default=20.0, help="merge repeats of the same detection from the same IP")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--from-start", action="store_true", help="read logs from the beginning (tests)")
    ap.add_argument("--rebaseline", action="store_true", help="accept everything now in the CA databases as known")
    ap.add_argument("--reset", action="store_true", help="archive old detections before starting (fresh demo)")
    ap.add_argument("--sandbox", action="store_true", help="simulate ufw/systemctl (testing without VMs)")
    a = ap.parse_args()
    BlueTeam(a).run()


if __name__ == "__main__":
    main()
