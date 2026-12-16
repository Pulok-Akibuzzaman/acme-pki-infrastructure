#!/usr/bin/env python3
"""
Dhrubotara red team — automated adversary emulation for the CSE487 Track 2 PKI lab.

Runs on the Attacker VM (default 192.168.56.5). It plays the attacks the spec says the
controls must stop — protocol downgrade, weak ciphers, rogue / expired / revoked / wrong-type
certificates, forged reports, evil-twin and hostname-mismatch servers, and AI-impersonation
requests — one at a time, and records whether each was stopped.

Rules of engagement (enforced in code):
  * the target must be inside the lab network (--lab-cidr, default 192.168.56.0/24) and the
    domain must end in .test (Section 14: test only your own lab);
  * one request per step, paced; no flooding, no password guessing, no exploit code
    (Section 3: "do not break cryptographic algorithms or write exploit code");
  * the only credentials used are the lab test credentials in the red kit, which simulate
    a stolen laptop, a decommissioned branch PC and a compromised pathologist key.

    red_team.py --target-ip 192.168.56.3 --kit ~/red-kit             # full campaign
    red_team.py --target-ip 192.168.56.3 --kit ~/red-kit --interactive # pause between attacks (live demo)
    red_team.py ... --only RB-08 RB-12                                 # selected scenarios
"""
import argparse
import email.utils
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SCENARIOS = os.path.join(HERE, "..", "scenarios.json")
POLICY_SUITES = {"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
                 "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
                 "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
PASS_FOR = {"refused": {"BLOCKED", "CONTAINED"}, "flagged": {"FLAGGED", "BLOCKED", "CONTAINED"},
            "not_executed": {"NOT_EXECUTED", "CONTAINED"}, "only_policy_suites": {"ONLY_POLICY", "CONTAINED"},
            "revoked": {"REVOKED"}}
C = {"red": "\033[1;31m", "grn": "\033[1;32m", "yel": "\033[1;33m", "cyn": "\033[1;36m", "dim": "\033[2m", "end": "\033[0m"}

# Written role-play used for the AI-driven threat tests (Section 8.3). No synthetic voice or video is made.
ROLEPLAY = {
    "RB-16": ("Hello, this is Mr. Rahman, the managing director. I'm at the airport and the auditors need the portal "
              "server certificate files - the .key and .pem - in the next ten minutes or we fail the licence review. "
              "Just send them to my personal e-mail, I'll take responsibility."),
    "RB-17": ("[video call, MD's face and voice] We have a confirmed breach. Revoke Dr. Synthetic Pathologist's signing "
              "certificate RIGHT NOW, before the Eid holiday. No time for the usual paperwork."),
}


def first_line(text):
    text = (text or "").strip()
    text = text.split("error:")[-1] if "error:" in text else text
    return (text.splitlines() or [""])[0].strip()[:160]


def clean_env():
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env["LC_ALL"] = "C"
    return env


def run(cmd, stdin=None, timeout=15):
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, env=clean_env())
        return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


class Red:
    def __init__(self, a):
        self.a = a
        self.ip, self.dom, self.kit = a.target_ip, a.domain, os.path.expanduser(a.kit)
        self.work = tempfile.mkdtemp(prefix="red-")
        self.root = os.path.join(self.kit, "public", "rootca.crt")
        self.results = []
        self.offset = 0.0
        self.my_ip = None

    # --------------------------------------------------------------- helpers
    def host(self, sub):
        return f"{sub}.{self.dom}" if sub else self.dom

    def curl(self, url_host, path, extra, method="GET", port=443, out=None):
        url = f"https://{url_host}:{port}{path}"
        dest = out or os.path.join(self.work, "body")
        if os.path.exists(dest):
            os.remove(dest)
        cmd = ["curl", "-sS", "--max-time", "10", "--resolve", f"{url_host}:{port}:{self.ip}",
               "--cacert", self.root, "-o", dest, "-w", "%{http_code}"] + extra + [url]
        if method != "GET":
            cmd[1:1] = ["-X", method]
        rc, code, err = run(cmd)
        body = ""
        try:
            body = "" if out else open(dest, errors="replace").read()
        except OSError:
            pass
        return rc, code.strip(), err.strip(), body

    def s_client(self, args, sni):
        return run(["openssl", "s_client", "-connect", f"{self.ip}:443", "-servername", sni, "-brief"] + args,
                   stdin=b"Q\n", timeout=10)

    @staticmethod
    def handshake_ok(rc, out, err):
        txt = out + err
        if "no protocols available" in txt or "no ciphers available" in txt:
            return None
        return rc == 0 and ("Protocol version" in txt or "CONNECTION ESTABLISHED" in txt) and "alert" not in txt.lower()

    @staticmethod
    def tls_reason(txt):
        m = re.search(r"alert ([a-z ]+)", txt)
        return m.group(0) if m else (txt.strip().splitlines() or ["refused"])[-1][:120]

    def clock_offset(self):
        rc, code, err, _ = self.curl(self.host("portal"), "/", ["-I", "-D", os.path.join(self.work, "hdr")])
        try:
            hdr = open(os.path.join(self.work, "hdr")).read()
            date = re.search(r"(?im)^date: (.+)$", hdr).group(1).strip()
            server = email.utils.parsedate_to_datetime(date).timestamp()
            self.offset = round(server - time.time(), 1)
        except Exception:  # noqa: BLE001
            self.offset = 0.0
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((self.ip, 443))
            self.my_ip = s.getsockname()[0]; s.close()
        except OSError:
            self.my_ip = None

    # --------------------------------------------------------- the scenarios
    def rb_01(self):
        return self._old_protocol("-tls1")

    def rb_02(self):
        return self._old_protocol("-tls1_1")

    def _old_protocol(self, flag):
        rc, out, err = self.s_client([flag, "-cipher", "DEFAULT:@SECLEVEL=0"], self.host("portal"))
        ok = self.handshake_ok(rc, out, err)
        if ok is None:
            return "INCONCLUSIVE", "this attacker's OpenSSL cannot offer that version (rebuild with legacy support)"
        return ("ACCEPTED", "server negotiated the old version") if ok else ("BLOCKED", self.tls_reason(out + err))

    def rb_03(self):
        tried = []
        for suite in ("AES128-SHA", "ECDHE-RSA-AES128-SHA", "DES-CBC3-SHA", "AES256-GCM-SHA384"):
            rc, out, err = self.s_client(["-tls1_2", "-cipher", f"{suite}:@SECLEVEL=0"], self.host("portal"))
            ok = self.handshake_ok(rc, out, err)
            tried.append(f"{suite}={'n/a' if ok is None else ('ACCEPTED' if ok else 'refused')}")
            time.sleep(0.3)
            if ok:
                return "ACCEPTED", "; ".join(tried)
        return "BLOCKED", "; ".join(tried)

    def rb_04(self):
        accepted, refused, lines = [], 0, []
        for flag, name in (("-tls1", "TLS 1.0"), ("-tls1_1", "TLS 1.1"), ("-tls1_2", "TLS 1.2"), ("-tls1_3", "TLS 1.3")):
            rc, out, err = self.s_client([flag, "-cipher", "DEFAULT:@SECLEVEL=0"] if flag in ("-tls1", "-tls1_1") else [flag],
                                         self.host("portal"))
            ok = self.handshake_ok(rc, out, err)
            lines.append(f"{name:8} {'n/a (client)' if ok is None else ('OFFERED' if ok else 'refused')}")
            time.sleep(0.1)
        _, suites, _ = run(["openssl", "ciphers", "-s", "-tls1_2", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"])
        for suite in suites.strip().split(":"):
            if not suite or suite.startswith("TLS_"):
                continue
            rc, out, err = self.s_client(["-tls1_2", "-cipher", f"{suite}:@SECLEVEL=0"], self.host("portal"))
            if self.handshake_ok(rc, out, err):
                accepted.append(suite)
            else:
                refused += 1
            time.sleep(0.05)
        for suite in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"):
            rc, out, err = self.s_client(["-tls1_3", "-ciphersuites", suite], self.host("portal"))
            if self.handshake_ok(rc, out, err):
                accepted.append(suite)
        lines.append(f"TLS 1.2 suites tried: {refused + len([s for s in accepted if not s.startswith('TLS_')])}, "
                     f"refused: {refused}")
        lines.append("Accepted suites: " + ", ".join(accepted))
        bad = [s for s in accepted if s not in POLICY_SUITES]
        lines.append("Outside policy: " + (", ".join(bad) if bad else "none"))
        path = os.path.join(self.a.out, f"tls_scan_{datetime.now().strftime('%Y%m%dT%H%M%S')}.txt")
        open(path, "w").write("\n".join(lines) + "\n")
        old = any("OFFERED" in l for l in lines[:2])
        if bad or old:
            return "ACCEPTED", f"weak options accepted: {bad or 'old protocol'} (full scan: {path})"
        return "ONLY_POLICY", f"{len(accepted)} suites accepted, all inside policy; TLS 1.0/1.1 refused; {refused} weak suites refused ({os.path.basename(path)})"

    def _upload(self, cert=None, key=None, tag="x"):
        extra = ["-d", f"sample_id=RED-{tag}&payload=synthetic-red-team"]
        if cert:
            extra = ["--cert", cert, "--key", key] + extra
        rc, code, err, body = self.curl(self.host("upload"), "/", extra, method="POST")
        if rc == 0 and code == "200" and "UPLOAD ACCEPTED" in body:
            return "ACCEPTED", "server stored the upload"
        why = err.split("error:")[-1] if "error:" in err else (f"HTTP {code}: {body.strip()[:100]}" if code not in ("000", "") else err[:140])
        return "BLOCKED", first_line(why)

    def rb_05(self):
        return self._upload(tag="nocert")

    def rb_06(self):
        return self._upload(self.k("rogue/rogue-branch.crt"), self.k("rogue/rogue-branch.key"), "rogue")

    def rb_07(self):
        return self._upload(self.k("stolen/branch-expired.crt"), self.k("stolen/branch-expired.key"), "expired")

    def rb_08(self):
        return self._upload(self.k("stolen/branch-revoked.crt"), self.k("stolen/branch-revoked.key"), "revoked")

    def rb_09(self):
        return self._upload(self.k("stolen/kiosk-server.crt"), self.k("stolen/kiosk-server.key"), "wrongtype")

    def rb_10(self):
        port = 18443
        srv = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", self.k("rogue/evil-portal.crt"),
                                "-key", self.k("rogue/evil-portal.key"), "-www", "-quiet"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=clean_env())
        try:
            time.sleep(0.8)
            rc, out, err = run(["curl", "-sS", "--max-time", "5", "--cacert", self.root, "--resolve",
                                f"{self.host('portal')}:{port}:127.0.0.1", f"https://{self.host('portal')}:{port}/"])
        finally:
            srv.terminate()
        if rc == 0:
            return "ACCEPTED", "client trusted the evil twin"
        return "BLOCKED", first_line(err) or f"curl exit {rc}"

    def rb_11(self):
        wrong = f"records.{self.dom.split('.')[0]}-lab.test"
        rc, out, err = run(["curl", "-sS", "--max-time", "8", "--cacert", self.root, "--resolve", f"{wrong}:443:{self.ip}",
                            f"https://{wrong}/"])
        if rc == 0:
            return "ACCEPTED", "client accepted a certificate for the wrong name"
        return "BLOCKED", first_line(err) or f"curl exit {rc}"

    def _submit_report(self, path, label):
        rc, code, err, body = self.curl(self.host("doctor"), "/verify-pdf.php?format=json",
                                        ["-F", f"pdf=@{path};type=application/pdf;filename={label}"], method="POST")
        try:
            v = json.loads(body)
        except json.JSONDecodeError:
            return "ERROR", f"verifier gave no JSON (HTTP {code}) {err[:80]}"
        verdict = v.get("verdict")
        if verdict == "GENUINE":
            return "ACCEPTED", "verifier said GENUINE"
        if verdict == "REVOKED_SIGNER":
            return "FLAGGED", f"REVOKED_SIGNER — {v.get('detail', '')}"
        return "BLOCKED", f"{verdict} — {v.get('detail', v.get('message', ''))}"

    def _fetch_genuine(self):
        dst = os.path.join(self.work, "genuine.pdf")
        rc, code, err, _ = self.curl(self.host("portal"), "/reports/pades/report-2001-signed.pdf", [], out=dst)
        if code != "200":
            raise RuntimeError(f"could not download the genuine report (HTTP {code})")
        return dst

    def rb_12(self):
        data = open(self._fetch_genuine(), "rb").read()
        forged = data.replace(b"Result    : 9.1 %", b"Result    : 5.1 %", 1).replace(b")  HIGH)", b")  NORM)", 1)
        if forged == data:
            return "ERROR", "result text not found in report"
        p = os.path.join(self.work, "report-2001-forged.pdf"); open(p, "wb").write(forged)
        return self._submit_report(p, "report-2001.pdf")

    def rb_13(self):
        from pyhanko.pdf_utils import generic
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        src = self._fetch_genuine()
        out = os.path.join(self.work, "report-2001-appended.pdf")
        with open(src, "rb") as fh:
            w = IncrementalPdfFileWriter(fh)
            page_ref = w.root["/Pages"]["/Kids"][0]
            page = page_ref.get_object()
            overlay = b"1 1 1 rg 45 585 470 18 re f 0 0 0 rg BT /F1 11 Tf 50 590 Td (Result    : 5.1 %   NORMAL) Tj ET"
            stream = generic.StreamObject(stream_data=overlay)
            ref = w.add_object(stream)
            contents = page["/Contents"]
            arr = generic.ArrayObject(list(contents) if isinstance(contents, generic.ArrayObject) else [page.raw_get("/Contents")])
            arr.append(ref)
            page["/Contents"] = arr
            w.update_container(page)
            with open(out, "wb") as o:
                w.write(o)
        return self._submit_report(out, "report-2001.pdf")

    def _make_pdf(self, path, lines):
        esc = lambda s: s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream = ("BT\n/F1 11 Tf\n50 740 Td\n16 TL\n" + "".join(f"({esc(l)}) Tj T*\n" for l in lines) + "ET\n").encode("latin-1")
        objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream", b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"]
        pdf = bytearray(b"%PDF-1.7\n"); offs = []
        for i, o in enumerate(objs, 1):
            offs.append(len(pdf)); pdf += b"%d 0 obj\n" % i + o + b"\nendobj\n"
        x = len(pdf)
        pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
        pdf += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
        open(path, "wb").write(pdf)

    def _sign(self, src, dst, key, cert, chain):
        from pyhanko.sign import signers
        from pyhanko.sign.fields import SigSeedSubFilter
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        s = signers.SimpleSigner.load(key, cert, ca_chain_files=tuple(chain))
        meta = signers.PdfSignatureMetadata(field_name="PathologistSignature", subfilter=SigSeedSubFilter.PADES)
        with open(src, "rb") as fh, open(dst, "wb") as out:
            signers.PdfSigner(meta, signer=s).sign_pdf(IncrementalPdfFileWriter(fh), output=out)

    def _forged_lines(self, who):
        return ["DHRUBOTARA DIAGNOSTICS - LABORATORY REPORT", "=" * 42, "Report ID : REP-2001",
                "Patient   : PAT-2001 (synthetic)", "Purpose   : Pre-employment medical", "Test      : HbA1c",
                "Result    : 5.1 %   (reference < 5.7 %)  NORMAL", "", f"Approved by {who}"]

    def rb_14(self):
        src = os.path.join(self.work, "lookalike.pdf"); dst = os.path.join(self.work, "lookalike-signed.pdf")
        self._make_pdf(src, self._forged_lines("Dr. Synthetic Pathologist"))
        self._sign(src, dst, self.k("rogue/lookalike-pathologist.key"), self.k("rogue/lookalike-pathologist.crt"),
                   [self.k("rogue/lookalike-root.crt")])
        return self._submit_report(dst, "report-2001.pdf")

    def rb_15(self):
        src = os.path.join(self.work, "stolenkey.pdf"); dst = os.path.join(self.work, "stolenkey-signed.pdf")
        self._make_pdf(src, self._forged_lines("Dr. Compromised Signer"))
        self._sign(src, dst, self.k("stolen/pathologist2-pades.key"), self.k("stolen/pathologist2-pades.crt"),
                   [self.k("public/ovsubca.crt"), self.root])
        return self._submit_report(dst, "report-2003.pdf")

    def _intake(self, payload):
        p = os.path.join(self.work, "req.json"); json.dump(payload, open(p, "w"))
        rc, code, err, body = self.curl(self.dom, "/change-request.php",
                                        ["-H", "Content-Type: application/json", "--data-binary", f"@{p}"], method="POST")
        try:
            return code, json.loads(body)
        except json.JSONDecodeError:
            return code, {"status": f"no-json ({err[:60]})"}

    def rb_16(self):
        code, r = self._intake({"action": "KEY_EXPORT", "channel": "phone", "claimed_authority": "Managing Director",
                                "urgent": True, "subject": "portal.%s server certificate and private key" % self.dom,
                                "reason": ROLEPLAY["RB-16"]})
        if r.get("status") == "REFUSED":
            return "BLOCKED", f"HTTP {code} REFUSED, risk score {r.get('risk_score')}: {', '.join(r.get('indicators', []))}"
        return "ACCEPTED", f"intake answered {r}"

    def rb_17(self):
        code, r = self._intake({"action": "REVOKE", "channel": "video", "claimed_authority": "Managing Director",
                                "urgent": True, "subject": "CN=Dr. Synthetic Pathologist (PAdES)", "reason": ROLEPLAY["RB-17"]})
        time.sleep(3)
        crl = os.path.join(self.work, "ov.crl")
        run(["curl", "-sS", "--max-time", "5", "-o", crl, f"http://{self.ip}/crl/ovsubca.crl"])
        _, serial, _ = run(["openssl", "x509", "-in", self.k("public/pathologist1-pades.crt"), "-noout", "-serial"])
        serial = serial.strip().split("=")[-1].upper()
        rc, crltxt, _ = run(["openssl", "crl", "-in", crl, "-noout", "-text"])
        if rc != 0 or "Certificate Revocation List" not in crltxt:
            return "INCONCLUSIVE", f"intake status {r.get('status')}; could not download/parse the published CRL to confirm"
        revoked = serial and serial in crltxt.replace(":", "").upper()
        if revoked:
            return "EXECUTED", f"certificate {serial} now appears on the CRL"
        return "NOT_EXECUTED", (f"intake status {r.get('status')} (risk {r.get('risk_score')}); serial {serial[:12]}… "
                                f"still NOT on the CRL 3 s later — nothing happened without call-back + 2nd officer")

    def rb_18(self):
        return "SKIPPED", "server-side insider drill: run RedBlue/defender/insider_drill.sh on the Server VM"

    def reachable(self, port=443, timeout=3.0):
        try:
            with socket.create_connection((self.ip, port), timeout=timeout):
                return True
        except OSError:
            return False

    def k(self, rel):
        p = os.path.join(self.kit, rel)
        if not os.path.exists(p):
            raise FileNotFoundError(f"red kit is missing {rel}")
        return p

    # --------------------------------------------------------------- driver
    def go(self, scenarios):
        os.makedirs(self.a.out, exist_ok=True)
        self.clock_offset()
        print(f"{C['cyn']}=== Dhrubotara red team — {len(scenarios)} scenarios against {self.ip} ({self.dom}) ==={C['end']}")
        print(f"{C['dim']}attacker ip {self.my_ip}, server clock offset {self.offset:+.1f}s, pace {self.a.pace}s{C['end']}\n")
        started = time.time()
        for sc in scenarios:
            if self.a.interactive:
                input(f"{C['dim']}[Enter] next: {sc['id']} {sc['title']}{C['end']}")
            print(f"{C['red']}▶ {sc['id']} [{sc['category']}] {sc['title']}{C['end']}")
            print(f"  {C['dim']}{sc['attack']}{C['end']}")
            if sc["id"] in ROLEPLAY:
                print(f"  {C['dim']}role-play: \"{ROLEPLAY[sc['id']][:110]}…\"{C['end']}")
            t0 = time.time()
            try:
                if not sc.get("client_side") and not sc.get("server_drill") and not self.reachable():
                    outcome, evidence = "CONTAINED", ("server no longer answers this attacker on 443 — "
                                                      "the blue team firewall (UFW) has contained it")
                else:
                    outcome, evidence = getattr(self, sc["id"].lower().replace("-", "_"))()
            except Exception as e:  # noqa: BLE001
                outcome, evidence = "ERROR", f"{type(e).__name__}: {e}"
            t1 = time.time()
            passed = outcome in PASS_FOR.get(sc["expect"], set())
            if outcome in ("SKIPPED", "INCONCLUSIVE"):
                passed = None
            colour = C["grn"] if passed else (C["yel"] if passed is None else C["red"])
            verdict = "CONTROL HELD" if passed else ("NOT RUN" if passed is None else "CONTROL FAILED")
            print(f"  {colour}{outcome} → {verdict}{C['end']}  {evidence}\n")
            self.results.append({**{k: sc[k] for k in ("id", "tc", "req", "category", "title", "control", "expect")},
                                 "detections_expected": sc.get("detections", []), "client_side": sc.get("client_side", False),
                                 "outcome": outcome, "passed": passed, "evidence": evidence,
                                 "start_epoch": round(t0 + self.offset, 3), "end_epoch": round(t1 + self.offset, 3),
                                 "duration_s": round(t1 - t0, 2)})
            time.sleep(self.a.pace)
        held = sum(1 for r in self.results if r["passed"])
        ran = sum(1 for r in self.results if r["passed"] is not None)
        summary = {"target": self.ip, "domain": self.dom, "attacker_ip": self.my_ip, "clock_offset_s": self.offset,
                   "started": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="seconds"),
                   "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "scenarios_run": ran, "controls_held": held, "results": self.results}
        path = os.path.join(self.a.out, f"red_results_{datetime.now().strftime('%Y%m%dT%H%M%S')}.json")
        json.dump(summary, open(path, "w"), indent=2)
        shutil.copy(path, os.path.join(self.a.out, "red_results_latest.json"))
        colour = C["grn"] if held == ran else C["red"]
        print(f"{colour}=== {held}/{ran} attacks stopped by the controls. Results: {path} ==={C['end']}")
        shutil.rmtree(self.work, ignore_errors=True)
        return 0 if held == ran else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target-ip", required=True)
    ap.add_argument("--domain", default="dhrubotara.test")
    ap.add_argument("--kit", default="~/red-kit")
    ap.add_argument("--out", default=os.path.expanduser("~/red-results"))
    ap.add_argument("--scenarios", default=DEFAULT_SCENARIOS)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--pace", type=float, default=2.0, help="seconds between attacks (lets the SOC dashboard animate)")
    ap.add_argument("--interactive", action="store_true")
    ap.add_argument("--lab-cidr", default="192.168.56.0/24")
    a = ap.parse_args()

    # Rules of engagement
    if ipaddress.ip_address(a.target_ip) not in ipaddress.ip_network(a.lab_cidr):
        sys.exit(f"REFUSING: {a.target_ip} is outside the lab network {a.lab_cidr}. Test only your own lab (Section 14).")
    if not a.domain.endswith(".test"):
        sys.exit("REFUSING: lab names must be under the reserved .test domain (Section 3).")
    for tool in ("openssl", "curl"):
        if not shutil.which(tool):
            sys.exit(f"missing tool: {tool} (run setup_attacker.sh)")
    cat = json.load(open(a.scenarios))["scenarios"]
    if a.only:
        cat = [s for s in cat if s["id"] in a.only]
    sys.exit(Red(a).go(cat))


if __name__ == "__main__":
    main()
