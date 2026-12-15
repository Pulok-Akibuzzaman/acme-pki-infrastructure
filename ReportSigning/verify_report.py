#!/usr/bin/env python3
"""
Verify a Dhrubotara lab report and print a plain-language verdict (R8).

Verdicts (exit code in brackets):
  GENUINE         [0]  signature intact, chain to the Dhrubotara root, signer not revoked
  TAMPERED        [2]  bytes changed after signing, or a later edit was appended
  REVOKED_SIGNER  [3]  signature intact but the pathologist's certificate is revoked
  UNTRUSTED       [4]  signed, but not by a certificate from the Dhrubotara lab root
  WRONG_KEY_TYPE  [5]  signer certificate is not a document-signing certificate
  NOT_SIGNED      [6]  the PDF carries no signature at all
  ERROR           [7]  file could not be read as a PDF

    verify_report.py report.pdf --root rootca.crt --intermediates ovsubca.crt \
        --crl rootca.crl ovsubca.crl [--json] [--log /var/log/dhrubotara-reports/verify.jsonl]
"""
import argparse
import hashlib
import logging
import json
import os
import sys
from datetime import datetime, timezone

from asn1crypto import crl as asn1_crl
from asn1crypto import pem, x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko_certvalidator import ValidationContext

logging.disable(logging.CRITICAL)  # pyHanko logs stack traces for expected failures; verdicts are reported below

DOC_SIGNING_EKUS = {"1.3.6.1.5.5.7.3.36", "email_protection"}  # id-kp-documentSigning (RFC 9336), emailProtection
CODES = {"GENUINE": 0, "TAMPERED": 2, "REVOKED_SIGNER": 3, "UNTRUSTED": 4, "WRONG_KEY_TYPE": 5,
         "NOT_SIGNED": 6, "ERROR": 7}
PLAIN = {
    "GENUINE": "This report is genuine. It was signed by a Dhrubotara pathologist and has not been changed.",
    "TAMPERED": "WARNING: this report has been CHANGED since the pathologist signed it. Do not rely on it.",
    "REVOKED_SIGNER": "WARNING: the pathologist's signing key has been REVOKED. Ask Dhrubotara to re-issue this report.",
    "UNTRUSTED": "WARNING: this report was NOT signed by Dhrubotara Diagnostics. Treat it as forged.",
    "WRONG_KEY_TYPE": "WARNING: signed with a certificate that is not allowed to sign reports. Treat it as forged.",
    "NOT_SIGNED": "This PDF has no digital signature, so it cannot be checked. Ask Dhrubotara for the signed copy.",
    "ERROR": "The file could not be read as a PDF report.",
}


def load_certs(paths):
    out = []
    for p in paths:
        data = open(p, "rb").read()
        if pem.detect(data):
            for _, _, der in pem.unarmor(data, multiple=True):
                out.append(x509.Certificate.load(der))
        else:
            out.append(x509.Certificate.load(data))
    return out


def load_crls(paths):
    out = []
    for p in paths:
        if not os.path.exists(p):
            continue
        data = open(p, "rb").read()
        if pem.detect(data):
            for _, _, der in pem.unarmor(data, multiple=True):
                out.append(asn1_crl.CertificateList.load(der))
        else:
            out.append(asn1_crl.CertificateList.load(data))
    return out


def revocation_info(cert, crls):
    """Find the signer's entry in the supplied CRLs (date + reason) for the report."""
    for c in crls:
        if c.issuer != cert.issuer:
            continue
        for rc in c["tbs_cert_list"]["revoked_certificates"] or []:
            if rc["user_certificate"].native == cert.serial_number:
                reason = None
                for ext in rc["crl_entry_extensions"] or []:
                    if ext["extn_id"].native == "crl_reason":
                        reason = ext["extn_value"].native
                return rc["revocation_date"].native, reason
    return None, None


def verify(path, roots, intermediates, crls):
    res = {"file": os.path.basename(path), "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        raw = open(path, "rb").read()
        res["sha256"] = hashlib.sha256(raw).hexdigest()
        with open(path, "rb") as fh:
            reader = PdfFileReader(fh, strict=False)
            sigs = reader.embedded_signatures
            if not sigs:
                res["verdict"] = "NOT_SIGNED"
                return res
            sig = sigs[-1]
            signer_cert = sig.signer_cert
            res["signer"] = signer_cert.subject.human_friendly
            res["signer_serial"] = format(signer_cert.serial_number, "X")
            res["issuer"] = signer_cert.issuer.human_friendly

            # Pass 1 — integrity + trust (no revocation), so tampering and forgery are reported first
            vc = ValidationContext(trust_roots=roots, other_certs=intermediates,
                                   allow_fetching=False, revocation_mode="soft-fail")
            st = validate_pdf_signature(sig, vc)
            res["signed_at_claimed"] = st.signer_reported_dt.isoformat() if st.signer_reported_dt else None
            if st.timestamp_validity is not None:
                res["timestamp"] = st.timestamp_validity.timestamp.isoformat()
                res["timestamp_trusted"] = bool(st.timestamp_validity.trusted)
            res["coverage"] = st.coverage.name if st.coverage else None
            res["modification_level"] = st.modification_level.name if st.modification_level else None

            if not st.intact:
                res["verdict"] = "TAMPERED"
                res["detail"] = "Signed bytes do not match the signature (content edited)."
                return res
            if st.coverage is None or st.coverage.name != "ENTIRE_FILE":
                if st.modification_level is None or st.modification_level.name not in ("NONE", "LTA_UPDATES"):
                    res["verdict"] = "TAMPERED"
                    res["detail"] = "Content was appended after signing (incremental update)."
                    return res
            if not st.trusted:
                res["verdict"] = "UNTRUSTED"
                res["detail"] = "Signer certificate does not chain to the Dhrubotara lab root."
                return res
            ekus = set()
            ext = signer_cert.extended_key_usage_value
            if ext is not None:
                ekus = {e.dotted if e.native == e.dotted else e.native for e in ext}
                ekus |= {e.dotted for e in ext}
            if signer_cert.key_usage_value is None or "non_repudiation" not in signer_cert.key_usage_value.native \
                    or not (ekus & DOC_SIGNING_EKUS):
                res["verdict"] = "WRONG_KEY_TYPE"
                res["detail"] = f"Signer EKU {sorted(ekus) or 'none'} is not documentSigning/emailProtection."
                return res

            # Pass 2 — revocation: look the signer up in the CRLs we were given (date + reason shown to the doctor)
            rev_date, reason = revocation_info(signer_cert, crls)
            if rev_date is not None:
                res["verdict"] = "REVOKED_SIGNER"
                res["revoked_at"] = rev_date.isoformat()
                res["revocation_reason"] = reason
                ts = res.get("timestamp")
                if ts and datetime.fromisoformat(ts) < rev_date:
                    res["detail"] = ("Timestamp shows it was signed BEFORE the key was revoked; "
                                     "policy: treat as suspect and ask the lab to re-sign.")
                else:
                    res["detail"] = "Signed after (or without proof of time before) the revocation."
                return res
            res["verdict"] = "GENUINE"
            return res
    except SignatureValidationError as e:
        res["verdict"] = "TAMPERED"
        res["detail"] = f"Signature structure invalid: {e}"
        return res
    except Exception as e:  # unreadable / not a PDF
        res["verdict"] = "ERROR"
        res["detail"] = f"{type(e).__name__}: {e}"[:300]
        return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf")
    ap.add_argument("--root", nargs="+", required=True)
    ap.add_argument("--intermediates", nargs="*", default=[])
    ap.add_argument("--crl", nargs="*", default=[])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--log", help="append a JSON line per check (the blue team watches this)")
    ap.add_argument("--source-ip", default=None)
    ap.add_argument("--display-name", default=None, help="original file name (uploads arrive as temp files)")
    a = ap.parse_args()

    res = verify(a.pdf, load_certs(a.root), load_certs(a.intermediates), load_crls(a.crl))
    res["message"] = PLAIN[res["verdict"]]
    if a.display_name:
        res["file"] = os.path.basename(a.display_name)[:120]
    if a.source_ip:
        res["source_ip"] = a.source_ip
    if a.log:
        try:
            os.makedirs(os.path.dirname(a.log), exist_ok=True)
            with open(a.log, "a") as fh:
                fh.write(json.dumps({"ts": res["checked_at"], "source": "report-verifier", "event": "REPORT_CHECK",
                                     **{k: res.get(k) for k in ("verdict", "file", "sha256", "signer",
                                                                 "signer_serial", "source_ip", "detail")}}) + "\n")
        except OSError:
            pass
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{res['verdict']}: {res['message']}")
        for k in ("signer", "timestamp", "revoked_at", "revocation_reason", "detail"):
            if res.get(k):
                print(f"  {k.replace('_', ' ')}: {res[k]}")
    sys.exit(CODES[res["verdict"]])


if __name__ == "__main__":
    main()
