#!/usr/bin/env python3
"""
Sign a Dhrubotara lab report INSIDE the PDF (PAdES, ETSI EN 319 142) with a pathologist's
document-signing certificate and an RFC 3161 timestamp (R8).

Why embedded instead of a detached .p7s: a referring doctor usually receives only the PDF,
forwarded through a messaging app. An embedded signature travels with the file and shows in
ordinary PDF readers (Okular, Adobe Acrobat Reader, Foxit) once the lab root is trusted.

    pades_sign.py --in report.pdf --out report-signed.pdf \
        --key pathologist1.key --cert pathologist1.crt --chain ovsubca.crt rootca.crt \
        --tsa http://127.0.0.1:8318/ --signer-name "Dr. Synthetic Pathologist"

Key passphrase (if the key is encrypted) is read from the environment variable named by
--key-pass-env, never from the command line.
"""
import argparse
import os
import sys
from datetime import datetime, timezone

from pyhanko import stamp
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields, signers, timestamps
from pyhanko.sign.fields import SigSeedSubFilter


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--chain", nargs="*", default=[])
    ap.add_argument("--tsa", default="http://127.0.0.1:8318/")
    ap.add_argument("--no-tsa", action="store_true", help="skip timestamp (not recommended)")
    ap.add_argument("--signer-name", default="Dhrubotara pathologist")
    ap.add_argument("--reason", default="Pathologist approval of laboratory report")
    ap.add_argument("--location", default="Dhrubotara Diagnostics, Dhaka (lab)")
    ap.add_argument("--key-pass-env")
    a = ap.parse_args()

    passphrase = None
    if a.key_pass_env:
        passphrase = os.environ.get(a.key_pass_env, "").encode() or None
    signer = signers.SimpleSigner.load(a.key, a.cert, ca_chain_files=tuple(a.chain), key_passphrase=passphrase)
    if signer is None:
        sys.exit("could not load signing key/certificate")

    meta = signers.PdfSignatureMetadata(
        field_name="PathologistSignature",
        reason=a.reason,
        location=a.location,
        subfilter=SigSeedSubFilter.PADES,
        md_algorithm="sha256",
    )
    timestamper = None if a.no_tsa else timestamps.HTTPTimeStamper(a.tsa)
    style = stamp.TextStampStyle(
        stamp_text=f"Digitally signed by {a.signer_name}\nDhrubotara Diagnostics (lab PKI)\n%(ts)s",
        border_width=1,
    )
    pdf_signer = signers.PdfSigner(
        meta, signer=signer, timestamper=timestamper, stamp_style=style,
        new_field_spec=fields.SigFieldSpec(sig_field_name="PathologistSignature", box=(330, 40, 590, 110)),
    )
    with open(a.src, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        with open(a.out, "wb") as outf:
            pdf_signer.sign_pdf(writer, output=outf)
    print(f"signed {a.out} at {datetime.now(timezone.utc).isoformat(timespec='seconds')}"
          f"{'' if a.no_tsa else ' with RFC 3161 timestamp'}")


if __name__ == "__main__":
    main()
