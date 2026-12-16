#!/usr/bin/env bash
# ==============================================================================
# R8 upgrade: PAdES (signature inside the PDF) + RFC 3161 timestamps
# Run on the Server VM after Server/setup_server.sh (or via Upgrade/install_track2_upgrade.sh).
#
# Creates:
#   * a TSA certificate (critical EKU timeStamping) and a localhost TSA service :8318
#   * per-pathologist document-signing certificates (EKU documentSigning + emailProtection,
#     keyUsage digitalSignature + nonRepudiation) from the OV issuing CA
#   * synthetic reports in https://portal.<domain>/reports/pades/:
#       report-2001-signed.pdf          genuine
#       report-2001-EDITED.pdf          same file with the result changed after signing
#       report-2002-revoked-signer.pdf  signed by a pathologist whose key is then revoked
#   * https://doctor.<domain>/verify-pdf.php  — upload one PDF, get a plain verdict
#   * https://doctor.<domain>/how-to-verify.html — steps a non-technical doctor can follow
# ==============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKI="${PKI_DIR:-$HOME/pki}"
DOMAIN="${DOMAIN:-dhrubotara.test}"
SERVER_IP="${SERVER_IP:-$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -1 || true)}"
SERVER_IP="${SERVER_IP:-192.168.56.3}"
LIB=/usr/local/lib/dhrubotara
SIGN_DIR=/etc/dhrubotara-signing
TSA_DIR=/etc/dhrubotara-tsa
OUT=/var/www/portal/reports/pades
DOCROOT_DOCTOR=/var/www/doctor
LOGDIR=/var/log/dhrubotara-reports
OV_CNF="$PKI/ovsubca/openssl.cnf"
OV_CRT="$PKI/ovsubca/certs/ovsubca.crt"
ROOT_CRT="$PKI/rootca/certs/rootca.crt"
SKIP_SYSTEMD="${SKIP_SYSTEMD:-0}"

ok(){ echo -e "\033[0;32m[OK]\033[0m $*"; }
log(){ echo -e "\n\033[0;36m[STEP]\033[0m $*"; }
[[ -f "$OV_CNF" ]] || { echo "OV issuing CA not found at $OV_CNF — run setup_server.sh first"; exit 1; }

log "Installing pyHanko (PAdES signing/validation)"
if ! python3 -c "import pyhanko" 2>/dev/null; then
    command -v pip3 >/dev/null 2>&1 || sudo apt install -y python3-pip
    # Pip cannot uninstall distro-owned packages that have no RECORD file (e.g. the Debian
    # python3-cryptography package) -> "error: uninstall-no-record-file". Try a normal install
    # first, then fall back to installing alongside the distro copy instead of replacing it.
    if ! sudo pip3 install --break-system-packages -q "pyhanko>=0.25" "pyhanko-certvalidator>=0.26"; then
        warn "pip could not replace the distro-owned Python packages; installing alongside them..."
        sudo pip3 install --break-system-packages --ignore-installed -q \
            "pyhanko>=0.25" "pyhanko-certvalidator>=0.26"
    fi
    if ! python3 -c "import pyhanko" 2>/dev/null; then
        echo "pyHanko install failed. Run manually: sudo pip3 install --break-system-packages --ignore-installed 'pyhanko>=0.25' 'pyhanko-certvalidator>=0.26'" >&2
        exit 1
    fi
fi
ok "pyHanko $(python3 -c 'import pyhanko; print(pyhanko.__version__)' 2>/dev/null || echo installed)"
sudo install -d -m 755 "$LIB" "$OUT" "$DOCROOT_DOCTOR"
sudo install -d -m 700 "$SIGN_DIR"
sudo install -d -m 750 "$TSA_DIR"
sudo install -d -m 775 -o root -g www-data "$LOGDIR" 2>/dev/null || sudo install -d -m 777 "$LOGDIR"
sudo install -m 755 "$HERE/tsa_server.py" "$HERE/pades_sign.py" "$HERE/verify_report.py" "$LIB/"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/tsa.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
crlDistributionPoints = URI:http://$SERVER_IP/crl/ovsubca.crl
EOF
cat > "$WORK/docsign.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation
# id-kp-documentSigning (RFC 9336) + emailProtection; never codeSigning or serverAuth
extendedKeyUsage = 1.3.6.1.5.5.7.3.36, emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
crlDistributionPoints = URI:http://$SERVER_IP/crl/ovsubca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8889
EOF

issue() { # name subj extfile outdir
    local name="$1" subj="$2" ext="$3" dir="$4"
    sudo openssl req -new -newkey rsa:3072 -nodes -keyout "$dir/$name.key" -out "$WORK/$name.csr" -subj "$subj" 2>/dev/null
    sudo chmod 600 "$dir/$name.key"
    openssl ca -config "$OV_CNF" -batch -notext -days 365 -extfile "$ext" -in "$WORK/$name.csr" -out "$WORK/$name.crt" 2>/dev/null
    sudo install -m 644 "$WORK/$name.crt" "$dir/$name.crt"
}

log "Issuing TSA certificate and starting the timestamp service"
issue tsa "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab PKI)/CN=Dhrubotara Lab Time-Stamping Authority" "$WORK/tsa.ext" "$TSA_DIR"
sudo cat "$TSA_DIR/tsa.crt" "$OV_CRT" "$ROOT_CRT" | sudo tee "$TSA_DIR/tsa-chain.pem" >/dev/null
echo "01" | sudo tee "$TSA_DIR/tsaserial" >/dev/null
sudo tee "$TSA_DIR/tsa.cnf" >/dev/null <<EOF
[ tsa ]
default_tsa = tsa_lab
[ tsa_lab ]
dir = $TSA_DIR
serial = \$dir/tsaserial
crypto_device = builtin
signer_cert = \$dir/tsa.crt
certs = \$dir/tsa-chain.pem
signer_key = \$dir/tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.487.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
if [[ "$SKIP_SYSTEMD" != "1" ]]; then
    sudo tee /etc/systemd/system/dhrubotara-tsa.service >/dev/null <<EOF
[Unit]
Description=Dhrubotara lab RFC 3161 Time-Stamping Authority (localhost:8318)
After=network.target
[Service]
ExecStart=/usr/bin/python3 $LIB/tsa_server.py --config $TSA_DIR/tsa.cnf --bind 127.0.0.1 --port 8318
Restart=always
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$TSA_DIR
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now dhrubotara-tsa.service
    sudo systemctl restart dhrubotara-tsa.service
else
    nohup python3 "$LIB/tsa_server.py" --config "$TSA_DIR/tsa.cnf" --bind 127.0.0.1 --port 8318 >/tmp/dhrubotara-tsa.log 2>&1 &
fi
for _ in $(seq 1 20); do (exec 3<>/dev/tcp/127.0.0.1/8318) 2>/dev/null && break; sleep 0.5; done

log "Issuing per-pathologist document-signing certificates"
issue pathologist1-pades "/C=BD/O=Dhrubotara Diagnostics Ltd/OU=Pathology/CN=Dr. Synthetic Pathologist (PAdES)" "$WORK/docsign.ext" "$SIGN_DIR"
issue pathologist2-pades "/C=BD/O=Dhrubotara Diagnostics Ltd/OU=Pathology/CN=Dr. Compromised Signer (PAdES)" "$WORK/docsign.ext" "$SIGN_DIR"

log "Generating and signing synthetic reports"
python3 - "$WORK" <<'PY'
import sys
work = sys.argv[1]
def write_pdf(path, title, lines):
    body = [title, "=" * len(title)] + lines
    esc = lambda s: s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = ("BT\n/F1 11 Tf\n50 740 Td\n16 TL\n" + "".join(f"({esc(l)}) Tj T*\n" for l in body) + "ET\n").encode("latin-1")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"]
    pdf = bytearray(b"%PDF-1.7\n"); offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(pdf)); pdf += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    pdf += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    open(path, "wb").write(pdf)
common = ["Laboratory: Dhrubotara Diagnostics (fictional) - Central Lab, Dhaka",
          "ALL DATA SYNTHETIC - CSE487 Track 2 lab exercise", ""]
write_pdf(f"{work}/r2001.pdf", "DHRUBOTARA DIAGNOSTICS - LABORATORY REPORT", common + [
    "Report ID : REP-2001", "Patient   : PAT-2001 (synthetic)", "Purpose   : Pre-employment medical",
    "Test      : HbA1c", "Result    : 9.1 %   (reference < 5.7 %)  HIGH", "",
    "Approved by Dr. Synthetic Pathologist"])
write_pdf(f"{work}/r2002.pdf", "DHRUBOTARA DIAGNOSTICS - LABORATORY REPORT", common + [
    "Report ID : REP-2002", "Patient   : PAT-2002 (synthetic)", "Purpose   : Visa medical",
    "Test      : Chest X-ray report", "Result    : No active lesion", "",
    "Approved by Dr. Compromised Signer"])
PY
for n in 1 2; do
    case $n in 1) SRC=r2001 DST=report-2001-signed.pdf WHO="Dr. Synthetic Pathologist";;
               2) SRC=r2002 DST=report-2002-revoked-signer.pdf WHO="Dr. Compromised Signer";; esac
    sudo python3 "$LIB/pades_sign.py" --in "$WORK/$SRC.pdf" --out "$WORK/$DST" \
        --key "$SIGN_DIR/pathologist$n-pades.key" --cert "$SIGN_DIR/pathologist$n-pades.crt" \
        --chain "$OV_CRT" "$ROOT_CRT" --tsa http://127.0.0.1:8318/ --signer-name "$WHO"
    sudo install -m 644 "$WORK/$DST" "$OUT/$DST"
done
# The forged copy: same signed file, result changed from HIGH to normal after signing (early-2026 incident)
python3 - "$OUT/report-2001-signed.pdf" "$WORK/report-2001-EDITED.pdf" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
forged = data.replace(b"Result    : 9.1 %", b"Result    : 5.1 %", 1).replace(b")  HIGH)", b")  NORM)", 1)
assert forged != data, "result line not found"
open(sys.argv[2], "wb").write(forged)
PY
sudo install -m 644 "$WORK/report-2001-EDITED.pdf" "$OUT/report-2001-EDITED.pdf"

log "Revoking Dr. Compromised Signer (keyCompromise) and publishing the CRL"
sudo openssl ca -config "$OV_CNF" -revoke "$SIGN_DIR/pathologist2-pades.crt" -crl_reason keyCompromise 2>/dev/null || true
openssl ca -config "$OV_CNF" -gencrl -out "$PKI/ovsubca/crl/ovsubca.crl" 2>/dev/null
sudo cp "$PKI/ovsubca/crl/ovsubca.crl" /var/www/html/crl/ovsubca.crl
[[ -x /usr/local/bin/rebuild_combined_crl.sh ]] && sudo /usr/local/bin/rebuild_combined_crl.sh
[[ -x /usr/local/bin/reload_ocsp.sh ]] && sudo /usr/local/bin/reload_ocsp.sh ov 2>/dev/null || true
cat "$OV_CRT" | sudo tee "$LIB/intermediates.pem" >/dev/null
for t in dv ev; do [[ -f "$PKI/${t}subca/certs/${t}subca.crt" ]] && cat "$PKI/${t}subca/certs/${t}subca.crt" | sudo tee -a "$LIB/intermediates.pem" >/dev/null; done
sudo install -m 644 "$ROOT_CRT" "$LIB/rootca.crt"

log "Installing doctor-facing verifier pages"
sudo install -m 644 "$HERE/verify-pdf.php" "$DOCROOT_DOCTOR/verify-pdf.php"
sed "s/__DOMAIN__/$DOMAIN/g" "$HERE/how-to-verify.html" | sudo tee "$DOCROOT_DOCTOR/how-to-verify.html" >/dev/null

log "Self-check"
for f in report-2001-signed.pdf report-2001-EDITED.pdf report-2002-revoked-signer.pdf; do
    python3 "$LIB/verify_report.py" "$OUT/$f" --root "$LIB/rootca.crt" --intermediates "$LIB/intermediates.pem" \
        --crl /var/www/html/crl/rootca.crl /var/www/html/crl/ovsubca.crl | head -1 | sed "s|^|  $f -> |" || true
done
ok "PAdES signing ready: https://portal.$DOMAIN/reports/pades/  |  verifier: https://doctor.$DOMAIN/verify-pdf.php"
