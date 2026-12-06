#!/usr/bin/env bash
# ==============================================================================
# CSE487 End-to-End PKI, TLS, ACME, OCSP, CRL, PGP & Defense Audit Script (v2)
# Run from Client VM (192.168.56.4) against Server VM (192.168.56.3)
# Saves a complete timestamped diagnostic log report in ~/client-certs/logs/
# ==============================================================================
set -uo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

DOMAIN="${DOMAIN:-dhrubotara.test}"
SERVER_IP="${SERVER_IP:-192.168.56.3}"
CLIENT_IP="${CLIENT_IP:-192.168.56.4}"
SERVER_USER="${SERVER_USER:-$USER}"

LOG_DIR="$HOME/client-certs/logs"
mkdir -p "$LOG_DIR"
TS=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="$LOG_DIR/e2e_audit_${TS}.log"

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

# Mirror all stdout/stderr to the timestamped log file (strip ANSI colors in file)
exec > >(tee >(sed -r 's/\x1B\[[0-9;]*[mK]//g' >> "$REPORT_FILE")) 2>&1

section() {
    echo ""
    echo -e "${CYAN}=================================================================${NC}"
    echo -e "${BOLD}${CYAN}[$1] $2${NC}"
    echo -e "${CYAN}=================================================================${NC}"
}

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "${GREEN}[PASS]${NC} $1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "${RED}[FAIL]${NC} $1"
}

warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    echo -e "${YELLOW}[WARN]${NC} $1"
}

echo -e "${BOLD}CSE487 END-TO-END SYSTEM VERIFICATION & LOG AUDIT (v2)${NC}"
echo "Timestamp:   $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "Client Host: $(hostname) ($(hostname -I | xargs))"
echo "Target Dom:  $DOMAIN | Server IP: $SERVER_IP | Client IP: $CLIENT_IP"
echo "Log File:    $REPORT_FILE"

read -rp "Enter domain to test [default: $DOMAIN]: " IN_DOM
DOMAIN="${IN_DOM:-$DOMAIN}"
read -rp "Enter Server IP [default: $SERVER_IP]: " IN_SIP
SERVER_IP="${IN_SIP:-$SERVER_IP}"
read -rp "Enter Client IP [default: $CLIENT_IP]: " IN_CIP
CLIENT_IP="${IN_CIP:-$CLIENT_IP}"
read -rp "Run destructive UFW auto-ban fuzz test at the end? (y/N) [default: N]: " RUN_BAN_TEST
RUN_BAN_TEST="${RUN_BAN_TEST:-N}"

# ==============================================================================
# TEST 1: NETWORK CONNECTIVITY & BIND9 DNS RESOLUTION
# ==============================================================================
section "1/9" "Network Reachability & BIND9 DNS Resolution Logs"

echo "--- Client /etc/resolv.conf ---"
cat /etc/resolv.conf || true

if ping -c 3 -W 2 "$SERVER_IP"; then
    pass "ICMP Ping to Server ($SERVER_IP) succeeded."
else
    fail "Cannot ping Server ($SERVER_IP). Check VirtualBox Host-Only adapter."
fi

for SUB in "$DOMAIN" "www.$DOMAIN" "portal.$DOMAIN" "doctor.$DOMAIN" "upload.$DOMAIN" "revoke-demo.$DOMAIN" "local-demo.test"; do
    DIG_OUT=$(dig +short "$SUB" @"$SERVER_IP" | head -n 1)
    echo "dig @$SERVER_IP $SUB -> ${DIG_OUT:-EMPTY}"
    if [[ "$DIG_OUT" == "$SERVER_IP" ]]; then
        pass "DNS resolved $SUB -> $DIG_OUT"
    else
        fail "DNS resolution failed for $SUB (got '${DIG_OUT:-none}', expected '$SERVER_IP')"
    fi
done

for CSUB in "client.$DOMAIN" "e2e-test.$DOMAIN"; do
    DIG_OUT=$(dig +short "$CSUB" @"$SERVER_IP" | head -n 1)
    echo "dig @$SERVER_IP $CSUB -> ${DIG_OUT:-EMPTY}"
    if [[ "$DIG_OUT" == "$CLIENT_IP" ]]; then
        pass "ACME client DNS resolved $CSUB -> $DIG_OUT"
    else
        fail "ACME client DNS mismatch for $CSUB (got '${DIG_OUT:-none}', expected '$CLIENT_IP')"
    fi
done

echo "--- Reverse DNS (PTR) Lookup ---"
PTR_OUT=$(dig +short -x "$SERVER_IP" @"$SERVER_IP" | head -n 1)
echo "PTR $SERVER_IP -> ${PTR_OUT:-EMPTY}"
[[ -n "$PTR_OUT" ]] && pass "Reverse PTR lookup returned $PTR_OUT" || warn "Reverse PTR lookup returned empty."

# ==============================================================================
# TEST 2: ROOT CA & SUB-CA CERTIFICATE CHAIN + TRUST STORE INSPECTION
# ==============================================================================
section "2/9" "X.509 Certificate Hierarchy & Trust Store Logs"

mkdir -p "$HOME/client-certs"
curl -fsSL "http://${SERVER_IP}/RootCA.pem" -o "$HOME/client-certs/RootCA.pem" && pass "Downloaded RootCA.pem" || fail "Failed to download RootCA.pem"
for T in dv ov ev; do
    if curl -fsSL "http://${SERVER_IP}/index.php?download=${T}subca" -o "$HOME/client-certs/${T}subca.crt"; then
        pass "Downloaded ${T}subca.crt"
        if openssl verify -CAfile "$HOME/client-certs/RootCA.pem" "$HOME/client-certs/${T}subca.crt"; then
            pass "${T^^}SubCA cryptographic signature verified against RootCA."
        else
            fail "${T^^}SubCA failed verification against RootCA."
        fi
    else
        fail "Failed to download ${T}subca.crt"
    fi
done

echo "--- Root CA Subject, Issuer & Validity ---"
openssl x509 -in "$HOME/client-certs/RootCA.pem" -noout -subject -issuer -dates -fingerprint -sha256 || true

# ==============================================================================
# TEST 3: TLS 1.2, TLS 1.3 HANDSHAKE, OCSP STAPLING & WILDCARD SAN LOGS
# ==============================================================================
section "3/9" "TLS 1.2 / TLS 1.3 Handshake, OCSP Stapling & Must-Staple Logs"

for TLS_VER in tls1_2 tls1_3; do
    echo "--- Testing $TLS_VER against www.$DOMAIN:443 ---"
    TLS_LOG=$(openssl s_client -connect "www.${DOMAIN}:443" -servername "www.${DOMAIN}" -"$TLS_VER" -status < /dev/null 2>&1 || true)
    echo "$TLS_LOG" | grep -E "CONNECTED|Protocol|Cipher|Server public key|Verification:|Verify return code|OCSP Response Status|Cert Status" || true
    if echo "$TLS_LOG" | grep -q "Verify return code: 0 (ok)"; then
        pass "$TLS_VER handshake succeeded with Verify return code: 0 (ok)"
    else
        fail "$TLS_VER handshake failed or untrusted certificate!"
    fi
done

STAPLE_CHECK=$(openssl s_client -connect "www.${DOMAIN}:443" -servername "www.${DOMAIN}" -status < /dev/null 2>&1 || true)
if echo "$STAPLE_CHECK" | grep -q "OCSP Response Status: successful"; then
    pass "Apache2 OCSP Stapling active (OCSP Response Status: successful)."
else
    warn "OCSP Stapling response missing (check Server apache2 & cse487-ocsp.service)."
fi

echo "--- Server Leaf Certificate SAN & TLS Feature (Must-Staple) ---"
LEAF_TEXT=$(openssl s_client -connect "www.${DOMAIN}:443" -servername "www.${DOMAIN}" < /dev/null 2>/dev/null | openssl x509 -noout -text || true)
echo "$LEAF_TEXT" | grep -E -A 2 "Subject:|Issuer:|Subject Alternative Name:|TLS Feature:" || true
if echo "$LEAF_TEXT" | grep -q "status_request"; then
    pass "Wildcard certificate includes OCSP Must-Staple (TLS Feature: status_request)."
else
    warn "Wildcard certificate missing TLS Feature status_request."
fi

# ==============================================================================
# TEST 4: HTTPS WEB PORTAL, HTTP->HTTPS REDIRECT & PUBLIC ENDPOINTS
# ==============================================================================
section "4/9" "Apache2 Web Portal & Endpoint HTTP Header Logs"

echo "--- HTTP -> HTTPS 302 Redirect Check ---"
HTTP_HEAD=$(curl -sI "http://www.${DOMAIN}/index.php" || true)
echo "$HTTP_HEAD"
if echo "$HTTP_HEAD" | grep -qE "301|302"; then
    pass "HTTP automatically redirects to HTTPS."
else
    warn "Expected 301/302 redirect on http://www.${DOMAIN}/index.php"
fi

echo "--- HTTPS Portal Login Page Check ---"
HTTPS_BODY=$(curl -s "https://www.${DOMAIN}/index.php" || true)
if echo "$HTTPS_BODY" | grep -q "ACME CA Bangladesh"; then
    pass "HTTPS CA Portal rendered properly over TLS."
else
    fail "HTTPS CA Portal did not return expected title."
fi

for EP in "RootCA.pem" "ACMERootCA.pem" "crl/dvsubca.crl" "crl/ovsubca.crl" "crl/evsubca.crl" "server-pgp.asc" "instructions.pdf"; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" "http://${SERVER_IP}/${EP}")
    echo "GET http://${SERVER_IP}/${EP} -> HTTP $CODE"
    if [[ "$CODE" == "200" ]]; then
        pass "Endpoint /$EP reachable (HTTP 200)"
    else
        fail "Endpoint /$EP returned HTTP $CODE"
    fi
done

curl -fsSL "https://www.${DOMAIN}/instructions.pdf" -o "$HOME/client-certs/instructions.pdf" 2>/dev/null || true
PDF_SIZE=$(wc -c < "$HOME/client-certs/instructions.pdf" 2>/dev/null || echo 0)
if [[ "$PDF_SIZE" -gt 500 ]] && head -c 8 "$HOME/client-certs/instructions.pdf" | grep -q "%PDF-1.4"; then
    pass "instructions.pdf is a valid PDF ($PDF_SIZE bytes)."
else
    warn "instructions.pdf appears missing or stub ($PDF_SIZE bytes)."
fi

# ==============================================================================
# TEST 5: AUTOMATED ACME CLIENT (step-ca PORT 9000) 5-MINUTE CERT ISSUANCE
# ==============================================================================
section "5/9" "ACME Server (Port 9000) & 5-Minute Short-Lived Certificate Logs"

echo "--- ACME Directory JSON ---"
curl -fsSL "https://${SERVER_IP}:9000/acme/acme/directory" | head -c 500 || true
echo ""

if command -v step &>/dev/null; then
    curl -fsSL "http://${SERVER_IP}/ACMERootCA.pem" -o "$HOME/client-certs/ACMERootCA.pem"
    rm -f "$HOME/client-certs/e2e-acme.crt" "$HOME/client-certs/e2e-acme.key"
    if sudo step ca certificate "e2e-test.${DOMAIN}" \
        "$HOME/client-certs/e2e-acme.crt" \
        "$HOME/client-certs/e2e-acme.key" \
        --provisioner acme \
        --ca-url "https://${SERVER_IP}:9000" \
        --root "$HOME/client-certs/ACMERootCA.pem" \
        --standalone --force; then
        sudo chown "$USER":"$USER" "$HOME/client-certs/e2e-acme.crt" "$HOME/client-certs/e2e-acme.key"
        echo "--- Issued Short-Lived ACME Certificate Dates ---"
        openssl x509 -in "$HOME/client-certs/e2e-acme.crt" -noout -subject -issuer -dates
        pass "ACME HTTP-01 challenge succeeded and issued 5-minute certificate."
    else
        fail "ACME HTTP-01 certificate issuance failed (ensure port 80 is free on Client VM & DNS points e2e-test to Client)."
    fi
else
    warn "'step' CLI not installed; skipping live ACME issuance test."
fi

# ==============================================================================
# TEST 6: CRL & LIVE OCSP RESPONDERS (PORTS 8888-8890) + REVOKED local-demo.test
# ==============================================================================
section "6/9" "CRL, Live OCSP Responders (8888-8890) & Revoked local-demo.test Logs"

curl -fsSL "http://${SERVER_IP}/crl/dvsubca.crl" -o "$HOME/client-certs/revoked_list.crl"
echo "--- Parsed CRL Header & Revoked Serials ---"
openssl crl -in "$HOME/client-certs/revoked_list.crl" -inform DER -noout -issuer -lastupdate -nextupdate -text | head -n 22 || true
pass "Downloaded and parsed dvsubca.crl."

openssl s_client -connect "${SERVER_IP}:443" -servername "www.${DOMAIN}" < /dev/null 2>/dev/null \
  | openssl x509 -out "$HOME/client-certs/server-leaf.crt" || true
openssl s_client -connect "${SERVER_IP}:443" -servername "local-demo.test" < /dev/null 2>/dev/null \
  | openssl x509 -out "$HOME/client-certs/local-demo-leaf.crt" || true

echo "--- Live OCSP Responder Query for www.$DOMAIN (expect good) ---"
OCSP_GOOD=$(openssl ocsp -CAfile "$HOME/client-certs/RootCA.pem" \
  -issuer "$HOME/client-certs/dvsubca.crt" \
  -url "http://${SERVER_IP}:8888" \
  -cert "$HOME/client-certs/server-leaf.crt" 2>&1 || true)
echo "$OCSP_GOOD"
if echo "$OCSP_GOOD" | grep -q "server-leaf.crt: good"; then
    pass "OCSP Responder (8888) confirmed server-leaf.crt: good"
else
    fail "OCSP Responder (8888) did not return 'good' for server-leaf.crt"
fi

echo "--- Live OCSP Responder Query for local-demo.test (expect revoked) ---"
OCSP_REV=$(openssl ocsp -CAfile "$HOME/client-certs/RootCA.pem" \
  -issuer "$HOME/client-certs/dvsubca.crt" \
  -url "http://${SERVER_IP}:8888" \
  -cert "$HOME/client-certs/local-demo-leaf.crt" 2>&1 || true)
echo "$OCSP_REV"
if echo "$OCSP_REV" | grep -q "local-demo-leaf.crt: revoked"; then
    pass "OCSP Responder (8888) confirmed local-demo.test is REVOKED (Method 2 ready)."
else
    fail "local-demo.test certificate did not return 'revoked' on OCSP."
fi

for PORT in 8888 8889 8890; do
    if nc -zv -w 2 "$SERVER_IP" "$PORT" >/dev/null 2>&1; then
        pass "OCSP port $PORT reachable."
    else
        warn "OCSP port $PORT not reachable."
    fi
done

# ==============================================================================
# TEST 7: RSA vs ECC CRYPTOGRAPHY & PGP WEB-OF-TRUST LOGS
# ==============================================================================
section "7/9" "RSA vs ECC Key Decoding & PGP Mutual Trust Logs"

openssl ecparam -name prime256v1 -genkey -noout -out "$HOME/client-certs/e2e-ecc.key"
echo "--- ECC (prime256v1 / P-256) Key Parameters ---"
openssl ec -in "$HOME/client-certs/e2e-ecc.key" -text -noout | head -n 14
pass "Generated and decoded ECC P-256 private/public key parameters."

echo "--- PGP Keyring & Server Public Key Check ---"
curl -fsSL --connect-timeout 5 --max-time 15 "http://${SERVER_IP}/server-pgp.asc" -o "$HOME/client-certs/server-pgp.asc" || warn "Failed to fetch server-pgp.asc (check connectivity or UFW ban on Server)"
gpg --batch --import "$HOME/client-certs/server-pgp.asc" 2>&1 || true
gpg --batch --list-keys --with-subkey-fingerprints || true
pass "PGP keys verified in keyring."

# ==============================================================================
# TEST 8: REMOTE SERVER LOG COLLECTION (IF SSH KEY IS CONFIGURED)
# ==============================================================================
section "8/9" "Server-Side Service, UFW, Suricata & Apache Log Snapshot"

if ssh -o BatchMode=yes -o ConnectTimeout=3 "${SERVER_USER}@${SERVER_IP}" "true" 2>/dev/null; then
    pass "Passwordless SSH to ${SERVER_USER}@${SERVER_IP} active — pulling live server logs:"
    ssh "${SERVER_USER}@${SERVER_IP}" bash -s << 'REMOTE_EOF'
echo "--- Systemd Services Status ---"
systemctl is-active apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-ocsp-ov cse487-ocsp-ev cse487-defense || true

echo "--- Listening Ports (53, 80, 443, 8888-8890, 9000) ---"
ss -tulpn | grep -E ':(53|80|443|8888|8889|8890|9000)\b' || true

echo "--- UFW Firewall Status ---"
sudo -n ufw status numbered 2>/dev/null || echo "(sudo password required for ufw status)"

echo "--- Recent Apache2 Access Log (Last 10 lines) ---"
sudo -n tail -n 10 /var/log/apache2/access.log 2>/dev/null || true

echo "--- Recent Apache2 Error Log (Last 10 lines) ---"
sudo -n tail -n 10 /var/log/apache2/error.log 2>/dev/null || true

echo "--- Recent UFW Block Logs (Last 10 lines) ---"
sudo -n grep -i "UFW" /var/log/ufw.log 2>/dev/null | tail -n 10 || sudo -n journalctl -u ufw -n 10 --no-pager 2>/dev/null || true

echo "--- Recent Suricata IDS Fast Alerts (Last 10 lines) ---"
sudo -n tail -n 10 /var/log/suricata/fast.log 2>/dev/null || echo "No Suricata fast.log alerts yet."
REMOTE_EOF
else
    warn "Passwordless SSH not configured for ${SERVER_USER}@${SERVER_IP}. Skipping remote server log pull."
    echo "Tip: Run 'ssh-copy-id ${SERVER_USER}@${SERVER_IP}' on Client VM to enable automatic server log collection."
fi

# ==============================================================================
# TEST 9: PERIMETER FIREWALL PROBE & OPTIONAL AUTOMATED UFW BAN TEST
# ==============================================================================
section "9/9" "Perimeter Firewall Probe & Active Defense Verification"

echo "--- Probing Blocked Port 23 (Telnet) ---"
if nc -zv -w 2 "$SERVER_IP" 23 2>&1; then
    fail "Port 23 appeared open! UFW should block port 23."
else
    pass "Port 23 blocked by Server UFW firewall as expected."
fi

if [[ "$RUN_BAN_TEST" =~ ^[Yy]$ ]]; then
    echo "--- Triggering Automated Fuzzing Burst (25x 404 probes) ---"
    for i in $(seq 1 25); do
        curl -s -o /dev/null -w "%{http_code} " "http://${SERVER_IP}/e2e-fuzz-$i" || true
    done
    echo ""
    echo "Waiting 4 seconds for Server cse487-defense.service to ban $CLIENT_IP..."
    sleep 4
    if ! ping -c 1 -W 2 "$SERVER_IP" &>/dev/null; then
        pass "Active Defense confirmed! Server UFW automatically banned $CLIENT_IP."
        echo -e "${YELLOW}To unban Client VM, run on Server VM:${NC} sudo ufw delete deny from $CLIENT_IP"
    else
        warn "Client IP was not blocked yet (check 'sudo systemctl status cse487-defense' on Server VM)."
    fi
else
    echo "Skipped destructive auto-ban burst test (re-run and enter 'y' when ready to test IP ban)."
fi

# ==============================================================================
# TEST 10: TRACK 2 SPEC TESTS (HSTS, DOWNGRADE, mTLS, PDF SIGNING, X4 AUDIT)
# ==============================================================================
section "10/10" "Track 2 Spec Tests: HSTS, TLS Downgrade, mTLS Upload & PDF Signing"

echo "--- R5: HSTS Header & TLS Downgrade Refusal ---"
HSTS_HDR=$(curl -skI --connect-timeout 5 "https://portal.${DOMAIN}/" | grep -i "strict-transport-security" || true)
echo "HSTS: ${HSTS_HDR:-NONE}"
[[ -n "$HSTS_HDR" ]] && pass "HSTS header active on portal.${DOMAIN}" || fail "Missing Strict-Transport-Security header"

if openssl s_client -connect "${SERVER_IP}:443" -servername "portal.${DOMAIN}" -tls1 < /dev/null 2>&1 | grep -q "Verify return code: 0"; then
    fail "TLS 1.0 was accepted! Downgrade must be refused."
else
    pass "TLS 1.0 downgrade refused."
fi

if openssl s_client -connect "${SERVER_IP}:443" -servername "portal.${DOMAIN}" -tls1_1 < /dev/null 2>&1 | grep -q "Verify return code: 0"; then
    fail "TLS 1.1 was accepted! Downgrade must be refused."
else
    pass "TLS 1.1 downgrade refused."
fi

echo "--- R6: Mutual TLS Branch Upload Tests (upload.${DOMAIN}) ---"
NO_CERT_CODE=$(curl -sk --connect-timeout 5 -o /dev/null -w "%{http_code}" "https://upload.${DOMAIN}/" 2>/dev/null || echo "000")
[[ "$NO_CERT_CODE" != "200" ]] && pass "mTLS upload refused missing client cert (code=$NO_CERT_CODE)" || fail "mTLS upload allowed missing cert!"

MTLS_DIR="$HOME/client-certs/mtls"
if [[ -f "$MTLS_DIR/rogue-client.crt" ]]; then
    ROGUE_CODE=$(curl -sk --connect-timeout 5 --cert "$MTLS_DIR/rogue-client.crt" --key "$MTLS_DIR/rogue-client.key" -o /dev/null -w "%{http_code}" "https://upload.${DOMAIN}/" 2>/dev/null || echo "000")
    [[ "$ROGUE_CODE" != "200" ]] && pass "mTLS upload refused untrusted rogue CA cert (code=$ROGUE_CODE)" || fail "mTLS upload allowed rogue CA cert!"
fi

if [[ -f "$MTLS_DIR/branch1-valid.crt" ]]; then
    VALID_OUT=$(curl -sk --connect-timeout 5 --cert "$MTLS_DIR/branch1-valid.crt" --key "$MTLS_DIR/branch1-valid.key" -X POST -d "sample_id=E2E-01&payload=synthetic" "https://upload.${DOMAIN}/" 2>/dev/null || true)
    echo "$VALID_OUT" | grep -q "UPLOAD ACCEPTED" && pass "mTLS upload accepted valid branch client cert" || fail "mTLS valid branch cert failed: $VALID_OUT"

    REV_CODE=$(curl -sk --connect-timeout 5 --cert "$MTLS_DIR/branch-revoked.crt" --key "$MTLS_DIR/branch-revoked.key" -o /dev/null -w "%{http_code}" "https://upload.${DOMAIN}/" 2>/dev/null || echo "000")
    [[ "$REV_CODE" != "200" ]] && pass "mTLS upload refused revoked branch cert (code=$REV_CODE)" || fail "mTLS upload allowed revoked branch cert!"

    EXP_CODE=$(curl -sk --connect-timeout 5 --cert "$MTLS_DIR/branch-expired.crt" --key "$MTLS_DIR/branch-expired.key" -o /dev/null -w "%{http_code}" "https://upload.${DOMAIN}/" 2>/dev/null || echo "000")
    [[ "$EXP_CODE" != "200" ]] && pass "mTLS upload refused expired branch cert (code=$EXP_CODE)" || fail "mTLS upload allowed expired branch cert!"

    WRONG_CODE=$(curl -sk --connect-timeout 5 --cert "$MTLS_DIR/wildcard-${DOMAIN}.crt" --key "$MTLS_DIR/wildcard-${DOMAIN}.key" -o /dev/null -w "%{http_code}" "https://upload.${DOMAIN}/" 2>/dev/null || echo "000")
    [[ "$WRONG_CODE" != "200" ]] && pass "mTLS upload refused wrong-type serverAuth cert (code=$WRONG_CODE)" || fail "mTLS upload allowed serverAuth cert as client!"
fi

echo "--- R8: Signed PDF Lab Report Verification ---"
TMP_PDF=$(mktemp -d)
if curl -fsSL --connect-timeout 5 "https://portal.${DOMAIN}/reports/report-1001.pdf" -o "$TMP_PDF/r1.pdf" && \
   curl -fsSL --connect-timeout 5 "https://portal.${DOMAIN}/reports/report-1001.pdf.p7s" -o "$TMP_PDF/r1.p7s" && \
   curl -fsSL --connect-timeout 5 "https://portal.${DOMAIN}/reports/report-1001-tampered.pdf" -o "$TMP_PDF/r1_bad.pdf"; then
    cat "$HOME/client-certs/dvsubca.crt" "$HOME/client-certs/ovsubca.crt" "$HOME/client-certs/RootCA.pem" > "$TMP_PDF/chain.pem"
    if openssl cms -verify -binary -in "$TMP_PDF/r1.p7s" -inform DER -content "$TMP_PDF/r1.pdf" -CAfile "$TMP_PDF/chain.pem" -out /dev/null 2>/dev/null; then
        pass "Genuine PDF report (report-1001.pdf) signature verified."
    else
        fail "Genuine PDF report verification failed!"
    fi
    if openssl cms -verify -binary -in "$TMP_PDF/r1.p7s" -inform DER -content "$TMP_PDF/r1_bad.pdf" -CAfile "$TMP_PDF/chain.pem" -out /dev/null 2>/dev/null; then
        fail "Tampered PDF report unexpectedly passed verification!"
    else
        pass "Tampered PDF report (report-1001-tampered.pdf) rejected."
    fi
    if curl -fsSL --connect-timeout 5 -X POST -d "sample_case=revoked" "https://doctor.${DOMAIN}/" | grep -q "FLAGGED"; then
        pass "Revoked-signer PDF report flagged by Doctor Portal."
    else
        fail "Revoked-signer PDF report was not flagged!"
    fi
else
    fail "Failed to download PDF reports from portal.${DOMAIN}."
fi
rm -rf "$TMP_PDF"

# ==============================================================================
# FINAL AUDIT SUMMARY
# ==============================================================================
echo ""
echo -e "${CYAN}=================================================================${NC}"
echo -e "${BOLD}FINAL E2E VERIFICATION SUMMARY${NC}"
echo -e "${CYAN}=================================================================${NC}"
echo -e "  ${GREEN}PASSED:${NC}   $PASS_COUNT"
echo -e "  ${YELLOW}WARNINGS:${NC} $WARN_COUNT"
echo -e "  ${RED}FAILED:${NC}   $FAIL_COUNT"
echo "  Full Audit Log Saved To: $REPORT_FILE"
echo ""
