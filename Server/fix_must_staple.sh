#!/usr/bin/env bash
# ==============================================================================
# fix_must_staple.sh
# Fixes Firefox error: MOZILLA_PKIX_ERROR_REQUIRED_TLS_FEATURE_MISSING
#
# Why this happens: the wildcard certificate contains the "Must-Staple" flag
# (TLS Feature: status_request). Firefox refuses the page unless Apache sends a
# valid OCSP staple in the TLS handshake. This script:
#   1. checks the DV OCSP responder (:8888) and restarts it if it is stale/down,
#   2. makes sure Apache has SSLUseStapling on + SSLStaplingCache configured,
#   3. restarts Apache and verifies a staple is actually sent,
#   4. if a staple still cannot be produced, re-issues the wildcard WITHOUT
#      Must-Staple so the site loads (use --no-fallback to skip this).
#
# Run on the SERVER VM as the same normal user that ran setup_server.sh:
#     bash Server/fix_must_staple.sh
#     bash Server/fix_must_staple.sh pulok.test
#     bash Server/fix_must_staple.sh --no-fallback
#     bash Server/fix_must_staple.sh --restore      # put the original cert back
# ==============================================================================
set -uo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
log()  { echo -e "\n${CYAN}[STEP]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()  { echo -e "${RED}[FAIL]${NC} $*"; }

ALLOW_FALLBACK=1
RESTORE=0
DOMAIN_ARG=""
for a in "$@"; do
    case "$a" in
        --no-fallback) ALLOW_FALLBACK=0 ;;
        --restore)     RESTORE=1 ;;
        -h|--help)     sed -n '2,30p' "$0"; exit 0 ;;
        *)             [[ -z "$DOMAIN_ARG" ]] && DOMAIN_ARG="$a" ;;
    esac
done

if [[ $EUID -eq 0 ]]; then
    warn "Run this as your normal sudo user, not as root (paths use \$HOME)."
    [[ -n "${SUDO_USER:-}" ]] && HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
fi

PKI="${PKI_DIR:-$HOME/pki}"
CHAIN="/etc/ssl/certs/wildcard-${DOMAIN_ARG:-*}-chain.pem"

# ---------------------------------------------------------------- domain detect
DOMAIN="${DOMAIN_ARG:-}"
if [[ -z "$DOMAIN" ]]; then
    DOMAIN=$(grep -rhoP '^\s*ServerName\s+\K[^ ]+' /etc/apache2/sites-enabled/*.conf 2>/dev/null \
             | grep -vE '^(www|portal|doctor|upload|revoke-demo|ca)\.' | head -n 1 || true)
fi
DOMAIN="${DOMAIN:-dhrubotara.test}"
CHAIN="/etc/ssl/certs/wildcard-${DOMAIN}-chain.pem"
LEAF="$PKI/wildcard-${DOMAIN}.crt"
CSR="$PKI/wildcard-${DOMAIN}.csr"
EXT="$PKI/wildcard.ext"
DV_CNF="$PKI/dvsubca/openssl.cnf"
DV_CRT="$PKI/dvsubca/certs/dvsubca.crt"
ROOT_CRT="$PKI/rootca/certs/rootca.crt"

echo "Domain     : $DOMAIN"
echo "PKI        : $PKI"
echo "Certificate: $LEAF"
echo "Chain file : $CHAIN"
echo

# ---------------------------------------------------------------- sanity checks
[[ -d "$PKI/dvsubca" ]] || { err "No PKI at $PKI. Run Server/setup_server.sh first."; exit 1; }
[[ -f "$DV_CRT" && -f "$ROOT_CRT" ]] || { err "Missing DV/root CA certificates in $PKI."; exit 1; }
[[ -f "$CHAIN" ]] || { err "Apache chain file not found: $CHAIN"; exit 1; }
[[ -f "$LEAF" ]] || warn "Leaf not found at $LEAF (continuing; chain file is what Apache serves)."

# ------------------------------------------------------------------- restore
if [[ "$RESTORE" -eq 1 ]]; then
    if [[ -f "$CHAIN.bak" ]]; then
        sudo cp "$CHAIN.bak" "$CHAIN" && sudo systemctl reload apache2
        ok "Restored original chain from $CHAIN.bak (Must-Staple is back)."
    else
        err "No backup found at $CHAIN.bak"
        exit 1
    fi
    exit 0
fi

# --------------------------------------------------- 1. DV OCSP responder health
log "1/4 Checking the DV OCSP responder (port 8888)"
ss -tln 2>/dev/null | grep -q ':8888 ' || warn "Nothing is listening on :8888"

ocsp_good() {
    openssl ocsp -url http://127.0.0.1:8888 -no_nonce \
        -issuer "$DV_CRT" -cert "$LEAF" -CAfile "$ROOT_CRT" -resp_text 2>/dev/null \
        | grep -q "Cert Status: good"
}

if ocsp_good; then
    ok "OCSP responder returns 'good' for the wildcard certificate."
else
    warn "Responder does not return a good status (stale index or service down). Restarting..."
    for u in cse487-ocsp cse487-ocsp-ov cse487-ocsp-ev; do
        if systemctl list-unit-files "${u}.service" >/dev/null 2>&1; then
            sudo systemctl restart "$u" && ok "restarted $u" || warn "could not restart $u"
        fi
    done
    sleep 2
    if ocsp_good; then ok "OCSP responder healthy after restart."; else warn "Responder still not returning 'good'."; fi
fi

# --------------------------------------------- 2. Apache stapling configuration
log "2/4 Checking Apache stapling configuration"
if ! apache2ctl -M 2>/dev/null | grep -q 'ssl_module'; then
    sudo a2enmod ssl >/dev/null 2>&1 && ok "Enabled mod_ssl" || warn "Could not enable mod_ssl"
fi

if ! grep -rqs "SSLStaplingCache" /etc/apache2/; then
    sudo tee /etc/apache2/conf-available/ocsp-stapling.conf >/dev/null <<'EOF'
SSLStaplingCache "shmcb:${APACHE_RUN_DIR}/ssl_stapling(32768)"
SSLStaplingResponderTimeout 5
SSLStaplingReturnResponderErrors off
SSLStaplingFakeTryLater off
EOF
    sudo a2enconf ocsp-stapling >/dev/null 2>&1 && ok "Added SSLStaplingCache config" || warn "Could not enable ocsp-stapling conf"
else
    ok "SSLStaplingCache already configured"
fi

VHOST=$(grep -rls "ServerName[[:space:]]\+${DOMAIN}[[:space:]]*$" /etc/apache2/sites-available/ 2>/dev/null | head -n 1)
if [[ -n "$VHOST" ]]; then
    if grep -q "SSLUseStapling[[:space:]]\+on" "$VHOST"; then
        ok "SSLUseStapling on present in $(basename "$VHOST")"
    else
        sudo sed -i '0,/<\/VirtualHost>/s|</VirtualHost>|    SSLUseStapling on\n</VirtualHost>|' "$VHOST" \
            && ok "Added 'SSLUseStapling on' to $(basename "$VHOST")" \
            || warn "Could not edit $VHOST"
    fi
else
    warn "Could not find the Apache vhost for '$DOMAIN' — check SSLUseStapling manually."
fi

sudo apache2ctl configtest >/dev/null 2>&1 && ok "Apache config syntax OK" || warn "apache2ctl configtest reported a problem"

# ------------------------------------------------ 3. restart + verify the staple
log "3/4 Restarting Apache and checking the TLS staple"
sudo systemctl restart apache2
sleep 2

staple_ok() {
    echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" -status 2>/dev/null \
        | grep -q "OCSP Response Status: successful" \
        && echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" -status 2>/dev/null \
        | grep -q "Cert Status: good"
}

RESULT=1
for i in 1 2 3 4 5 6; do
    if staple_ok; then RESULT=0; break; fi
    sleep 2
done

if [[ $RESULT -eq 0 ]]; then
    ok "Apache is now stapling a valid OCSP response."
    echo
    ok "FIXED. On the Client VM: pkill firefox; firefox https://${DOMAIN}/"
    exit 0
fi

warn "Apache still is not stapling a valid OCSP response."
echo "--- last Apache errors mentioning stapling ---"
sudo grep -i stapl /var/log/apache2/error.log 2>/dev/null | tail -n 8 || true

if [[ "$ALLOW_FALLBACK" -eq 0 ]]; then
    err "Not applying the fallback (--no-fallback). Inspect the errors above."
    exit 1
fi

# --------------------------------- 4. fallback: re-issue without Must-Staple
log "4/4 Fallback: re-issuing the wildcard WITHOUT Must-Staple"
[[ -f "$CSR" && -f "$EXT" ]] || { err "Missing $CSR or $EXT — cannot re-issue automatically."; exit 1; }

NS_EXT="$PKI/wildcard-nostaple.ext"
NEW_CRT="$PKI/wildcard-${DOMAIN}-nostaple.crt"

grep -v -E '^[[:space:]]*tlsfeature' "$EXT" > "$NS_EXT"
if grep -q -i 'tlsfeature' "$NS_EXT"; then
    err "Could not remove tlsfeature from the extension file."
    exit 1
fi

if ! openssl ca -config "$DV_CNF" -batch -notext \
        -in "$CSR" -out "$NEW_CRT" -extfile "$NS_EXT" >/dev/null 2>&1; then
    err "openssl ca failed to re-issue the certificate."
    exit 1
fi
ok "Issued $(basename "$NEW_CRT") without Must-Staple"

sudo cp -n "$CHAIN" "$CHAIN.bak" 2>/dev/null || true
cat "$NEW_CRT" "$DV_CRT" "$ROOT_CRT" | sudo tee "$CHAIN" >/dev/null
sudo chmod 644 "$CHAIN"
sudo systemctl reload apache2
sleep 2

if echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
      | openssl x509 -noout -text 2>/dev/null | grep -qi "TLS Feature"; then
    warn "The served certificate still shows a TLS Feature extension. Check the vhost cert path."
else
    ok "Served certificate no longer requires Must-Staple."
fi

echo
ok "DONE. On the Client VM: pkill firefox; firefox https://${DOMAIN}/"
warn "Kept the ORIGINAL chain as ${CHAIN}.bak — re-run with --restore to go back."
