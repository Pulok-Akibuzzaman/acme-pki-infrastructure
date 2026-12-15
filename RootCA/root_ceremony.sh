#!/usr/bin/env bash
# ==============================================================================
# Offline Root CA ceremony helper — CSE487 Track 2 (Dhrubotara Diagnostics, fictional)
#
# The spec allows the root CA "on a fourth VM that stays switched off". This script
# moves the (AES-256 encrypted) root key off the online Server VM onto that Root VM
# and gives the Root VM the few jobs it ever does:
#
#   On the SERVER VM
#     export-from-server [dir]   Pack ~/pki/rootca into a transfer bundle, print its
#                                SHA-256, then SHRED the root key from the server.
#     install-crl <rootca.crl>   Publish a root CRL brought back from the Root VM.
#     status                     Evidence for demo step 2: key absent, chain still valid.
#
#   On the ROOT VM (no network adapter; power on only for a ceremony)
#     import <bundle.tar>        Unpack into ~/offline-root and check the bundle hash.
#     gen-crl [outdir]           Issue a fresh root CRL (180 days) for the server.
#     sign-subca <csr> [days]    Sign a replacement issuing CA (key rotation).
#     revoke-subca <crt> [reason] Revoke an issuing CA (e.g. keyCompromise), then gen-crl.
#
# Passphrase: openssl prompts for it; set ROOT_PASSIN=env:VAR only for scripted drills.
# Transfer media: a VirtualBox shared folder or a small virtual disk that is attached
# only during the ceremony. Never e-mail, chat or upload the bundle (Section 14).
# ==============================================================================
set -euo pipefail

PKI="${PKI_DIR:-$HOME/pki}"
OFFLINE="${OFFLINE_ROOT_DIR:-$HOME/offline-root}"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YEL}[WARN]${NC} $*"; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }
log_ceremony() {
    local line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') host=$(hostname) user=${USER:-$(id -un)} action=$*"
    echo "$line" >> "${CEREMONY_LOG:-$HOME/root-ceremony.log}"
    [[ -x /usr/local/bin/pki_audit_log.sh ]] && sudo /usr/local/bin/pki_audit_log.sh ROOT_CEREMONY "$*" 2>/dev/null || true
}

cmd="${1:-help}"; shift || true

case "$cmd" in
export-from-server)
    OUT="${1:-$HOME/root-transfer}"; STAGED_LOCALLY=0; [[ -z "${1:-}" ]] && STAGED_LOCALLY=1
    [[ -d "$PKI/rootca" ]] || die "$PKI/rootca not found — run on the Server VM after setup_server.sh"
    KEY="$PKI/rootca/private/rootca.key"
    sudo test -f "$KEY" || die "root key already gone from this server (nothing to export)"
    sudo grep -q "ENCRYPTED PRIVATE KEY" "$KEY" || die "root key is not encrypted — re-run setup_server.sh (v10) first"
    mkdir -p "$OUT"; chmod 700 "$OUT"
    BUNDLE="$OUT/rootca-transfer-$(date -u +%Y%m%dT%H%M%SZ).tar"
    sudo tar -C "$PKI" -cf "$BUNDLE" rootca
    sudo chown "$(id -un):" "$BUNDLE"; chmod 600 "$BUNDLE"
    sha256sum "$BUNDLE" | tee "$BUNDLE.sha256"
    warn "Write that SHA-256 on paper; the Root VM checks it on import."
    read -rp "Has the bundle been copied to the Root VM transfer media? Type SHRED to remove the key from this server: " ans
    [[ "$ans" == "SHRED" ]] || die "aborted — the root key is still on this server"
    sudo chmod 600 "$KEY"
    sudo shred -u -n 3 "$KEY"
    if [[ "$STAGED_LOCALLY" -eq 1 ]]; then
        shred -u "$BUNDLE"   # local staging copy; the copy on the transfer media is now the only one
    else
        warn "Bundle left on the transfer media at $BUNDLE — detach the media once the Root VM has imported it."
    fi
    echo "Root CA private key REMOVED from $(hostname) at $(date -u '+%Y-%m-%d %H:%M:%S UTC'). It lives only on the powered-off Root CA VM." \
        | tee "$PKI/rootca/OFFLINE_STATUS.txt"
    log_ceremony "root key exported and shredded from server"
    ok "Done. Detach the transfer media and power off the Root VM."
    ;;

install-crl)
    CRL="${1:?usage: install-crl <rootca.crl>}"
    openssl crl -in "$CRL" -noout -CAfile "$PKI/rootca/certs/rootca.crt" 2>&1 | grep -q "verify OK" \
        || die "CRL signature does not verify against the root certificate"
    sudo cp "$CRL" /var/www/html/crl/rootca.crl
    sudo chmod 644 /var/www/html/crl/rootca.crl
    sudo /usr/local/bin/rebuild_combined_crl.sh
    sudo systemctl reload apache2 || warn "reload apache2 manually"
    log_ceremony "root CRL installed nextUpdate=$(openssl crl -in "$CRL" -noout -nextupdate | cut -d= -f2)"
    ok "Root CRL published at http://<server>/crl/rootca.crl and loaded into the mTLS CRL bundle."
    ;;

status)
    echo "== Root CA status on $(hostname) =="
    if sudo test -f "$PKI/rootca/private/rootca.key"; then
        warn "Root private key IS PRESENT on this machine: $PKI/rootca/private/rootca.key"
    else
        ok "Root private key is NOT on this machine (offline)."
    fi
    [[ -f "$PKI/rootca/OFFLINE_STATUS.txt" ]] && cat "$PKI/rootca/OFFLINE_STATUS.txt"
    echo "Root certificate:"; openssl x509 -in "$PKI/rootca/certs/rootca.crt" -noout -subject -fingerprint -sha256 -enddate
    for t in dv ov ev; do
        [[ -f "$PKI/${t}subca/certs/${t}subca.crt" ]] || continue
        printf '%s issuing CA: ' "${t^^}"
        openssl verify -CAfile "$PKI/rootca/certs/rootca.crt" "$PKI/${t}subca/certs/${t}subca.crt" | sed 's/.*: //'
    done
    [[ -f /var/www/html/crl/rootca.crl ]] && openssl crl -in /var/www/html/crl/rootca.crl -noout -lastupdate -nextupdate
    ;;

import)
    BUNDLE="${1:?usage: import <rootca-transfer-*.tar>}"
    [[ -f "$BUNDLE.sha256" ]] && (cd "$(dirname "$BUNDLE")" && sha256sum -c "$(basename "$BUNDLE").sha256")
    read -rp "Does the SHA-256 above match the one written down at export? (yes/no): " ans
    [[ "$ans" == "yes" ]] || die "hash not confirmed — do not trust this bundle"
    if ip -4 route show default 2>/dev/null | grep -q default; then
        warn "This VM has a default route. The Root VM should have NO network adapter attached."
    fi
    mkdir -p "$OFFLINE"; chmod 700 "$OFFLINE"
    tar -C "$OFFLINE" -xf "$BUNDLE"
    chmod 400 "$OFFLINE/rootca/private/rootca.key"
    # repoint the CA database at its new home
    sed -i "s|^dir = .*|dir = $OFFLINE/rootca|" "$OFFLINE/rootca/openssl.cnf"
    shred -u "$BUNDLE"
    log_ceremony "root bundle imported into $OFFLINE"
    ok "Root CA imported to $OFFLINE/rootca. Power this VM off when finished."
    ;;

gen-crl)
    OUT="${1:-$HOME/root-transfer}"; mkdir -p "$OUT"
    openssl ca -config "$OFFLINE/rootca/openssl.cnf" ${ROOT_PASSIN:+-passin "$ROOT_PASSIN"} -gencrl -out "$OUT/rootca.crl"
    openssl crl -in "$OUT/rootca.crl" -noout -text | grep -E "Next Update|Serial Number|Reason" || true
    log_ceremony "root CRL issued"
    ok "Root CRL written to $OUT/rootca.crl — carry it to the server and run: root_ceremony.sh install-crl rootca.crl"
    ;;

sign-subca)
    CSR="${1:?usage: sign-subca <issuing-ca.csr> [days]}"; DAYS="${2:-1825}"
    openssl req -in "$CSR" -noout -verify || die "CSR signature invalid"
    openssl req -in "$CSR" -noout -subject
    read -rp "Second person present and has checked the subject above? (yes/no): " ans
    [[ "$ans" == "yes" ]] || die "two-person rule not met"
    OUTCRT="${CSR%.csr}.crt"
    openssl ca -config "$OFFLINE/rootca/openssl.cnf" ${ROOT_PASSIN:+-passin "$ROOT_PASSIN"} -batch -extensions v3_subca -days "$DAYS" -notext \
        -in "$CSR" -out "$OUTCRT"
    log_ceremony "issuing CA signed subject=$(openssl x509 -in "$OUTCRT" -noout -subject)"
    ok "Signed: $OUTCRT"
    ;;

revoke-subca)
    CRT="${1:?usage: revoke-subca <issuing-ca.crt> [reason]}"; REASON="${2:-keyCompromise}"
    openssl x509 -in "$CRT" -noout -subject -serial
    read -rp "Type REVOKE to revoke this issuing CA (every certificate under it stops working): " ans
    [[ "$ans" == "REVOKE" ]] || die "aborted"
    openssl ca -config "$OFFLINE/rootca/openssl.cnf" ${ROOT_PASSIN:+-passin "$ROOT_PASSIN"} -revoke "$CRT" -crl_reason "$REASON"
    log_ceremony "issuing CA revoked reason=$REASON subject=$(openssl x509 -in "$CRT" -noout -subject)"
    "$0" gen-crl "${3:-$HOME/root-transfer}"
    ;;

*)
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
    ;;
esac
