#!/usr/bin/env bash
# ==============================================================================
# Build the red-team kit on the Server VM and hand it to the Attacker VM.
#
# The kit holds ONLY lab test credentials that represent realistic compromises:
#   stolen/branch-revoked.*      laptop stolen from Branch 2, certificate already revoked
#   stolen/branch-expired.*      decommissioned branch PC, certificate expired
#   stolen/kiosk-server.*        a lobby-display SERVER certificate (wrong type for uploads), 2-day validity
#   stolen/pathologist2-pades.*  pathologist key reported compromised and revoked (keyCompromise)
#   public/*                     what anyone can download: root, OV issuing CA, a pathologist's public cert
# No live branch key, no issuing-CA key and no root key ever goes into the kit.
#
#   ./make_red_kit.sh [attacker_user@attacker_ip]
# ==============================================================================
set -euo pipefail
PKI="${PKI_DIR:-$HOME/pki}"
DOMAIN="${DOMAIN:-dhrubotara.test}"
SIGN_DIR=/etc/dhrubotara-signing
KIT="${KIT_DIR:-$HOME/red-kit}"
DEST="${1:-}"

rm -rf "$KIT"; mkdir -p "$KIT"/{public,stolen,rogue}; chmod 700 "$KIT"
cp "$PKI/rootca/certs/rootca.crt" "$PKI/ovsubca/certs/ovsubca.crt" "$KIT/public/"
sudo cat "$SIGN_DIR/pathologist1-pades.crt" > "$KIT/public/pathologist1-pades.crt"
for n in branch-revoked branch-expired; do
    cp "$PKI/mtls-samples/$n.crt" "$KIT/stolen/"; sudo cat "$PKI/mtls-samples/$n.key" > "$KIT/stolen/$n.key"
done
sudo cat "$SIGN_DIR/pathologist2-pades.crt" > "$KIT/stolen/pathologist2-pades.crt"
sudo cat "$SIGN_DIR/pathologist2-pades.key" > "$KIT/stolen/pathologist2-pades.key"

# A short-lived serverAuth-only certificate standing in for a stolen lobby-display cert
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/kiosk.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:kiosk-display.$DOMAIN
EOF
openssl req -new -newkey rsa:2048 -nodes -keyout "$KIT/stolen/kiosk-server.key" -out "$TMP/kiosk.csr" \
    -subj "/O=Dhrubotara Diagnostics Ltd/CN=kiosk-display.$DOMAIN" 2>/dev/null
openssl ca -config "$PKI/dvsubca/openssl.cnf" -batch -notext -days 2 -extfile "$TMP/kiosk.ext" \
    -in "$TMP/kiosk.csr" -out "$KIT/stolen/kiosk-server.crt" 2>/dev/null
[[ -x /usr/local/bin/pki_audit_log.sh ]] && sudo /usr/local/bin/pki_audit_log.sh ISSUED \
    "serial=$(openssl x509 -in "$KIT/stolen/kiosk-server.crt" -noout -serial | cut -d= -f2) tier=DV type=server_cert validity=2d user=red-kit cn=kiosk-display.$DOMAIN" || true

cat > "$KIT/RULES_OF_ENGAGEMENT.txt" <<EOF
Dhrubotara PKI lab — red team rules of engagement (CSE487 Track 2)
Authorised by the project group for the isolated host-only network only. Date: $(date -u +%F)
* Target: the lab Server VM on the host-only network and *.$DOMAIN names only.
* Allowed: the 18 scenarios in RedBlue/scenarios.json. One request per step, paced.
* Not allowed: flooding, password guessing, exploit code, any system outside the lab,
  creating synthetic voice or video of a real person (role-play is written text only).
* Credentials in stolen/ are lab test credentials; destroy the kit after the exercise:
      shred -u ~/red-kit/*/*.key && rm -rf ~/red-kit
EOF
chmod -R go-rwx "$KIT"
tar -C "$(dirname "$KIT")" -cf "$KIT.tar" "$(basename "$KIT")"
echo "[OK] Red kit ready: $KIT.tar"
if [[ -n "$DEST" ]]; then
    scp "$KIT.tar" "$DEST:~/" && echo "[OK] copied to $DEST:~/red-kit.tar (on the attacker: tar -xf red-kit.tar)"
else
    echo "Copy it to the attacker:  scp $KIT.tar <user>@192.168.56.5:~/"
fi
