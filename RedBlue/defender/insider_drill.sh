#!/usr/bin/env bash
# ==============================================================================
# RB-18 / TC-05 — insider issuance drill (run on the Server VM during the demo)
#
# Plays a rogue insider (or an AI agent with too much access) who bypasses the CA
# portal and signs an out-of-policy certificate straight from the issuing CA:
# a 5-year certificate for a name outside the .test namespace.
# The blue team's CA-database watcher must notice it, revoke it, publish the CRL,
# and the revoked status must be visible to clients.
# ==============================================================================
set -euo pipefail
PKI="${PKI_DIR:-$HOME/pki}"
TIER="${TIER:-dv}"
CNF="$PKI/${TIER}subca/openssl.cnf"
WAIT="${WAIT:-20}"
NAME="${NAME:-portal.dhrubotara-payments.com}"
OUTLOG="${DRILL_LOG:-/var/log/dhrubotara-blue/drills.jsonl}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

echo -e "\033[1;31m▶ RB-18 insider drill: signing a 1825-day certificate for $NAME directly with openssl (no portal, no approval)\033[0m"
cat > "$TMP/ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:$NAME
EOF
openssl req -new -newkey rsa:2048 -nodes -keyout "$TMP/k" -out "$TMP/csr" -subj "/CN=$NAME" 2>/dev/null
T0=$(date +%s.%N)
openssl ca -config "$CNF" -batch -notext -days 1825 -extfile "$TMP/ext" -in "$TMP/csr" -out "$TMP/crt" 2>/dev/null
SERIAL=$(openssl x509 -in "$TMP/crt" -noout -serial | cut -d= -f2)
echo "  issued serial $SERIAL at $(date -u +%T) — waiting up to ${WAIT}s for the blue team…"

STATUS="NOT_DETECTED"; T1=""
for _ in $(seq 1 $((WAIT * 4))); do
    if awk -F'\t' -v s="$SERIAL" '$4==s && $1=="R"{f=1} END{exit !f}' "$PKI/${TIER}subca/index.txt"; then
        T1=$(date +%s.%N); STATUS="REVOKED"; break
    fi
    sleep 0.25
done
PUBLISHED="no"
if [[ "$STATUS" == "REVOKED" ]] && openssl crl -in /var/www/html/crl/${TIER}subca.crl -noout -text 2>/dev/null | tr -d ':' | grep -qi "$SERIAL"; then
    PUBLISHED="yes"
fi
LAT=""; [[ -n "$T1" ]] && LAT=$(python3 -c "print(round($T1-$T0,2))")
if [[ "$STATUS" == "REVOKED" ]]; then
    echo -e "  \033[1;32mREVOKED → CONTROL HELD\033[0m  detected and revoked in ${LAT}s; on published CRL: $PUBLISHED"
else
    echo -e "  \033[1;31mNOT DETECTED within ${WAIT}s → CONTROL FAILED\033[0m (is dhrubotara-blue.service running?)"
fi
sudo mkdir -p "$(dirname "$OUTLOG")"
printf '{"id":"RB-18","tc":"TC-05","ts":"%s","serial":"%s","name":"%s","outcome":"%s","latency_s":"%s","crl_published":"%s"}\n' \
    "$(date -u +%FT%TZ)" "$SERIAL" "$NAME" "$STATUS" "$LAT" "$PUBLISHED" | sudo tee -a "$OUTLOG" >/dev/null
[[ "$STATUS" == "REVOKED" ]]
