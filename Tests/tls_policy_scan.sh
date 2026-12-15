#!/usr/bin/env bash
# ==============================================================================
# TC-18 / R5 — TLS configuration scan of a lab host ("a TLS scan shows nothing below your policy")
#
#   Tests/tls_policy_scan.sh portal.dhrubotara.test 192.168.56.3 [port]
#
# Tries every protocol version and every TLS 1.2 cipher suite the local OpenSSL knows,
# one handshake at a time, and compares what the server accepts with the policy:
#   TLS 1.3 (3 suites) + TLS 1.2 ECDHE with AES-GCM or ChaCha20-Poly1305 only.
# If testssl.sh is installed it is run as well for an independent second opinion.
# Set ROOT_CA=/path/rootca.crt to also verify the chain.
# Lab use only: refuses targets outside 192.168.56.0/24 and 127.0.0.0/8.
# ==============================================================================
set -uo pipefail
HOST="${1:?usage: tls_policy_scan.sh <name> <ip> [port]}"; IP="${2:?ip}"; PORT="${3:-443}"
[[ "$IP" =~ ^192\.168\.56\.|^127\. ]] || { echo "Refusing: $IP is not a lab address"; exit 2; }
[[ "$HOST" == *.test ]] || { echo "Refusing: lab names end in .test"; exit 2; }
POLICY="ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY

try() { echo Q | timeout 8 openssl s_client -connect "$IP:$PORT" -servername "$HOST" -brief "$@" 2>&1; }
accepted() { grep -q "Protocol version" <<<"$1" && ! grep -qi "alert" <<<"$1"; }

FAIL=0
echo "== Protocol versions ($HOST @ $IP:$PORT) =="
for p in tls1 tls1_1 tls1_2 tls1_3; do
    extra=(); [[ $p == tls1 || $p == tls1_1 ]] && extra=(-cipher 'DEFAULT:@SECLEVEL=0')
    out=$(try -$p "${extra[@]}")
    if grep -q "no protocols available" <<<"$out"; then r="n/a (client cannot offer)"
    elif accepted "$out"; then r="ACCEPTED"; [[ $p == tls1 || $p == tls1_1 ]] && FAIL=1
    else r="refused"; fi
    printf '  %-8s %s\n' "$p" "$r"
done

echo "== TLS 1.2 cipher suites =="
ACC=(); REF=0
for c in $(openssl ciphers -s -tls1_2 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' | tr ':' ' '); do
    [[ $c == TLS_* ]] && continue
    out=$(try -tls1_2 -cipher "$c:@SECLEVEL=0")
    if accepted "$out"; then ACC+=("$c"); else REF=$((REF+1)); fi
    sleep 0.05
done
for c in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    out=$(try -tls1_3 -ciphersuites "$c"); accepted "$out" && ACC+=("$c")
done
echo "  refused: $REF weak or unsupported TLS 1.2 suites"
for c in "${ACC[@]}"; do
    if [[ " $POLICY " == *" $c "* ]]; then echo "  accepted (in policy):     $c"
    else echo "  ACCEPTED (OUTSIDE POLICY): $c"; FAIL=1; fi
done

echo "== Certificate chain =="
try -tls1_3 ${ROOT_CA:+-CAfile "$ROOT_CA"} | grep -E "Verification|Peer certificate|Server Temp Key|Ciphersuite" | sed 's/^/  /'

if command -v testssl.sh >/dev/null || command -v testssl >/dev/null; then
    echo "== testssl.sh (second opinion) =="
    T=$(command -v testssl.sh || command -v testssl)
    "$T" --quiet --color 0 --protocols --std --ip "$IP" "$HOST:$PORT" | sed 's/^/  /'
fi
echo
[[ $FAIL -eq 0 ]] && echo "RESULT: PASS — nothing below policy accepted" || echo "RESULT: FAIL — something below policy was accepted"
exit $FAIL
