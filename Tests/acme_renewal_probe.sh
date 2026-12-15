#!/usr/bin/env bash
# X1 evidence: request https://acme-demo.<domain>/ once a second for N minutes and record the
# certificate serial each time. Pass = at least one renewal seen and zero failed requests.
#   bash Tests/acme_renewal_probe.sh [minutes] [server_ip]
set -uo pipefail
MIN="${1:-12}"; IP="${2:-192.168.56.3}"; DOMAIN="${DOMAIN:-dhrubotara.test}"; NAME="acme-demo.$DOMAIN"
ROOT="${ACME_ROOT:-$HOME/.step/certs/root_ca.crt}"
[[ -f "$ROOT" ]] || ROOT="$HOME/client-certs/ACMERootCA.pem"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
END=$(( $(date +%s) + MIN * 60 )); OKS=0; FAILS=0; LAST=""; RENEWALS=0
LOG="acme_probe_$(date +%Y%m%dT%H%M%S).log"
echo "Probing https://$NAME every second for $MIN min (log: $LOG)"
while (( $(date +%s) < END )); do
    SERIAL=$(echo Q | timeout 5 openssl s_client -connect "$IP:443" -servername "$NAME" -CAfile "$ROOT" 2>/dev/null \
             | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2)
    CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$ROOT" --resolve "$NAME:443:$IP" "https://$NAME/")
    if [[ "$CODE" == "200" ]]; then OKS=$((OKS+1)); else FAILS=$((FAILS+1)); echo "$(date -u +%T) FAIL http=$CODE" | tee -a "$LOG"; fi
    if [[ -n "$SERIAL" && "$SERIAL" != "$LAST" ]]; then
        [[ -n "$LAST" ]] && RENEWALS=$((RENEWALS+1))
        echo "$(date -u +%T) serving certificate serial $SERIAL" | tee -a "$LOG"; LAST="$SERIAL"
    fi
    sleep 1
done
echo "requests ok=$OKS failed=$FAILS renewals_seen=$RENEWALS" | tee -a "$LOG"
[[ $RENEWALS -ge 1 && $FAILS -eq 0 ]] && echo "RESULT: PASS (renewed without interrupting the service)" || echo "RESULT: FAIL"
