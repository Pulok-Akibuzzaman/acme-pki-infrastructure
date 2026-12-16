#!/usr/bin/env bash
# ==============================================================================
# CSE487 Track 2 — spec-compliance upgrade for an existing Server VM (v10 add-ons)
#
# Run on the Server VM AFTER Server/setup_server.sh. Safe to re-run.
#   bash Upgrade/install_track2_upgrade.sh
#
# Installs:
#   1. pki-approval (two-person approval, call-back on directory numbers) + change-request intake  [R13]
#   2. TLS/mTLS refusal logging that names the reason (revoked, expired, unknown CA, …)            [R6, R12]
#   3. PAdES report signing with RFC 3161 timestamps + doctor verifier page                        [R8]
#   4. Blue team service (detection, containment, auto-revocation, SOC dashboard)                  [R12, X4]
#   5. Red-team kit builder and insider drill for the automated exercise                           [R12]
#   6. Root CA ceremony tool (move the root key to an offline VM)                                  [R4]
# ==============================================================================
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKI="${PKI_DIR:-$HOME/pki}"
DOMAIN="${DOMAIN:-$(grep -hoP '(?<=ServerName )[^ ]+' /etc/apache2/sites-available/*-ssl.conf 2>/dev/null | grep -v '^portal\|^doctor\|^upload\|^revoke\|local-demo' | head -1 || true)}"
DOMAIN="${DOMAIN:-dhrubotara.test}"
SERVER_IP="${SERVER_IP:-$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -1 || true)}"
SERVER_IP="${SERVER_IP:-192.168.56.3}"
NET="${SERVER_IP%.*}"
CLIENT_IP="${CLIENT_IP:-$NET.4}"
ATTACKER_IP="${ATTACKER_IP:-$NET.5}"
HOST_IP="${HOST_IP:-$NET.1}"
LIB=/usr/local/lib/dhrubotara

ok(){ echo -e "\033[0;32m[OK]\033[0m $*"; }
log(){ echo -e "\n\033[0;36m[STEP]\033[0m $*"; }
warn(){ echo -e "\033[1;33m[WARN]\033[0m $*"; }
[[ -d "$PKI/dvsubca" ]] || { echo "No PKI at $PKI. Run Server/setup_server.sh first."; exit 1; }
echo "Domain=$DOMAIN Server=$SERVER_IP Client=$CLIENT_IP Attacker=$ATTACKER_IP Host=$HOST_IP"

# ------------------------------------------------------------------ 1. approvals
log "1/6 Two-person approval (replaces the shared PIN)"
sudo install -m 755 "$REPO/Approvals/pki_approval.py" /usr/local/bin/pki-approval
sudo pki-approval init
sudo install -m 644 "$REPO/Approvals/change-request.php" /var/www/html/change-request.php
if ! sudo grep -q "/usr/local/bin/pki-approval" /etc/sudoers.d/dhrubotara-pki 2>/dev/null; then
    sudo sed -i 's|/usr/local/bin/reload_ocsp.sh$|/usr/local/bin/reload_ocsp.sh, /usr/local/bin/pki-approval|' /etc/sudoers.d/dhrubotara-pki
fi
sudo visudo -cf /etc/sudoers.d/dhrubotara-pki >/dev/null && ok "sudoers updated"
if [[ "${ADD_OFFICERS:-ask}" != "no" ]] && [[ "$(sudo python3 -c "import sqlite3;print(sqlite3.connect('/var/lib/pki-approvals/approvals.db').execute(\"select count(*) from people where role='it_officer'\").fetchone()[0])")" == "0" ]]; then
    echo "Register the two IT officers and the managing director's directory number (lab values are fine)."
    echo "Tip: name each officer exactly like their CA-portal login so approval codes match."
    read -rp "  Officer 1 portal username [admin]: " O1; O1="${O1:-admin}"
    read -rp "  Officer 1 directory number [+8801700000001]: " N1; N1="${N1:-+8801700000001}"
    sudo pki-approval add-person --name "$O1" --callback "$N1"
    read -rp "  Officer 2 portal username [officer2]: " O2; O2="${O2:-officer2}"
    read -rp "  Officer 2 directory number [+8801700000002]: " N2; N2="${N2:-+8801700000002}"
    sudo pki-approval add-person --name "$O2" --callback "$N2"
    read -rp "  Managing director directory number [+8801700000099]: " N3; N3="${N3:-+8801700000099}"
    sudo pki-approval add-person --name managing_director --role authority --callback "$N3"
    warn "Create a CA-portal account called '$O2' too (portal → Users), so officer 2 can log in."
fi
ok "pki-approval ready (try: sudo pki-approval list)"

# ------------------------------------------------------------ 2. TLS refusal logging
log "2/6 Log the reason for every refused TLS / mTLS handshake"
echo "LogLevel warn ssl:info" | sudo tee /etc/apache2/conf-available/blue-ssl-logging.conf >/dev/null
sudo a2enconf -q blue-ssl-logging
UPCONF="/etc/apache2/sites-available/upload.$DOMAIN-ssl.conf"
if [[ -f "$UPCONF" ]] && ! grep -q "upload-ssl-error.log" "$UPCONF"; then
    sudo sed -i 's|^\(\s*\)SSLUseStapling on|&\n\1ErrorLog /var/log/apache2/upload-ssl-error.log\n\1LogLevel warn ssl:info|' "$UPCONF"
fi
# root CRL (for revoking an issuing CA) if this server was built before v10
if [[ ! -f /var/www/html/crl/rootca.crl ]]; then
    warn "No root CRL published. After moving the root to the offline VM, run 'root_ceremony.sh gen-crl' there and 'install-crl' here."
fi
sudo apache2ctl configtest && sudo systemctl reload apache2 && ok "Apache logging reasons for refusals"

# ------------------------------------------------------------------ 3. PAdES
log "3/6 PAdES report signing + timestamps"
DOMAIN="$DOMAIN" SERVER_IP="$SERVER_IP" bash "$REPO/ReportSigning/setup_report_signing.sh"

# ------------------------------------------------------------------ 4. blue team
log "4/6 Blue team service + SOC dashboard"
sudo install -d -m 755 "$LIB" /var/www/html/soc
sudo install -d -m 750 /var/log/dhrubotara-blue
sudo install -m 755 "$REPO/RedBlue/defender/blue_team.py" "$LIB/blue_team.py"
sudo install -m 644 "$REPO/RedBlue/scenarios.json" "$LIB/scenarios.json"
sudo install -m 755 "$REPO/RedBlue/purple_report.py" "$LIB/purple_report.py"
sudo install -m 644 "$REPO/RedBlue/defender/soc/index.html" /var/www/html/soc/index.html
echo '{}' | sudo tee /var/www/html/soc/state.json >/dev/null
sudo tee /etc/apache2/conf-available/dhrubotara-soc.conf >/dev/null <<EOF
# SOC dashboard: only the host PC, the Client VM (doctor/IT workstation) and the server itself
<Location "/soc">
    Require ip 127.0.0.1 $SERVER_IP $CLIENT_IP $HOST_IP
</Location>
<Files "state.json">
    Header set Cache-Control "no-store"
</Files>
EOF
sudo a2enconf -q dhrubotara-soc
sudo tee /etc/systemd/system/dhrubotara-blue.service >/dev/null <<EOF
[Unit]
Description=Dhrubotara blue team - PKI detection and automated response
After=network.target apache2.service ufw.service
[Service]
Environment=PKI_HOME=$HOME
ExecStart=/usr/bin/python3 $LIB/blue_team.py --pki $PKI --interval 1 \\
  --allowlist 127.0.0.0/8 $SERVER_IP/32 $CLIENT_IP/32 $HOST_IP/32 --contain-minutes 15
Restart=always
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now dhrubotara-blue.service
sudo systemctl restart dhrubotara-blue.service
sudo systemctl reload apache2
ok "Blue team running: journalctl -fu dhrubotara-blue   |   https://$DOMAIN/soc/"

# --------------------------------------------------------------- 5. exercise kit
log "5/6 Red-vs-blue exercise tools"
mkdir -p "$HOME/redblue"
cp -r "$REPO/RedBlue/." "$HOME/redblue/"
chmod +x "$HOME/redblue/defender/"*.sh "$HOME/redblue/"*.py "$HOME/redblue/defender/"*.py 2>/dev/null || true
ok "Exercise tools in ~/redblue (make_red_kit.sh, insider_drill.sh, purple_report.py)"

# ------------------------------------------------------------- 6. root ceremony
log "6/6 Offline root ceremony tool"
sudo install -m 755 "$REPO/RootCA/root_ceremony.sh" /usr/local/sbin/root_ceremony.sh
if sudo test -f "$PKI/rootca/private/rootca.key"; then
    warn "The root CA key is still on this server. Move it: root_ceremony.sh export-from-server /media/sf_root-transfer"
fi

echo
ok "Upgrade complete."
cat <<EOF
Next:
  * Attacker VM ($ATTACKER_IP): bash RedBlue/attacker/setup_attacker.sh
  * Server: ~/redblue/defender/make_red_kit.sh <user>@$ATTACKER_IP
  * Client VM browser: https://$DOMAIN/soc/   (live dashboard)
  * Attacker: ~/redblue/attacker/red_team.py --target-ip $SERVER_IP --kit ~/red-kit --interactive
  * Server: ~/redblue/defender/insider_drill.sh
  * Server: scp <user>@$ATTACKER_IP:red-results/red_results_latest.json . &&
            python3 $LIB/purple_report.py --red red_results_latest.json --out ~/exercise_report.html
EOF
