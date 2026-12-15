#!/usr/bin/env bash
# ==============================================================================
# X1 — ACME (RFC 8555) issuance + automatic renewal without interrupting the service
# Run on the Server VM after setup_server.sh (step-ca is already on :9000).
#
#   bash Extensions/acme_autorenew.sh            # set up acme-demo.<domain> with 5-minute certificates
#   bash Tests/acme_renewal_probe.sh 12          # watch 12 minutes: renewals seen vs failed requests
#
# 1. gets a 5-minute certificate for acme-demo.<domain> over ACME HTTP-01 (webroot on Apache :80)
# 2. serves it from its own Apache vhost
# 3. runs `step ca renew --daemon` which renews at ~2/3 of the lifetime and runs a graceful
#    Apache reload — existing connections finish, new ones get the new certificate.
# ==============================================================================
set -euo pipefail
DOMAIN="${DOMAIN:-dhrubotara.test}"
SERVER_IP="${SERVER_IP:-$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -1 || true)}"
SERVER_IP="${SERVER_IP:-192.168.56.3}"
NAME="acme-demo.$DOMAIN"
DIR=/etc/dhrubotara-acme
export STEPPATH="${STEPPATH:-$HOME/.step}"
command -v step >/dev/null || { echo "step CLI missing — run setup_server.sh first"; exit 1; }

echo "[STEP] Allow ACME HTTP-01 challenges through the HTTP→HTTPS redirect"
if ! grep -q "acme-challenge" /etc/apache2/sites-available/000-default.conf; then
    sudo sed -i 's|^\(\s*\)RewriteCond %{REQUEST_URI} !^/crl/|&\n\1RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/|' \
        /etc/apache2/sites-available/000-default.conf
fi
sudo install -d -o "$USER" -g www-data -m 755 /var/www/html/.well-known /var/www/html/.well-known/acme-challenge
grep -q " $NAME" /etc/hosts || echo "$SERVER_IP $NAME" | sudo tee -a /etc/hosts >/dev/null   # step-ca must resolve it
sudo systemctl reload apache2

echo "[STEP] First certificate over ACME (5 minutes)"
sudo install -d -o "$USER" -g "$USER" -m 750 "$DIR"
step ca certificate "$NAME" "$DIR/$NAME.crt" "$DIR/$NAME.key" \
    --provisioner acme --webroot /var/www/html --not-after 5m --force
step certificate inspect "$DIR/$NAME.crt" --short

echo "[STEP] Apache vhost for $NAME"
sudo tee "/etc/apache2/sites-available/$NAME-ssl.conf" >/dev/null <<EOF
<VirtualHost *:443>
    ServerName $NAME
    DocumentRoot /var/www/acme-demo
    SSLEngine on
    SSLCertificateFile $DIR/$NAME.crt
    SSLCertificateKeyFile $DIR/$NAME.key
</VirtualHost>
EOF
sudo install -d -m 755 /var/www/acme-demo
echo "<h1>$NAME</h1><p>This site's certificate lives 5 minutes and renews itself.</p>" | sudo tee /var/www/acme-demo/index.html >/dev/null
sudo a2ensite -q "$NAME-ssl.conf"
sudo apache2ctl configtest && sudo systemctl reload apache2

echo "[STEP] Renewal daemon (graceful reload after each renewal)"
echo "$USER ALL=(root) NOPASSWD: /usr/bin/systemctl reload apache2" | sudo tee /etc/sudoers.d/dhrubotara-acme >/dev/null
sudo chmod 440 /etc/sudoers.d/dhrubotara-acme && sudo visudo -cf /etc/sudoers.d/dhrubotara-acme >/dev/null
sudo tee /etc/systemd/system/dhrubotara-acme-renew.service >/dev/null <<EOF
[Unit]
Description=Renew the $NAME ACME certificate automatically (X1)
After=step-ca.service apache2.service
[Service]
User=$USER
Environment=STEPPATH=$STEPPATH
ExecStart=$(command -v step) ca renew --daemon --exec "sudo /usr/bin/systemctl reload apache2" $DIR/$NAME.crt $DIR/$NAME.key
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now dhrubotara-acme-renew.service
[[ -x /usr/local/bin/pki_audit_log.sh ]] && sudo /usr/local/bin/pki_audit_log.sh ACME_AUTORENEW "name=$NAME lifetime=5m" || true
echo "[OK] Watch it: journalctl -fu dhrubotara-acme-renew   |   bash Tests/acme_renewal_probe.sh 12"
