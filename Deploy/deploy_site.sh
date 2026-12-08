cat << 'EOF' > ~/deploy_site.sh
#!/usr/bin/env bash
# ==============================================================================
# Universal Dynamic Site Deployment Script
# Run this on the Server VM after issuing a certificate from the CA Portal.
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

if [[ "$EUID" -eq 0 ]]; then
    echo -e "${RED}Please run this script as your normal sudo user, NOT as root.${NC}"
    exit 1
fi

echo -e "${CYAN}=================================================================${NC}"
echo -e "${CYAN}        Dynamic Website Deployment Tool (Apache + BIND9)         ${NC}"
echo -e "${CYAN}=================================================================${NC}"

# 1. Gather Inputs
read -rp "1. Enter the exact domain name (e.g., pulok.test): " DOMAIN
if [[ -z "$DOMAIN" ]]; then echo "Domain cannot be empty."; exit 1; fi

read -rp "2. Enter full path to the private key (.key): " KEY_PATH
read -rp "3. Enter full path to the full chain certificate (.pem): " PEM_PATH

KEY_PATH="${KEY_PATH/#\~/$HOME}"
PEM_PATH="${PEM_PATH/#\~/$HOME}"

if [[ ! -f "$KEY_PATH" ]]; then echo -e "${RED}Error: Key file not found at $KEY_PATH${NC}"; exit 1; fi
if [[ ! -f "$PEM_PATH" ]]; then echo -e "${RED}Error: PEM file not found at $PEM_PATH${NC}"; exit 1; fi

# Detect Server IP (Host-Only) dynamically
NAT_DEV=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)
HO_DEV=$(ip -o link show | awk -F': ' '{print $2}' | grep -E '^(en|eth)' | grep -v "^${NAT_DEV}$" | head -n 1 || true)
HO_IP=""
[[ -n "$HO_DEV" ]] && HO_IP=$(ip -4 -o addr show dev "$HO_DEV" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
SERVER_IP="${HO_IP:-$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)}"
if [[ -z "$SERVER_IP" ]]; then
    read -rp "Could not auto-detect Host-Only IP. Enter Server IP (e.g., 192.168.56.3): " SERVER_IP
fi

echo -e "\n${CYAN}[STEP] Deploying $DOMAIN to Server IP $SERVER_IP...${NC}"

# 2. Setup Directories & Copy Certs
sudo mkdir -p "/var/www/issued-sites/$DOMAIN"
sudo mkdir -p /etc/ssl/certs /etc/ssl/private

sudo cp "$PEM_PATH" "/etc/ssl/certs/$DOMAIN-chain.pem"
sudo cp "$KEY_PATH" "/etc/ssl/private/$DOMAIN.key"

sudo chmod 644 "/etc/ssl/certs/$DOMAIN-chain.pem"
sudo chmod 600 "/etc/ssl/private/$DOMAIN.key"
sudo chown root:root "/etc/ssl/private/$DOMAIN.key"

# 3. Generate modern index.php
cat << HTML | sudo tee "/var/www/issued-sites/$DOMAIN/index.php" > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Welcome to $DOMAIN — Dhrubotara PKI</title>
    <style>
        body { margin: 0; padding: 36px 18px; background: #0b1120; color: #e5e7eb; font-family: system-ui, -apple-system, sans-serif; }
        .wrap { max-width: 780px; margin: auto; }
        .card { background: #111827; border: 1px solid #263248; border-radius: 12px; padding: 28px; box-shadow: 0 12px 32px rgba(0,0,0,0.4); }
        .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: rgba(52,211,153,0.15); color: #34d399; border: 1px solid rgba(52,211,153,0.35); margin-bottom: 12px; }
        h1 { margin: 0 0 10px; color: #fff; font-size: 24px; }
        p { color: #94a3b8; line-height: 1.55; }
        code { background: #050811; color: #38bdf8; padding: 2px 7px; border-radius: 5px; border: 1px solid #1e293b; }
        hr { margin: 22px 0; border: 0; border-top: 1px solid #263248; }
        .meta { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; font-size: 13px; }
        .meta div { background: #1a2335; border: 1px solid #263248; border-radius: 8px; padding: 12px; }
    </style>
</head>
<body>
    <div class="wrap">
        <div class="card">
            <span class="pill">TLS 1.2 / 1.3 Verified &bull; Two-Tier OpenSSL PKI</span>
            <h1>Welcome to <?php echo htmlspecialchars(\$_SERVER['HTTP_HOST']); ?></h1>
            <p>This website was dynamically provisioned with BIND9 authoritative DNS and an Apache2 HTTPS VirtualHost backed by Dhrubotara's PKI.</p>
            <hr>
            <div class="meta">
                <div><strong>Server IP</strong><br><code>$SERVER_IP</code></div>
                <div><strong>Deployment Time (UTC)</strong><br><code>$(date -u '+%Y-%m-%d %H:%M:%S UTC')</code></div>
            </div>
        </div>
    </div>
</body>
</html>
HTML

# 4. Create Apache VHost
sudo tee "/etc/apache2/sites-available/$DOMAIN-ssl.conf" > /dev/null << APACHE
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN
    Redirect permanent / https://$DOMAIN/
</VirtualHost>

<VirtualHost *:443>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN
    DocumentRoot /var/www/issued-sites/$DOMAIN
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/$DOMAIN.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    <Directory /var/www/issued-sites/$DOMAIN>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
APACHE

# 5. Configure BIND9 DNS
if ! grep -q "zone \"$DOMAIN\"" /etc/bind/named.conf.local; then
    echo "zone \"$DOMAIN\" { type master; file \"/etc/bind/db.$DOMAIN\"; };" | sudo tee -a /etc/bind/named.conf.local > /dev/null
fi

ZONE_SERIAL=$(date -u +%s)
sudo tee "/etc/bind/db.$DOMAIN" > /dev/null << ZONE
\$TTL 300
@   IN  SOA ns1.$DOMAIN. admin.$DOMAIN. (
        $ZONE_SERIAL ; Serial
        3600       ; Refresh
        900        ; Retry
        604800     ; Expire
        300        ; Negative Cache TTL
)
@   IN  NS  ns1.$DOMAIN.
ns1 IN  A   $SERVER_IP
@   IN  A   $SERVER_IP
*   IN  A   $SERVER_IP
ZONE

sudo named-checkconf
sudo named-checkzone "$DOMAIN" "/etc/bind/db.$DOMAIN" >/dev/null

# 6. Enable Services
sudo a2enmod ssl rewrite >/dev/null
sudo a2ensite "$DOMAIN-ssl.conf" >/dev/null
sudo apache2ctl configtest
sudo systemctl reload apache2
sudo systemctl reload named

echo -e "\n${GREEN}[OK] Deployment Complete!${NC}"
echo -e "The site is now live at: ${CYAN}https://$DOMAIN${NC}"
echo -e "\n${CYAN}NEXT STEP:${NC}"
echo "If your Client VM doesn't already forward $DOMAIN, run on Client VM:"
echo -e "${YELLOW}echo \"server=/$DOMAIN/$SERVER_IP\" | sudo tee /etc/dnsmasq.d/$DOMAIN.conf && sudo systemctl restart dnsmasq${NC}"
EOF

chmod +x ~/deploy_site.sh
