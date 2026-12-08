cat << 'EOF' > ~/deploy_site.sh
#!/usr/bin/env bash
# ==============================================================================
# Universal Dynamic Site Deployment Script
# Run this on the Server VM after issuing a certificate from the CA Portal.
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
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

# Expand tilde (~) if user typed it
KEY_PATH="${KEY_PATH/#\~/$HOME}"
PEM_PATH="${PEM_PATH/#\~/$HOME}"

# Validate files exist
if [[ ! -f "$KEY_PATH" ]]; then echo -e "${RED}Error: Key file not found at $KEY_PATH${NC}"; exit 1; fi
if [[ ! -f "$PEM_PATH" ]]; then echo -e "${RED}Error: PEM file not found at $PEM_PATH${NC}"; exit 1; fi

# Detect Server IP (Host-Only)
SERVER_IP=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)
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

# 3. Generate index.php
cat << HTML | sudo tee "/var/www/issued-sites/$DOMAIN/index.php" > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Welcome to $DOMAIN</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f6f9; margin: 40px; text-align: center; }
        .card { max-width: 600px; margin: auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        h1 { color: #2b6cb0; }
        .lock { font-size: 50px; margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="card">
        <div class="lock">🔒</div>
        <h1>Welcome to <?php echo htmlspecialchars(\$_SERVER['HTTP_HOST']); ?></h1>
        <p style="font-size: 18px;">This website was dynamically deployed and is secured with a valid PKI certificate.</p>
        <hr style="margin: 30px 0; border: 0; border-top: 1px solid #e2e8f0;">
        <p><strong>Server IP:</strong> $SERVER_IP</p>
        <p><strong>Deployment Time:</strong> $(date -u '+%Y-%m-%d %H:%M:%S UTC')</p>
    </div>
</body>
</html>
HTML

# 4. Create Apache VHost
sudo tee "/etc/apache2/sites-available/$DOMAIN-ssl.conf" > /dev/null << APACHE
<VirtualHost *:80>
    ServerName $DOMAIN
    Redirect permanent / https://$DOMAIN/
</VirtualHost>

<VirtualHost *:443>
    ServerName $DOMAIN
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
# Check if zone already exists to avoid duplicates
if ! grep -q "zone \"$DOMAIN\"" /etc/bind/named.conf.local; then
    echo "zone \"$DOMAIN\" { type master; file \"/etc/bind/db.$DOMAIN\"; };" | sudo tee -a /etc/bind/named.conf.local > /dev/null
fi

sudo tee "/etc/bind/db.$DOMAIN" > /dev/null << ZONE
\$TTL 300
@   IN  SOA ns1.$DOMAIN. admin.$DOMAIN. (
        2026120801 ; Serial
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

# 6. Enable Services
sudo a2enmod ssl rewrite >/dev/null
sudo a2ensite "$DOMAIN-ssl.conf" >/dev/null
sudo systemctl reload apache2
sudo systemctl restart named

echo -e "\n${GREEN}[OK] Deployment Complete!${NC}"
echo -e "The site is now live at: ${CYAN}https://$DOMAIN${NC}"
echo -e "\n${CYAN}NEXT STEP:${NC}"
echo "Run this on your Client VM to allow it to resolve the new domain:"
echo -e "${YELLOW}echo \"server=/$DOMAIN/$SERVER_IP\" | sudo tee /etc/dnsmasq.d/$DOMAIN.conf${NC}"
echo -e "${YELLOW}sudo systemctl restart dnsmasq${NC}"

EOF

chmod +x ~/deploy_site.sh