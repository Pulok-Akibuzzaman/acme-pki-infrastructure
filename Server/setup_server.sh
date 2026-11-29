#!/usr/bin/env bash
# ==============================================================================
# CSE487 Server VM Automated Setup & Persistent Deployment Script (v7)
# Target OS: Debian 12/13, Ubuntu 22.04/24.04, Kali, Linux Mint (apt + systemd)
# Full Spec Compliance Upgrades in v7:
#  1. Explicit BIND9 A records for client & e2e-test -> CLIENT_IP (fixes ACME HTTP-01)
#  2. Multi-Tier OCSP Responders (DV:8888, OV:8889, EV:8890) with -ndays 1 +
#     Apache2 OCSP Stapling (SSLUseStapling on) & OCSP Must-Staple support
#  3. Dedicated revoked certificate VirtualHost for https://local-demo.test
#     (Method 2 browser CRL SEC_ERROR_REVOKED_CERTIFICATE demonstration)
#  4. Real Python-generated /var/www/html/instructions.pdf + Web Portal upgrades:
#     - HCI risk warning & consent gate before remote key generation
#     - Cryptool-style tools (Keypair, Private->Public derive, Base64 Public decode,
#       CSR & Self-Signed Cert from existing key, Post-Issuance Apache/TLS guide)
#     - PGP Mutual Certification integrated into Web Portal (/var/lib/ca-portal/gnupg)
#  5. Deduplicated auto_defense.sh (prevents repeated UFW rules every 2s)
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "\n${CYAN}[STEP]${NC} $1"; }
ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
err()  { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

if [[ "$EUID" -eq 0 ]]; then
    err "Please run this script as your normal sudo user (e.g., pulok), NOT directly as root."
fi

if ! command -v apt &>/dev/null; then
    err "This script requires a Debian/Ubuntu-based system with 'apt'."
fi

echo -e "${CYAN}=================================================================${NC}"
echo -e "${CYAN}   CSE487 PKI, Login Portal, ACME, OCSP, PGP & Defense Installer ${NC}"
echo -e "${CYAN}=================================================================${NC}"
sudo -v

# Keep sudo alive while script runs
while true; do sudo -n true; sleep 60; kill -0 "$$" || exit; done 2>/dev/null &

# ==============================================================================
# INTERACTIVE PROMPTS
# ==============================================================================
echo ""
read -rp "1. Enter primary domain name [default: cse487.com]: " INPUT_DOMAIN
export DOMAIN="${INPUT_DOMAIN:-cse487.com}"

HOSTONLY_IP=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)
FIRST_IP=$(hostname -I | awk '{print $1}')
DETECTED_IP="${HOSTONLY_IP:-$FIRST_IP}"

echo ""
echo "2. Network Configuration:"
echo "   Detected active IPs: $(hostname -I)"
echo "   Selected Server IP:  ${DETECTED_IP:-none}"
read -rp "   Configure/modify static Host-Only IP via nmcli? (y/N) [default: N]: " CONFIG_STATIC
CONFIG_STATIC="${CONFIG_STATIC:-N}"

if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]]; then
    nmcli connection show || true
    read -rp "   Enter nmcli connection name [default: Wired connection 2]: " NM_CONN
    NM_CONN="${NM_CONN:-Wired connection 2}"
    read -rp "   Enter static Server IP [default: ${DETECTED_IP:-192.168.56.3}]: " INPUT_IP
    export SERVER_IP="${INPUT_IP:-${DETECTED_IP:-192.168.56.3}}"
else
    read -rp "   Confirm Server IP to bind in DNS/Certs/ACME [default: ${DETECTED_IP:-192.168.56.3}]: " INPUT_IP
    export SERVER_IP="${INPUT_IP:-${DETECTED_IP:-192.168.56.3}}"
fi

read -rp "   Enter Client VM Host-Only IP (for ACME DNS records) [default: 192.168.56.4]: " INPUT_CLIENT_IP
export CLIENT_IP="${INPUT_CLIENT_IP:-192.168.56.4}"

echo ""
while true; do
    read -rsp "3. Enter passphrase for Sub-CA private keys (min 4 chars) [default: cybersec123]: " SUBCA_PASS
    echo ""
    SUBCA_PASS="${SUBCA_PASS:-cybersec123}"
    [[ ${#SUBCA_PASS} -ge 4 ]] && break
    warn "Passphrase must be at least 4 characters."
done

while true; do
    read -rsp "4. Enter password for step-ca ACME server [default: cybersec123]: " STEP_PASS
    echo ""
    STEP_PASS="${STEP_PASS:-cybersec123}"
    [[ ${#STEP_PASS} -ge 4 ]] && break
    warn "Password must be at least 4 characters."
done

echo ""
echo "5. CA Web Portal Admin Login Credentials:"
read -rp "   Portal Admin Username [default: admin]: " PORTAL_ADMIN_USER
PORTAL_ADMIN_USER="${PORTAL_ADMIN_USER:-admin}"
while true; do
    read -rsp "   Portal Admin Password (min 4 chars) [default: admin123]: " PORTAL_ADMIN_PASS
    echo ""
    PORTAL_ADMIN_PASS="${PORTAL_ADMIN_PASS:-admin123}"
    [[ ${#PORTAL_ADMIN_PASS} -ge 4 ]] && break
    warn "Portal password must be at least 4 characters."
done

echo ""
echo "6. Server PGP Key Details (for Bonus 2 Mutual Certification):"
read -rp "   PGP Real Name [default: CSE487 Server]: " PGP_NAME
PGP_NAME="${PGP_NAME:-CSE487 Server}"
read -rp "   PGP Email Address [default: admin@$DOMAIN]: " PGP_EMAIL
PGP_EMAIL="${PGP_EMAIL:-admin@$DOMAIN}"
read -rsp "   PGP Key Passphrase (leave empty for passwordless demo key): " PGP_PASS
echo ""

echo ""
read -rp "7. Do you already have client-pgp.asc on this machine to sign now? (y/N) [default: N]: " HAS_CLIENT_PGP
CLIENT_PGP_PATH=""
if [[ "${HAS_CLIENT_PGP:-N}" =~ ^[Yy]$ ]]; then
    read -rp "   Enter full path to client-pgp.asc [default: $HOME/client-pgp.asc]: " CLIENT_PGP_PATH
    CLIENT_PGP_PATH="${CLIENT_PGP_PATH:-$HOME/client-pgp.asc}"
fi

echo ""
ok "Configuration locked: DOMAIN=$DOMAIN | SERVER_IP=$SERVER_IP | CLIENT_IP=$CLIENT_IP | USER=$USER"

# ==============================================================================
# PHASE 1: Base Hostname, /etc/hosts & System Updates
# ==============================================================================
log "Phase 1: Setting hostname to 'server' and updating packages..."
sudo hostnamectl set-hostname server
if ! grep -q "127.0.1.1.*server" /etc/hosts; then
    echo "127.0.1.1 server" | sudo tee -a /etc/hosts > /dev/null
fi
sudo apt update && sudo apt upgrade -y
ok "Phase 1 complete."

# ==============================================================================
# PHASE 2: Optional Static IP via NetworkManager
# ==============================================================================
if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]]; then
    log "Phase 2: Configuring static IP $SERVER_IP/24 on '$NM_CONN'..."
    sudo nmcli connection modify "$NM_CONN" ipv4.addresses "$SERVER_IP/24"
    sudo nmcli connection modify "$NM_CONN" ipv4.method manual
    sudo nmcli connection modify "$NM_CONN" ipv4.dns "127.0.0.1"
    sudo nmcli connection modify "$NM_CONN" ipv4.ignore-auto-dns yes
    sudo nmcli connection up "$NM_CONN"
    ok "Static IP $SERVER_IP configured."
else
    log "Phase 2: Keeping active IP ($SERVER_IP)."
fi

# ==============================================================================
# PHASE 3: Apache2, BIND9 DNS (with Forwarders & Client ACME Records) & OpenSSH
# ==============================================================================
log "Phase 3: Installing and configuring Apache2, BIND9 DNS, and OpenSSH..."
sudo apt install -y apache2 curl bind9 bind9-utils bind9-doc bind9-dnsutils openssh-server libnss3-tools python3
sudo systemctl enable --now apache2 ssh
sudo systemctl enable --now named 2>/dev/null || sudo systemctl start named

sudo tee /etc/bind/named.conf.options > /dev/null << 'EOF'
options {
    directory "/var/cache/bind";

    forwarders {
        8.8.8.8;
        1.1.1.1;
    };

    dnssec-validation no;
    listen-on { any; };
    listen-on-v6 { any; };
    allow-query { any; };
    recursion yes;
};
EOF

IFS='.' read -r OCT1 OCT2 OCT3 OCT4 <<< "$SERVER_IP"
IFS='.' read -r COCT1 COCT2 COCT3 COCT4 <<< "$CLIENT_IP"
REV_ZONE="${OCT3}.${OCT2}.${OCT1}"

sudo tee /etc/bind/named.conf.local > /dev/null << EOF
zone "$DOMAIN" {
    type master;
    file "/etc/bind/db.$DOMAIN";
};
zone "local-demo.test" {
    type master;
    file "/etc/bind/db.local-demo.test";
};
zone "${REV_ZONE}.in-addr.arpa" {
    type master;
    file "/etc/bind/db.${OCT1}.${OCT2}.${OCT3}";
};
EOF

sudo tee "/etc/bind/db.$DOMAIN" > /dev/null << EOF
\$TTL 604800
@   IN  SOA ns1.$DOMAIN. admin.$DOMAIN. (
            6       ; Serial
            604800  ; Refresh
            86400   ; Retry
            2419200 ; Expire
            604800 ); Negative Cache TTL
;
@        IN  NS  ns1.$DOMAIN.
ns1      IN  A   $SERVER_IP
@        IN  A   $SERVER_IP
client   IN  A   $CLIENT_IP
e2e-test IN  A   $CLIENT_IP
*        IN  A   $SERVER_IP
EOF

sudo tee /etc/bind/db.local-demo.test > /dev/null << EOF
\$TTL 604800
@   IN  SOA ns1.local-demo.test. admin.local-demo.test. (
            6       ; Serial
            604800  ; Refresh
            86400   ; Retry
            2419200 ; Expire
            604800 ); Negative Cache TTL
;
@   IN  NS  ns1.local-demo.test.
ns1 IN  A   $SERVER_IP
@   IN  A   $SERVER_IP
www IN  A   $SERVER_IP
EOF

sudo tee "/etc/bind/db.${OCT1}.${OCT2}.${OCT3}" > /dev/null << EOF
\$TTL 604800
@   IN  SOA ns1.$DOMAIN. admin.$DOMAIN. (
            6       ; Serial
            604800  ; Refresh
            86400   ; Retry
            2419200 ; Expire
            604800 ); Negative Cache TTL
;
@       IN  NS  ns1.$DOMAIN.
$OCT4   IN  PTR server.$DOMAIN.
EOF

if [[ "${COCT1}.${COCT2}.${COCT3}" == "${OCT1}.${OCT2}.${OCT3}" && "$COCT4" != "$OCT4" ]]; then
    echo "$COCT4   IN  PTR client.$DOMAIN." | sudo tee -a "/etc/bind/db.${OCT1}.${OCT2}.${OCT3}" > /dev/null
fi

sudo named-checkconf
sudo systemctl restart named

if command -v nmcli &>/dev/null; then
    while IFS= read -r CONN_NAME; do
        [[ -z "$CONN_NAME" || "$CONN_NAME" == "lo" ]] && continue
        sudo nmcli connection modify "$CONN_NAME" ipv4.dns "127.0.0.1" 2>/dev/null || true
        sudo nmcli connection modify "$CONN_NAME" ipv4.ignore-auto-dns yes 2>/dev/null || true
        sudo nmcli connection up "$CONN_NAME" 2>/dev/null || true
    done < <(nmcli -t -f NAME connection show --active)
fi
echo -e "search $DOMAIN\nnameserver 127.0.0.1" | sudo tee /etc/resolv.conf > /dev/null

ok "Apache2, BIND9 (named: $DOMAIN -> $SERVER_IP, client -> $CLIENT_IP), and local DNS resolver active."

# ==============================================================================
# PHASE 4: Two-Tier PKI (RootCA + DV, OV, EV Sub-CAs — Per-Tier OCSP Ports)
# ==============================================================================
log "Phase 4: Building Two-Tier PKI Hierarchy in $HOME/pki..."
if [[ -d "$HOME/pki" ]]; then
    sudo chmod -R u+w "$HOME/pki" 2>/dev/null || true
    rm -rf "$HOME/pki"
fi
sudo rm -f /var/lib/ca-portal/portal.db

mkdir -p "$HOME/pki"/{rootca,dvsubca,ovsubca,evsubca}/{certs,crl,newcerts,private}
chmod 700 "$HOME/pki"/*/private
touch "$HOME/pki"/{rootca,dvsubca,ovsubca,evsubca}/index.txt
echo "unique_subject = no" | tee "$HOME/pki"/{rootca,dvsubca,ovsubca,evsubca}/index.txt.attr > /dev/null
echo 1000 | tee "$HOME/pki"/{rootca,dvsubca,ovsubca,evsubca}/{serial,crlnumber} > /dev/null

openssl req -x509 -sha256 -days 3650 -newkey rsa:4096 -nodes \
  -keyout "$HOME/pki/rootca/private/rootca.key" \
  -out "$HOME/pki/rootca/certs/rootca.crt" \
  -subj "/C=BD/ST=Dhaka/L=Dhaka/O=ACME CA Bangladesh/CN=ACME RootCA"
chmod 400 "$HOME/pki/rootca/private/rootca.key"

cat << 'EOF' > "$HOME/pki/subca.ext"
[ v3_subca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
EOF

declare -A TIER_OCSP_PORT=( ["dv"]="8888" ["ov"]="8889" ["ev"]="8890" )

for TIER in dv ov ev; do
    UPPER_TIER=$(echo "$TIER" | tr '[:lower:]' '[:upper:]')
    OCSP_PORT="${TIER_OCSP_PORT[$TIER]}"

    openssl genrsa -aes256 -passout "pass:$SUBCA_PASS" \
      -out "$HOME/pki/${TIER}subca/private/${TIER}subca.key" 4096
    chmod 400 "$HOME/pki/${TIER}subca/private/${TIER}subca.key"

    openssl req -new \
      -key "$HOME/pki/${TIER}subca/private/${TIER}subca.key" \
      -passin "pass:$SUBCA_PASS" \
      -out "$HOME/pki/${TIER}subca/${TIER}subca.csr" \
      -subj "/C=BD/ST=Dhaka/O=ACME CA Bangladesh/CN=ACME ${UPPER_TIER}SubCA"

    openssl x509 -req \
      -in "$HOME/pki/${TIER}subca/${TIER}subca.csr" \
      -CA "$HOME/pki/rootca/certs/rootca.crt" \
      -CAkey "$HOME/pki/rootca/private/rootca.key" \
      -CAcreateserial \
      -out "$HOME/pki/${TIER}subca/certs/${TIER}subca.crt" \
      -days 3650 -sha256 -extfile "$HOME/pki/subca.ext" -extensions v3_subca

    openssl rsa -in "$HOME/pki/${TIER}subca/private/${TIER}subca.key" -passin "pass:$SUBCA_PASS" \
      -out "$HOME/pki/${TIER}subca/private/${TIER}subca-nopass.key"

    cat << EOF > "$HOME/pki/${TIER}subca/openssl.cnf"
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = $HOME/pki/${TIER}subca
certs = \$dir/certs
crl_dir = \$dir/crl
new_certs_dir = \$dir/newcerts
database = \$dir/index.txt
serial = \$dir/serial
crlnumber = \$dir/crlnumber
private_key = \$dir/private/${TIER}subca-nopass.key
certificate = \$dir/certs/${TIER}subca.crt
default_md = sha256
default_days = 365
default_crl_days = 30
preserve = no
unique_subject = no
policy = policy_loose
copy_extensions = copy
x509_extensions = usr_cert

[ policy_loose ]
countryName = optional
stateOrProvinceName = optional
localityName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional

[ usr_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:$OCSP_PORT
EOF
done
ok "Two-Tier PKI (RootCA + DV:8888, OV:8889, EV:8890 Sub-CAs) built."

# ==============================================================================
# PHASE 5: Wildcard SSL Cert (with OCSP Must-Staple) + Revoked local-demo.test
# ==============================================================================
log "Phase 5: Issuing Wildcard Certificate (*.$DOMAIN) & Revoked local-demo.test Cert..."
cat << EOF > "$HOME/pki/wildcard.ext"
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
tlsfeature = status_request
crlDistributionPoints = URI:http://$SERVER_IP/crl/dvsubca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888
subjectAltName = DNS:$DOMAIN, DNS:*.$DOMAIN, IP:$SERVER_IP, IP:127.0.0.1
EOF

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/wildcard-$DOMAIN.key" \
  -out "$HOME/pki/wildcard-$DOMAIN.csr" \
  -subj "/C=BD/ST=Dhaka/O=Example Org/CN=*.$DOMAIN"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -in "$HOME/pki/wildcard-$DOMAIN.csr" \
  -out "$HOME/pki/wildcard-$DOMAIN.crt" \
  -extfile "$HOME/pki/wildcard.ext" -batch

cat "$HOME/pki/wildcard-$DOMAIN.crt" \
    "$HOME/pki/dvsubca/certs/dvsubca.crt" \
    "$HOME/pki/rootca/certs/rootca.crt" \
    > "$HOME/pki/wildcard-$DOMAIN-chain.pem"

# Dedicated certificate for https://local-demo.test — immediately revoked for Method 2 demo
cat << EOF > "$HOME/pki/local-demo.ext"
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://$SERVER_IP/crl/dvsubca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888
subjectAltName = DNS:local-demo.test, DNS:www.local-demo.test
EOF

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/local-demo.test.key" \
  -out "$HOME/pki/local-demo.test.csr" \
  -subj "/C=BD/ST=Dhaka/O=Local Revocation Demo/CN=local-demo.test"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -in "$HOME/pki/local-demo.test.csr" \
  -out "$HOME/pki/local-demo.test.crt" \
  -extfile "$HOME/pki/local-demo.ext" -batch

cat "$HOME/pki/local-demo.test.crt" \
    "$HOME/pki/dvsubca/certs/dvsubca.crt" \
    "$HOME/pki/rootca/certs/rootca.crt" \
    > "$HOME/pki/local-demo.test-chain.pem"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -revoke "$HOME/pki/local-demo.test.crt" -crl_reason keyCompromise

ok "Wildcard certificate (with Must-Staple) & revoked local-demo.test certificate generated."

# ==============================================================================
# PHASE 6: Apache2 HTTPS (TLS 1.2/1.3 + OCSP Stapling) & Full CA Web Portal
# ==============================================================================
log "Phase 6: Configuring Apache2 TLS 1.2/1.3, OCSP Stapling, and Full CA Portal..."
sudo cp "$HOME/pki/wildcard-$DOMAIN-chain.pem" "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo cp "$HOME/pki/wildcard-$DOMAIN.key" "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chmod 644 "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo chmod 600 "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chown root:root "/etc/ssl/private/wildcard-$DOMAIN.key"

sudo cp "$HOME/pki/local-demo.test-chain.pem" "/etc/ssl/certs/local-demo.test-chain.pem"
sudo cp "$HOME/pki/local-demo.test.key" "/etc/ssl/private/local-demo.test.key"
sudo chmod 644 "/etc/ssl/certs/local-demo.test-chain.pem"
sudo chmod 600 "/etc/ssl/private/local-demo.test.key"
sudo chown root:root "/etc/ssl/private/local-demo.test.key"

sudo a2enmod ssl headers rewrite
sudo mkdir -p /var/www/html/crl /var/www/local-demo /var/lib/ca-portal /var/lib/ca-portal/gnupg
sudo cp "$HOME/pki/rootca/certs/rootca.crt" /var/www/html/RootCA.pem
sudo chmod 644 /var/www/html/RootCA.pem

cat << 'EOF' | sudo tee /var/www/local-demo/index.html > /dev/null
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Local Revoked Demo</title></head>
<body style="font-family:sans-serif;padding:40px;">
<h1>local-demo.test — Revoked Certificate Demonstration</h1>
<p>This site intentionally presents a certificate revoked in DVSubCA (<code>dvsubca.crl</code> / OCSP port 8888).</p>
<p>A properly configured Firefox/LibreWolf client using <code>policies.json</code> and <code>user.js</code> CRL testing will block this page with <code>SEC_ERROR_REVOKED_CERTIFICATE</code>.</p>
</body>
</html>
EOF

# Global OCSP Stapling cache configuration
sudo tee /etc/apache2/conf-available/ocsp-stapling.conf > /dev/null << 'EOF'
SSLStaplingCache "shmcb:${APACHE_RUN_DIR}/ssl_stapling(32768)"
SSLStaplingResponderTimeout 5
SSLStaplingReturnResponderErrors off
SSLStaplingFakeTryLater off
EOF
sudo a2enconf ocsp-stapling

# Redirect HTTP portal traffic to HTTPS while keeping public trust/revocation URLs on HTTP
sudo tee /etc/apache2/sites-available/000-default.conf > /dev/null << EOF
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias *.$DOMAIN local-demo.test www.local-demo.test
    DocumentRoot /var/www/html

    RewriteEngine On
    RewriteCond %{REQUEST_URI} !^/RootCA\.pem$
    RewriteCond %{REQUEST_URI} !^/ACMERootCA\.pem$
    RewriteCond %{REQUEST_URI} !^/server-pgp\.asc$
    RewriteCond %{REQUEST_URI} !^/crl/
    RewriteCond %{QUERY_STRING} !download=
    RewriteRule ^/(.*)$ https://%{HTTP_HOST}/\$1 [R=302,L]
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName $DOMAIN
    ServerAlias *.$DOMAIN
    DocumentRoot /var/www/html
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder off
    SSLUseStapling on
</VirtualHost>
EOF

sudo tee /etc/apache2/sites-available/local-demo.test-ssl.conf > /dev/null << 'EOF'
<VirtualHost *:443>
    ServerName local-demo.test
    ServerAlias www.local-demo.test
    DocumentRoot /var/www/local-demo
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/local-demo.test-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/local-demo.test.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder off
    SSLUseStapling off
</VirtualHost>
EOF

sudo a2ensite "$DOMAIN-ssl.conf" local-demo.test-ssl.conf
sudo apt install -y php libapache2-mod-php php-sqlite3

# Generate a real, valid PDF file for /var/www/html/instructions.pdf
sudo python3 - "$DOMAIN" "$SERVER_IP" << 'PYEOF'
import sys

domain = sys.argv[1]
server_ip = sys.argv[2]

lines = [
    "ACME CA Bangladesh - SSL Certificate Installation & Verification Guide",
    "======================================================================",
    f"Primary Domain: {domain}   |   Server IP: {server_ip}",
    "",
    "1. RECOMMENDED: Generate Private Key & CSR Locally on Your Own Device",
    "   Never generate production private keys on a remote web server.",
    "   Run on your trusted device:",
    f"     openssl req -new -newkey rsa:2048 -nodes -keyout site.key -out site.csr \\",
    f"       -subj \"/C=BD/ST=Dhaka/O=MyOrg/CN=www.{domain}\" \\",
    f"       -addext \"subjectAltName = DNS:{domain}, DNS:*.{domain}\"",
    "   Encrypt private key with AES-256:",
    "     openssl pkey -in site.key -aes256 -out site-encrypted.key",
    "",
    "2. INSTALL SIGNED CERTIFICATE CHAIN & PRIVATE KEY ON APACHE2",
    "   Copy files into standard Debian/Ubuntu SSL paths and lock permissions:",
    "     sudo cp site-chain.pem /etc/ssl/certs/site-chain.pem",
    "     sudo chmod 644 /etc/ssl/certs/site-chain.pem",
    "     sudo cp site.key /etc/ssl/private/site.key",
    "     sudo chmod 600 /etc/ssl/private/site.key",
    "     sudo chown root:root /etc/ssl/private/site.key",
    "",
    "3. CONFIGURE APACHE2 VIRTUALHOST (/etc/apache2/sites-available/site-ssl.conf)",
    "   <VirtualHost *:443>",
    f"       ServerName {domain}",
    f"       ServerAlias *.{domain}",
    "       SSLEngine on",
    "       SSLCertificateFile /etc/ssl/certs/site-chain.pem",
    "       SSLCertificateKeyFile /etc/ssl/private/site.key",
    "       SSLProtocol -all +TLSv1.2 +TLSv1.3",
    "       SSLUseStapling on",
    "   </VirtualHost>",
    "   Enable & reload:",
    "     sudo a2enmod ssl && sudo a2ensite site-ssl.conf",
    "     sudo apache2ctl configtest && sudo systemctl restart apache2",
    "",
    "4. VERIFY TLS 1.2, TLS 1.3 & OCSP STAPLING FROM CLI",
    f"   openssl s_client -connect www.{domain}:443 -tls1_2 < /dev/null",
    f"   openssl s_client -connect www.{domain}:443 -tls1_3 -status < /dev/null",
    "",
    "5. VERIFY WITH WIRESHARK",
    "   - Capture on Host-Only NIC (e.g. enp0s8) and filter: ip.addr == " + server_ip,
    "   - Inspect TCP 3-way handshake, Client Hello, Server Hello, Certificate.",
    "   - For HTTPS decryption: export SSLKEYLOGFILE and set in Wireshark:",
    "     Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename"
]

def esc(s):
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

stream = "BT\n/F1 8.5 Tf\n36 762 Td\n13.5 TL\n" + "".join(f"({esc(l)}) Tj T*\n" for l in lines) + "ET\n"
stream_b = stream.encode("latin-1", "replace")

objs = [
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
    f"4 0 obj\n<< /Length {len(stream_b)} >>\nstream\n".encode("latin-1") + stream_b + b"endstream\nendobj\n",
    b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
]

pdf = bytearray(b"%PDF-1.4\n")
offsets = []
for obj in objs:
    offsets.append(len(pdf))
    pdf.extend(obj)

xref_pos = len(pdf)
pdf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin-1"))
for off in offsets:
    pdf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))

pdf.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))

with open("/var/www/html/instructions.pdf", "wb") as f:
    f.write(pdf)
PYEOF

sudo chmod 644 /var/www/html/instructions.pdf
sudo chown -R www-data:www-data /var/lib/ca-portal
sudo chmod 770 /var/lib/ca-portal
sudo chmod 700 /var/lib/ca-portal/gnupg
for TIER in dv ov ev; do
    sudo chown -R "$USER":www-data "$HOME/pki/${TIER}subca"
    sudo chmod -R 775 "$HOME/pki/${TIER}subca"
    sudo chmod 640 "$HOME/pki/${TIER}subca/private/${TIER}subca-nopass.key"
    openssl ca -config "$HOME/pki/${TIER}subca/openssl.cnf" -gencrl -out "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl"
    sudo cp "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl" "/var/www/html/crl/${TIER}subca.crl"
done
sudo chown -R "$USER":www-data /var/www/html/crl
sudo chmod -R 775 /var/www/html/crl

ADMIN_U_B64=$(printf '%s' "$PORTAL_ADMIN_USER" | base64 -w0)
ADMIN_P_B64=$(printf '%s' "$PORTAL_ADMIN_PASS" | base64 -w0)

sudo tee /var/www/html/index.php > /dev/null << EOF
<?php
session_start();

\$base_pki     = "$HOME/pki";
\$server_ip    = "$SERVER_IP";
\$lab_domain   = "$DOMAIN";
\$pgp_email    = "$PGP_EMAIL";
\$portal_gnupg = "/var/lib/ca-portal/gnupg";
\$rootca_crt   = @file_get_contents("\$base_pki/rootca/certs/rootca.crt") ?: "";
\$seed_admin_u = base64_decode("$ADMIN_U_B64");
\$seed_admin_p = base64_decode("$ADMIN_P_B64");
\$tiers = [
    'DV' => [
        'cnf'       => "\$base_pki/dvsubca/openssl.cnf",
        'index'     => "\$base_pki/dvsubca/index.txt",
        'newcerts'  => "\$base_pki/dvsubca/newcerts",
        'crl_out'   => "/var/www/html/crl/dvsubca.crl",
        'crl_url'   => "http://\$server_ip/crl/dvsubca.crl",
        'ocsp_url'  => "http://\$server_ip:8888",
        'subca'     => @file_get_contents("\$base_pki/dvsubca/certs/dvsubca.crt") ?: ""
    ],
    'OV' => [
        'cnf'       => "\$base_pki/ovsubca/openssl.cnf",
        'index'     => "\$base_pki/ovsubca/index.txt",
        'newcerts'  => "\$base_pki/ovsubca/newcerts",
        'crl_out'   => "/var/www/html/crl/ovsubca.crl",
        'crl_url'   => "http://\$server_ip/crl/ovsubca.crl",
        'ocsp_url'  => "http://\$server_ip:8889",
        'subca'     => @file_get_contents("\$base_pki/ovsubca/certs/ovsubca.crt") ?: ""
    ],
    'EV' => [
        'cnf'       => "\$base_pki/evsubca/openssl.cnf",
        'index'     => "\$base_pki/evsubca/index.txt",
        'newcerts'  => "\$base_pki/evsubca/newcerts",
        'crl_out'   => "/var/www/html/crl/evsubca.crl",
        'crl_url'   => "http://\$server_ip/crl/evsubca.crl",
        'ocsp_url'  => "http://\$server_ip:8890",
        'subca'     => @file_get_contents("\$base_pki/evsubca/certs/evsubca.crt") ?: ""
    ]
];
EOF

sudo tee -a /var/www/html/index.php > /dev/null << 'EOF'

// Public CA / CRL downloads
if (isset($_GET['download'])) {
    $dl = $_GET['download'];
    if ($dl === 'rootca') {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="rootca.crt"');
        echo $rootca_crt;
        exit;
    }
    foreach (['dvsubca' => 'DV', 'ovsubca' => 'OV', 'evsubca' => 'EV'] as $k => $t) {
        if ($dl === $k) {
            header('Content-Type: application/x-pem-file');
            header("Content-Disposition: attachment; filename=\"{$k}.crt\"");
            echo $tiers[$t]['subca'];
            exit;
        }
    }
}

$db = new PDO('sqlite:/var/lib/ca-portal/portal.db');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec("CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user'
)");
$db->exec("CREATE TABLE IF NOT EXISTS user_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    serial TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    tier TEXT NOT NULL,
    cn TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(tier, serial)
)");

$stmt = $db->prepare("SELECT COUNT(*) FROM users WHERE username = ?");
$stmt->execute([$seed_admin_u]);
if ((int)$stmt->fetchColumn() === 0) {
    $ins = $db->prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')");
    $ins->execute([$seed_admin_u, password_hash($seed_admin_p, PASSWORD_DEFAULT)]);
}

$auth_msg      = "";
$msg           = "";
$chain_out     = "";
$gen_key       = "";
$gen_pub       = "";
$gen_csr       = "";
$gen_self      = "";
$util_out      = "";
$util_label    = "";
$decoded_info  = "";
$issued_cn     = "cert";
$issued_tier   = "";
$pgp_out       = "";
$pgp_sigs      = "";

if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: index.php");
    exit;
}

if (isset($_POST['register'])) {
    $u = trim($_POST['reg_user'] ?? '');
    $p = $_POST['reg_pass'] ?? '';
    if (strlen($u) < 3 || strlen($p) < 4) {
        $auth_msg = "Username must be at least 3 chars and password at least 4 chars.";
    } else {
        try {
            $ins = $db->prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')");
            $ins->execute([$u, password_hash($p, PASSWORD_DEFAULT)]);
            $auth_msg = "Account '$u' created! Please log in.";
        } catch (Exception $e) {
            $auth_msg = "Username '$u' is already taken.";
        }
    }
}

if (isset($_POST['login'])) {
    $u = trim($_POST['log_user'] ?? '');
    $p = $_POST['log_pass'] ?? '';
    $stmt = $db->prepare("SELECT id, username, password_hash, role FROM users WHERE username = ?");
    $stmt->execute([$u]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($row && password_verify($p, $row['password_hash'])) {
        $_SESSION['user_id']  = (int)$row['id'];
        $_SESSION['username'] = $row['username'];
        $_SESSION['role']     = $row['role'];
        header("Location: index.php");
        exit;
    } else {
        $auth_msg = "Invalid username or password.";
    }
}

$logged_in = isset($_SESSION['user_id']);
$uid       = $_SESSION['user_id'] ?? 0;
$uname     = $_SESSION['username'] ?? '';
$urole     = $_SESSION['role'] ?? 'user';

if ($logged_in && isset($_POST['accept_keygen_risk'])) {
    $_SESSION['risk_accepted'] = true;
}
if ($logged_in && isset($_POST['reset_keygen_risk'])) {
    unset($_SESSION['risk_accepted']);
}
$risk_accepted = !empty($_SESSION['risk_accepted']);

function sanitize_dn_val($val, $fallback = '') {
    $v = trim(str_replace(["'", '"', "/", "\n", "\r", "\\"], "", $val));
    return $v !== '' ? $v : $fallback;
}

function build_san_line($san_raw, $fallback_cn = '') {
    $san_list = [];
    if (trim($san_raw) !== '') {
        foreach (explode(',', $san_raw) as $item) {
            $item = trim($item);
            if ($item !== '') {
                if (strpos($item, ':') !== false) {
                    $san_list[] = $item;
                } else {
                    $san_list[] = filter_var($item, FILTER_VALIDATE_IP) ? "IP:$item" : "DNS:$item";
                }
            }
        }
    } elseif ($fallback_cn !== '') {
        $san_list[] = filter_var($fallback_cn, FILTER_VALIDATE_IP) ? "IP:$fallback_cn" : "DNS:$fallback_cn";
    }
    return !empty($san_list) ? implode(', ', array_unique($san_list)) : '';
}

// 1A. Workbench: Generate Key Pair (+ optional CSR / Self-Signed Cert) — never stored on server
if ($logged_in && $risk_accepted && isset($_POST['gen_workbench'])) {
    $safe_cn    = sanitize_dn_val($_POST['cn'] ?? '', "*.$lab_domain");
    $safe_org   = sanitize_dn_val($_POST['org'] ?? '', 'ACME Subscriber');
    $safe_email = sanitize_dn_val($_POST['email'] ?? '', '');
    $issued_cn  = preg_replace('/[^a-zA-Z0-9._-]/', '_', $safe_cn);
    $alg        = $_POST['alg'] ?? 'RSA2048';
    $mode       = $_POST['out_mode'] ?? 'key_csr';
    $pass       = $_POST['key_pass'] ?? '';
    $days       = max(1, min(3650, (int)($_POST['days'] ?? 365)));
    $san_raw    = trim($_POST['san_gen'] ?? '');

    $tmp_k   = tempnam(sys_get_temp_dir(), 'wk');
    $tmp_pub = tempnam(sys_get_temp_dir(), 'wpub');
    $tmp_c   = tempnam(sys_get_temp_dir(), 'wc');
    $tmp_s   = tempnam(sys_get_temp_dir(), 'ws');
    $tmp_ext = tempnam(sys_get_temp_dir(), 'wext');

    if ($alg === 'ECC') {
        shell_exec("openssl ecparam -name prime256v1 -genkey -noout -out " . escapeshellarg($tmp_k) . " 2>&1");
    } elseif ($alg === 'RSA4096') {
        shell_exec("openssl genrsa -out " . escapeshellarg($tmp_k) . " 4096 2>&1");
    } else {
        shell_exec("openssl genrsa -out " . escapeshellarg($tmp_k) . " 2048 2>&1");
    }

    shell_exec("openssl pkey -in " . escapeshellarg($tmp_k) . " -pubout -out " . escapeshellarg($tmp_pub) . " 2>/dev/null");
    $gen_pub = @file_get_contents($tmp_pub) ?: "";
    $decoded_info = shell_exec("openssl pkey -pubin -in " . escapeshellarg($tmp_pub) . " -text -noout 2>&1");

    $subj = "/C=BD/ST=Dhaka/O=$safe_org/CN=$safe_cn";
    if ($safe_email !== '') $subj .= "/emailAddress=$safe_email";

    $san_str = build_san_line($san_raw, $safe_cn);
    $ext_txt = "basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\n";
    if ($san_str !== '') $ext_txt .= "subjectAltName = $san_str\n";
    file_put_contents($tmp_ext, $ext_txt);

    if ($mode === 'key_csr') {
        shell_exec("openssl req -new -key " . escapeshellarg($tmp_k) . " -out " . escapeshellarg($tmp_c)
                 . " -subj " . escapeshellarg($subj)
                 . ($san_str !== '' ? " -addext " . escapeshellarg("subjectAltName = $san_str") : "") . " 2>&1");
        $gen_csr = @file_get_contents($tmp_c) ?: "";
    } elseif ($mode === 'key_self') {
        shell_exec("openssl req -new -x509 -days $days -key " . escapeshellarg($tmp_k)
                 . " -out " . escapeshellarg($tmp_s)
                 . " -subj " . escapeshellarg($subj)
                 . " -extfile " . escapeshellarg($tmp_ext) . " 2>&1");
        $gen_self = @file_get_contents($tmp_s) ?: "";
        $decoded_info .= "\n--- Self-Signed Certificate ---\n"
                       . shell_exec("openssl x509 -in " . escapeshellarg($tmp_s) . " -text -noout 2>&1");
    }

    if ($pass !== '') {
        $gen_key = shell_exec("openssl pkey -in " . escapeshellarg($tmp_k) . " -aes256 -passout " . escapeshellarg("pass:$pass") . " 2>&1");
    } else {
        $gen_key = @file_get_contents($tmp_k) ?: "";
    }

    @unlink($tmp_k); @unlink($tmp_pub); @unlink($tmp_c); @unlink($tmp_s); @unlink($tmp_ext);
    $msg = "Generated $alg material for CN: $safe_cn (display-only; nothing stored on server).";
}

// 1B. Cryptool-style Utilities (Derive PubKey, Decode Base64 PubKey, CSR/Self-Signed from Private Key)
if ($logged_in && isset($_POST['run_key_util'])) {
    $action   = $_POST['util_action'] ?? 'decode_pub';
    $in_pem   = trim($_POST['util_pem'] ?? '');
    $in_pass  = $_POST['util_pass'] ?? '';
    $safe_cn  = sanitize_dn_val($_POST['util_cn'] ?? '', "site.$lab_domain");
    $safe_org = sanitize_dn_val($_POST['util_org'] ?? '', 'ACME Subscriber');
    $san_raw  = trim($_POST['util_san'] ?? '');
    $days     = max(1, min(3650, (int)($_POST['util_days'] ?? 365)));

    $tmp_in  = tempnam(sys_get_temp_dir(), 'uin');
    $tmp_out = tempnam(sys_get_temp_dir(), 'uout');
    $tmp_ext = tempnam(sys_get_temp_dir(), 'uext');

    if ($in_pem === '') {
        $msg = "Error: Please paste a PEM or Base64 key first.";
    } elseif ($action === 'decode_pub') {
        $pub_pem = $in_pem;
        if (strpos($pub_pem, 'BEGIN ') === false) {
            $clean_b64 = preg_replace('/\s+/', '', $pub_pem);
            $pub_pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split($clean_b64, 64, "\n") . "-----END PUBLIC KEY-----\n";
        }
        file_put_contents($tmp_in, $pub_pem . "\n");
        $decoded_info = shell_exec("openssl pkey -pubin -in " . escapeshellarg($tmp_in) . " -text -noout 2>&1");
        $msg = "Decoded Public Key parameters (RSA modulus n / exponent e or ECC curve shown below).";
    } else {
        file_put_contents($tmp_in, $in_pem . "\n");
        $pass_arg = $in_pass !== '' ? " -passin " . escapeshellarg("pass:$in_pass") : " -passin pass:";
        if ($action === 'derive_pub') {
            $util_out = shell_exec("openssl pkey -in " . escapeshellarg($tmp_in) . $pass_arg . " -pubout 2>&1");
            file_put_contents($tmp_out, $util_out);
            $decoded_info = shell_exec("openssl pkey -pubin -in " . escapeshellarg($tmp_out) . " -text -noout 2>&1");
            $util_label = "Derived Public Key (PEM)";
            $msg = "Derived Public Key from pasted Private Key (not stored on server).";
        } elseif ($action === 'csr_from_key') {
            $san_str = build_san_line($san_raw, $safe_cn);
            $cmd = "openssl req -new -key " . escapeshellarg($tmp_in) . $pass_arg
                 . " -out " . escapeshellarg($tmp_out)
                 . " -subj " . escapeshellarg("/C=BD/ST=Dhaka/O=$safe_org/CN=$safe_cn")
                 . ($san_str !== '' ? " -addext " . escapeshellarg("subjectAltName = $san_str") : "") . " 2>&1";
            $cmd_out = shell_exec($cmd);
            if (file_exists($tmp_out) && filesize($tmp_out) > 0) {
                $gen_csr = file_get_contents($tmp_out);
                $util_out = $gen_csr;
                $util_label = "Generated CSR (auto-filled into Step 2)";
                $decoded_info = shell_exec("openssl req -in " . escapeshellarg($tmp_out) . " -text -noout 2>&1");
                $msg = "Generated CSR from existing Private Key.";
            } else {
                $msg = "CSR generation failed:\n$cmd_out";
            }
        } elseif ($action === 'self_from_key') {
            $san_str = build_san_line($san_raw, $safe_cn);
            $ext_txt = "basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\n";
            if ($san_str !== '') $ext_txt .= "subjectAltName = $san_str\n";
            file_put_contents($tmp_ext, $ext_txt);
            $cmd = "openssl req -new -x509 -days $days -key " . escapeshellarg($tmp_in) . $pass_arg
                 . " -out " . escapeshellarg($tmp_out)
                 . " -subj " . escapeshellarg("/C=BD/ST=Dhaka/O=$safe_org/CN=$safe_cn")
                 . " -extfile " . escapeshellarg($tmp_ext) . " 2>&1";
            $cmd_out = shell_exec($cmd);
            if (file_exists($tmp_out) && filesize($tmp_out) > 0) {
                $util_out = file_get_contents($tmp_out);
                $util_label = "Generated Self-Signed Certificate";
                $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_out) . " -text -noout 2>&1");
                $msg = "Generated Self-Signed Certificate from existing Private Key.";
            } else {
                $msg = "Self-signed certificate generation failed:\n$cmd_out";
            }
        }
    }
    @unlink($tmp_in); @unlink($tmp_out); @unlink($tmp_ext);
}

// 2. Sign Submitted CSR using selected Sub-CA (DV, OV, or EV)
if ($logged_in && isset($_POST['submit_csr'])) {
    $tier = strtoupper($_POST['tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];

    $csr_pem     = trim($_POST['csr_pem'] ?? '');
    $san_input   = trim($_POST['san'] ?? '');
    $must_staple = !empty($_POST['must_staple']);

    if (empty($csr_pem)) {
        $msg = "Error: Please paste a valid PEM CSR.";
    } else {
        $tmp_csr = tempnam(sys_get_temp_dir(), 'csr');
        $tmp_crt = tempnam(sys_get_temp_dir(), 'crt');
        $tmp_ext = tempnam(sys_get_temp_dir(), 'ext');
        file_put_contents($tmp_csr, $csr_pem . "\n");

        $csr_subj = shell_exec("openssl req -in " . escapeshellarg($tmp_csr) . " -subject -noout 2>/dev/null");
        $csr_cn = "";
        if (preg_match('/CN\s*=\s*([^\n,\/]+)/', (string)$csr_subj, $cm)) {
            $csr_cn = trim($cm[1]);
            $issued_cn = preg_replace('/[^a-zA-Z0-9._-]/', '_', $csr_cn);
        }

        $san_str = build_san_line($san_input, $csr_cn);
        $ext_content = "basicConstraints = CA:FALSE\n"
                     . "keyUsage = critical, digitalSignature, keyEncipherment\n"
                     . "extendedKeyUsage = serverAuth, clientAuth\n"
                     . "subjectKeyIdentifier = hash\n"
                     . "authorityKeyIdentifier = keyid,issuer\n"
                     . "crlDistributionPoints = URI:{$tcfg['crl_url']}\n"
                     . "authorityInfoAccess = OCSP;URI:{$tcfg['ocsp_url']}\n";
        if ($must_staple) {
            $ext_content .= "tlsfeature = status_request\n";
        }
        if ($san_str !== '') {
            $ext_content .= "subjectAltName = $san_str\n";
        }
        file_put_contents($tmp_ext, $ext_content);

        $cmd = "openssl ca -batch -config " . escapeshellarg($tcfg['cnf'])
             . " -in " . escapeshellarg($tmp_csr)
             . " -out " . escapeshellarg($tmp_crt)
             . " -extfile " . escapeshellarg($tmp_ext) . " 2>&1";
        $out = shell_exec($cmd);

        if (file_exists($tmp_crt) && filesize($tmp_crt) > 0) {
            $leaf_crt = file_get_contents($tmp_crt);
            $chain_out = trim($leaf_crt) . "\n" . trim($tcfg['subca']) . "\n" . trim($rootca_crt) . "\n";
            $issued_tier = $tier;
            $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

            $serial_raw = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
            $serial_hex = strtoupper(str_replace("serial=", "", $serial_raw));
            $subj_raw   = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));

            if (!empty($serial_hex)) {
                $ins = $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, created_at) VALUES (?, ?, ?, ?, ?)");
                $ins->execute([$serial_hex, $uid, $tier, $subj_raw, gmdate('Y-m-d H:i:s') . ' UTC']);
            }
            $msg = "Certificate (Serial: $serial_hex) issued to user '$uname' under $tier Sub-CA.";
        } else {
            $msg = "Signing failed:\n" . htmlspecialchars((string)$out);
        }
        @unlink($tmp_csr); @unlink($tmp_crt); @unlink($tmp_ext);
    }
}

// 3A. One-Click Revoke
if ($logged_in && isset($_POST['revoke_serial'])) {
    $serial = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_POST['revoke_serial']));
    $tier   = strtoupper($_POST['cert_tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];
    $cert_file = "{$tcfg['newcerts']}/$serial.pem";

    $chk = $db->prepare("SELECT user_id FROM user_certs WHERE serial = ? AND tier = ?");
    $chk->execute([$serial, $tier]);
    $owner_id = $chk->fetchColumn();

    if ($urole !== 'admin' && (int)$owner_id !== (int)$uid) {
        $msg = "Access Denied: You can only revoke certificates issued by your account.";
    } elseif (!empty($serial) && file_exists($cert_file)) {
        $rev_out = shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -revoke " . escapeshellarg($cert_file) . " -crl_reason keyCompromise 2>&1");
        $crl_gen = shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -gencrl -out " . escapeshellarg($tcfg['crl_out']) . " 2>&1");
        $msg = "Certificate $serial ($tier) revoked by '$uname' and CRL updated.\n$rev_out $crl_gen";
    } else {
        $msg = "Error: Certificate file for serial $serial under $tier Sub-CA not found.";
    }
}

// 3B. One-Click Renew
if ($logged_in && isset($_POST['renew_serial'])) {
    $old_serial = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_POST['renew_serial']));
    $tier       = strtoupper($_POST['cert_tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];
    $old_cert_file = "{$tcfg['newcerts']}/$old_serial.pem";

    $chk = $db->prepare("SELECT user_id FROM user_certs WHERE serial = ? AND tier = ?");
    $chk->execute([$old_serial, $tier]);
    $owner_id = $chk->fetchColumn();

    if ($urole !== 'admin' && (int)$owner_id !== (int)$uid) {
        $msg = "Access Denied: You can only renew certificates issued by your account.";
    } elseif (!empty($old_serial) && file_exists($old_cert_file)) {
        $x509_txt = (string)shell_exec("openssl x509 -in " . escapeshellarg($old_cert_file) . " -text -noout 2>/dev/null");

        $cn = $lab_domain;
        if (preg_match('/Subject:.*CN\s*=\s*([^\n,\/]+)/', $x509_txt, $m)) {
            $cn = trim($m[1]);
        }
        $issued_cn = preg_replace('/[^a-zA-Z0-9._-]/', '_', $cn);

        $san_line = "";
        if (preg_match('/X509v3 Subject Alternative Name:\s*\n\s*([^\n]+)/', $x509_txt, $sm)) {
            $raw_sans = str_replace("IP Address:", "IP:", trim($sm[1]));
            $san_line = "subjectAltName = $raw_sans\n";
        }
        $had_must_staple = (strpos($x509_txt, 'TLS Feature:') !== false);

        $tmp_k   = tempnam(sys_get_temp_dir(), 'rk');
        $tmp_csr = tempnam(sys_get_temp_dir(), 'rcsr');
        $tmp_crt = tempnam(sys_get_temp_dir(), 'rcrt');
        $tmp_ext = tempnam(sys_get_temp_dir(), 'rext');

        shell_exec("openssl genrsa -out " . escapeshellarg($tmp_k) . " 2048 2>&1");
        $safe_cn = sanitize_dn_val($cn, $lab_domain);
        shell_exec("openssl req -new -key " . escapeshellarg($tmp_k) . " -out " . escapeshellarg($tmp_csr)
                 . " -subj " . escapeshellarg("/C=BD/ST=Dhaka/O=ACME Subscriber/CN=$safe_cn") . " 2>&1");

        $ext_content = "basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"
                     . "crlDistributionPoints = URI:{$tcfg['crl_url']}\n"
                     . "authorityInfoAccess = OCSP;URI:{$tcfg['ocsp_url']}\n"
                     . ($had_must_staple ? "tlsfeature = status_request\n" : "")
                     . $san_line;
        file_put_contents($tmp_ext, $ext_content);

        $cmd = "openssl ca -batch -config " . escapeshellarg($tcfg['cnf'])
             . " -in " . escapeshellarg($tmp_csr)
             . " -out " . escapeshellarg($tmp_crt)
             . " -extfile " . escapeshellarg($tmp_ext) . " 2>&1";
        $out = shell_exec($cmd);

        if (file_exists($tmp_crt) && filesize($tmp_crt) > 0) {
            $gen_key   = file_get_contents($tmp_k);
            $gen_csr   = file_get_contents($tmp_csr);
            $leaf_crt  = file_get_contents($tmp_crt);
            $chain_out = trim($leaf_crt) . "\n" . trim($tcfg['subca']) . "\n" . trim($rootca_crt) . "\n";
            $issued_tier = $tier;
            $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

            $new_ser_raw = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
            $new_serial  = strtoupper(str_replace("serial=", "", $new_ser_raw));
            $subj_raw    = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));

            if (!empty($new_serial)) {
                $ins = $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, created_at) VALUES (?, ?, ?, ?, ?)");
                $ins->execute([$new_serial, $uid, $tier, $subj_raw, gmdate('Y-m-d H:i:s') . ' UTC']);
            }

            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -revoke " . escapeshellarg($old_cert_file) . " 2>&1");
            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -gencrl -out " . escapeshellarg($tcfg['crl_out']) . " 2>&1");

            $msg = "Renewed $tier certificate $old_serial -> New Serial: $new_serial (old certificate revoked & CRL updated).";
        } else {
            $msg = "Renewal failed:\n" . htmlspecialchars((string)$out);
        }

        @unlink($tmp_k); @unlink($tmp_csr); @unlink($tmp_crt); @unlink($tmp_ext);
    } else {
        $msg = "Error: Original certificate file for serial $old_serial not found.";
    }
}

// 4. PGP Mutual Certification via Portal Keyring
if ($logged_in && isset($_POST['sign_client_pgp'])) {
    $client_asc  = trim($_POST['client_pgp_asc'] ?? '');
    $pgp_pass_in = $_POST['pgp_pass_in'] ?? '';
    if ($client_asc === '' || strpos($client_asc, 'BEGIN PGP PUBLIC KEY BLOCK') === false) {
        $msg = "Error: Please paste a valid ASCII-armored PGP public key block.";
    } else {
        $tmp_asc = tempnam(sys_get_temp_dir(), 'pgp');
        file_put_contents($tmp_asc, $client_asc . "\n");
        $g_env = "GNUPGHOME=" . escapeshellarg($portal_gnupg) . " gpg --batch --yes";
        $fpr_line = (string)shell_exec("$g_env --with-colons --import-options show-only --import " . escapeshellarg($tmp_asc) . " 2>/dev/null");
        $fpr = "";
        if (preg_match('/^fpr:::::::::([0-9A-F]+):/m', $fpr_line, $fm)) {
            $fpr = $fm[1];
        }
        $imp_out = shell_exec("$g_env --import " . escapeshellarg($tmp_asc) . " 2>&1");
        if ($fpr !== '') {
            $sign_out = shell_exec("$g_env --pinentry-mode loopback --passphrase " . escapeshellarg($pgp_pass_in) . " --quick-sign-key " . escapeshellarg($fpr) . " 2>&1");
            $pgp_out  = (string)shell_exec("$g_env --export -a " . escapeshellarg($fpr) . " 2>/dev/null");
            $pgp_sigs = (string)shell_exec("$g_env --list-sigs " . escapeshellarg($fpr) . " 2>&1");
            $msg = "PGP key ($fpr) imported and signed by Server PGP key ($pgp_email).\n$imp_out $sign_out";
        } else {
            $msg = "Could not extract PGP key fingerprint:\n$imp_out";
        }
        @unlink($tmp_asc);
    }
}

$server_pgp_pub = @file_get_contents("/var/www/html/server-pgp.asc") ?: "";

$owners = [];
$q = $db->query("SELECT uc.tier, uc.serial, u.username FROM user_certs uc JOIN users u ON uc.user_id = u.id");
foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
    $owners[$r['tier'] . ':' . strtoupper($r['serial'])] = $r['username'];
}

$records = [];
if ($logged_in) {
    foreach ($tiers as $tname => $tcfg) {
        if (file_exists($tcfg['index'])) {
            foreach (file($tcfg['index'], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                $parts = explode("\t", $line);
                if (count($parts) >= 6) {
                    $ser = strtoupper($parts[3]);
                    $owner_user = $owners["$tname:$ser"] ?? 'system/cli';
                    if ($urole === 'admin' || $owner_user === $uname) {
                        $records[] = [
                            'status'  => $parts[0],
                            'expiry'  => $parts[1],
                            'revoked' => $parts[2],
                            'serial'  => $ser,
                            'subject' => $parts[5],
                            'owner'   => $owner_user,
                            'tier'    => $tname
                        ];
                    }
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ACME CA Bangladesh — Subscriber &amp; Admin Portal</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f6f9; color: #222; margin: 20px; }
        .container { max-width: 1180px; margin: auto; }
        .card { background: #fff; padding: 20px; margin-bottom: 20px; border-radius: 6px; box-shadow: 0 1px 4px rgba(0,0,0,0.1); }
        .topbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
        h1, h2, h3 { margin-top: 0; color: #1a365d; }
        label { display: block; font-weight: bold; margin: 10px 0 4px; }
        input[type=text], input[type=password], input[type=number], select, textarea { width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; font-family: monospace; }
        input[type=checkbox] { width: auto; margin-right: 6px; }
        button, .btn { background: #2b6cb0; color: #fff; border: none; padding: 8px 13px; border-radius: 4px; cursor: pointer; text-decoration: none; display: inline-block; margin-top: 10px; font-size: 13px; }
        button:hover, .btn:hover { background: #2c5282; }
        .btn-renew { background: #2f855a; padding: 6px 11px; margin: 4px 4px 0 0; }
        .btn-renew:hover { background: #276749; }
        .btn-danger { background: #c53030; padding: 6px 11px; margin: 4px 4px 0 0; }
        .btn-danger:hover { background: #9b2c2c; }
        .btn-secondary { background: #4a5568; margin-top: 0; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        pre, textarea.out { background: #1e293b; color: #e2e8f0; padding: 12px; border-radius: 4px; overflow-x: auto; font-size: 12px; }
        .alert { background: #ebf8ff; border-left: 4px solid #3182ce; padding: 12px; margin-bottom: 20px; white-space: pre-wrap; }
        .danger-box { background: #fff5f5; border: 2px solid #c53030; border-radius: 6px; padding: 14px; margin-bottom: 14px; }
        .warn { background: #fffbeb; border-left: 4px solid #d69e2e; padding: 10px; margin-bottom: 12px; font-size: 13px; }
        .guide-box { background: #f0fff4; border-left: 4px solid #2f855a; padding: 16px; margin-bottom: 20px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background: #edf2f7; }
        .badge-v { color: #22543d; background: #c6f6d5; padding: 2px 6px; border-radius: 3px; font-weight: bold; }
        .badge-r { color: #742a2a; background: #fed7d7; padding: 2px 6px; border-radius: 3px; font-weight: bold; }
        .flow-step { display: inline-block; background: #edf2f7; border: 1px solid #cbd5e0; padding: 6px 10px; border-radius: 4px; margin: 4px 2px; font-size: 12px; font-weight: bold; }
    </style>
    <script>
    function dlText(elementId, filename) {
        const text = document.getElementById(elementId).value;
        const blob = new Blob([text], { type: 'application/x-pem-file' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = filename;
        a.click();
    }
    </script>
</head>
<body>
<div class="container">
    <div class="card">
        <div class="topbar">
            <div>
                <h1 style="margin-bottom:4px;">ACME CA Bangladesh — Multi-Domain PKI Portal</h1>
                <small>Public Trust Anchors (RootCA + DV / OV / EV Sub-CAs), CRLs, PGP &amp; Installation Docs</small>
            </div>
            <?php if ($logged_in): ?>
                <div>
                    Logged in as <strong><?= htmlspecialchars($uname) ?></strong> (<?= htmlspecialchars($urole) ?>)
                    &nbsp;<a class="btn btn-secondary" href="?logout=1">Logout</a>
                </div>
            <?php endif; ?>
        </div>
        <div>
            <a class="btn" href="?download=rootca">Root CA (.crt)</a>
            <a class="btn" href="?download=dvsubca">DV Sub-CA (.crt)</a>
            <a class="btn" href="?download=ovsubca">OV Sub-CA (.crt)</a>
            <a class="btn" href="?download=evsubca">EV Sub-CA (.crt)</a>
            <a class="btn" href="/crl/dvsubca.crl">DV CRL (.crl)</a>
            <a class="btn" href="/crl/ovsubca.crl">OV CRL (.crl)</a>
            <a class="btn" href="/crl/evsubca.crl">EV CRL (.crl)</a>
            <a class="btn" href="/server-pgp.asc">Server PGP (.asc)</a>
            <a class="btn" href="/instructions.pdf">Instructions (.pdf)</a>
        </div>
    </div>

    <?php if (!empty($auth_msg)): ?>
        <div class="alert"><?= htmlspecialchars($auth_msg) ?></div>
    <?php endif; ?>

    <?php if (!$logged_in): ?>
        <div class="grid">
            <div class="card">
                <h2>Subscriber Login</h2>
                <form method="post">
                    <label>Username</label>
                    <input type="text" name="log_user" placeholder="Enter username" required>
                    <label>Password</label>
                    <input type="password" name="log_pass" placeholder="Enter password" required>
                    <button type="submit" name="login">Sign In</button>
                </form>
            </div>
            <div class="card">
                <h2>Register New Subscriber Account</h2>
                <form method="post">
                    <label>Choose Username</label>
                    <input type="text" name="reg_user" placeholder="e.g., alice" required>
                    <label>Choose Password</label>
                    <input type="password" name="reg_pass" placeholder="Min 4 characters" required>
                    <button type="submit" name="register">Create Account</button>
                </form>
            </div>
        </div>
    <?php else: ?>
        <?php if (!empty($msg)): ?>
            <div class="alert"><?= htmlspecialchars($msg) ?></div>
        <?php endif; ?>

        <div class="grid">
            <div class="card">
                <h2>1. Key Pair, CSR &amp; Crypto Workbench</h2>
                <?php if (!$risk_accepted): ?>
                    <div class="danger-box">
                        <h3 style="color:#9b2c2c;margin-bottom:6px;">Security Warning: Remote Key Generation Risk</h3>
                        <p style="margin:0 0 8px;">Generating a private key on a remote website is <strong>poor security practice</strong>. Your private key should never leave a secure, trusted local device, and should always be encrypted with <strong>AES-256</strong>.</p>
                        <p style="margin:0 0 6px;"><strong>Recommended local command (run on your own computer):</strong></p>
                        <pre style="margin:6px 0;">openssl req -new -newkey rsa:2048 -nodes -keyout site.key -out site.csr \
  -subj "/C=BD/ST=Dhaka/O=MyOrg/CN=www.<?= htmlspecialchars($lab_domain) ?>" \
  -addext "subjectAltName = DNS:<?= htmlspecialchars($lab_domain) ?>, DNS:*.<?= htmlspecialchars($lab_domain) ?>"
openssl pkey -in site.key -aes256 -out site-encrypted.key</pre>
                        <form method="post" style="margin-top:8px;">
                            <button type="submit" name="accept_keygen_risk" class="btn-danger">I understand the risks, and still want to proceed anyway</button>
                        </form>
                    </div>
                <?php else: ?>
                    <div class="warn">
                        <strong>Notice:</strong> Display-only mode — keys are never saved on the server. Encrypt your private key with AES-256 and download locally.
                        <form method="post" style="display:inline;margin-left:8px;">
                            <button type="submit" name="reset_keygen_risk" class="btn-secondary" style="padding:2px 8px;font-size:11px;">Hide Warning Gate</button>
                        </form>
                    </div>
                    <form method="post">
                        <label>Output Mode</label>
                        <select name="out_mode">
                            <option value="key_csr">Key Pair + CSR</option>
                            <option value="key_only">Key Pair Only (Private + Derived Public)</option>
                            <option value="key_self">Key Pair + Self-Signed Certificate</option>
                        </select>
                        <label>Key Algorithm</label>
                        <select name="alg">
                            <option value="RSA2048">RSA (2048-bit)</option>
                            <option value="RSA4096">RSA (4096-bit)</option>
                            <option value="ECC">ECC (prime256v1 / P-256)</option>
                        </select>
                        <label>Domain Common Name (CN)</label>
                        <input type="text" name="cn" value="*.<?= htmlspecialchars($lab_domain) ?>" required>
                        <label>Organization (O) &amp; Email (optional)</label>
                        <input type="text" name="org" value="ACME Subscriber" style="margin-bottom:6px;">
                        <input type="text" name="email" placeholder="admin@<?= htmlspecialchars($lab_domain) ?>">
                        <label>SANs (optional, comma-separated) &amp; Validity Days (self-signed)</label>
                        <input type="text" name="san_gen" placeholder="e.g., <?= htmlspecialchars($lab_domain) ?>, *.<?= htmlspecialchars($lab_domain) ?>" style="margin-bottom:6px;">
                        <input type="number" name="days" value="365" min="1" max="3650">
                        <label>Private Key AES-256 Passphrase (Recommended)</label>
                        <input type="password" name="key_pass" placeholder="Leave blank for unencrypted key">
                        <button type="submit" name="gen_workbench">Generate (Display Only)</button>
                    </form>
                <?php endif; ?>

                <?php if (!empty($gen_key)): ?>
                    <label>Generated Private Key</label>
                    <textarea id="priv_key_box" class="out" rows="6" readonly><?= htmlspecialchars($gen_key) ?></textarea>
                    <button type="button" class="btn-renew" onclick="dlText('priv_key_box', '<?= htmlspecialchars($issued_cn) ?>.key')">Download Private Key (.key)</button>
                <?php endif; ?>
                <?php if (!empty($gen_pub)): ?>
                    <label>Derived Public Key</label>
                    <textarea id="pub_key_box" class="out" rows="4" readonly><?= htmlspecialchars($gen_pub) ?></textarea>
                <?php endif; ?>
                <?php if (!empty($gen_csr)): ?>
                    <label>Generated CSR (auto-filled in Step 2)</label>
                    <textarea id="csr_box" class="out" rows="5" readonly><?= htmlspecialchars($gen_csr) ?></textarea>
                    <button type="button" onclick="dlText('csr_box', '<?= htmlspecialchars($issued_cn) ?>.csr')">Download CSR (.csr)</button>
                <?php endif; ?>
                <?php if (!empty($gen_self)): ?>
                    <label>Generated Self-Signed Certificate</label>
                    <textarea id="self_crt_box" class="out" rows="6" readonly><?= htmlspecialchars($gen_self) ?></textarea>
                    <button type="button" class="btn-renew" onclick="dlText('self_crt_box', '<?= htmlspecialchars($issued_cn) ?>-selfsigned.crt')">Download Self-Signed (.crt)</button>
                <?php endif; ?>

                <hr style="margin:18px 0;border:0;border-top:1px solid #e2e8f0;">
                <h3>Crypto Utilities (Existing Key / Public Key Decoder)</h3>
                <form method="post">
                    <label>Operation</label>
                    <select name="util_action">
                        <option value="decode_pub">Decode Base64 / PEM Public Key (RSA e, n / ECC)</option>
                        <option value="derive_pub">Derive Public Key from Private Key</option>
                        <option value="csr_from_key">Generate CSR from Private Key</option>
                        <option value="self_from_key">Generate Self-Signed Cert from Private Key</option>
                    </select>
                    <label>Paste PEM Key or Raw Base64 Public Key</label>
                    <textarea name="util_pem" rows="4" placeholder="Paste -----BEGIN PUBLIC KEY----- (or raw Base64) or -----BEGIN PRIVATE KEY-----"></textarea>
                    <label>Private Key Passphrase (if encrypted)</label>
                    <input type="password" name="util_pass" placeholder="Leave blank if unencrypted or public key">
                    <label>CN / Organization / SANs / Days (for CSR or Self-Signed Cert)</label>
                    <input type="text" name="util_cn" value="app.<?= htmlspecialchars($lab_domain) ?>" style="margin-bottom:6px;">
                    <input type="text" name="util_org" value="ACME Subscriber" style="margin-bottom:6px;">
                    <input type="text" name="util_san" placeholder="Optional SANs (e.g. app.<?= htmlspecialchars($lab_domain) ?>)" style="margin-bottom:6px;">
                    <input type="number" name="util_days" value="365" min="1" max="3650">
                    <button type="submit" name="run_key_util">Run Utility</button>
                </form>
                <?php if (!empty($util_out)): ?>
                    <label><?= htmlspecialchars($util_label) ?></label>
                    <textarea class="out" rows="6" readonly><?= htmlspecialchars($util_out) ?></textarea>
                <?php endif; ?>
            </div>

            <div class="card">
                <h2>2. Submit CSR for Signing (DV / OV / EV)</h2>
                <form method="post">
                    <label>Validation Tier</label>
                    <select name="tier">
                        <option value="DV">Domain Validated (DV Sub-CA — OCSP :8888)</option>
                        <option value="OV">Organization Validated (OV Sub-CA — OCSP :8889)</option>
                        <option value="EV">Extended Validation (EV Sub-CA — OCSP :8890)</option>
                    </select>
                    <label>Subject Alternative Names (comma-separated domains/IPs)</label>
                    <input type="text" name="san" placeholder="e.g., <?= htmlspecialchars($lab_domain) ?>, *.<?= htmlspecialchars($lab_domain) ?>, IP:<?= htmlspecialchars($server_ip) ?>">
                    <label style="font-weight:normal;margin-top:8px;">
                        <input type="checkbox" name="must_staple" value="1"> Include <strong>OCSP Must-Staple</strong> extension (<code>tlsfeature = status_request</code>)
                    </label>
                    <label>PEM Certificate Signing Request (CSR)</label>
                    <textarea name="csr_pem" rows="9" placeholder="Paste any PEM CSR here or generate one on the left..."><?= htmlspecialchars($gen_csr) ?></textarea>
                    <button type="submit" name="submit_csr">Sign Certificate</button>
                </form>

                <?php if (!empty($chain_out)): ?>
                    <label>Issued Full Chain Bundle (Leaf + <?= htmlspecialchars($issued_tier) ?>SubCA + RootCA)</label>
                    <textarea id="chain_box" class="out" rows="9" readonly><?= htmlspecialchars($chain_out) ?></textarea>
                    <button type="button" class="btn-renew" onclick="dlText('chain_box', '<?= htmlspecialchars($issued_cn) ?>-chain.pem')">Download Full Chain (.pem)</button>
                <?php endif; ?>
            </div>
        </div>

        <?php if (!empty($chain_out)): ?>
            <div class="card guide-box">
                <h2>Post-Issuance Server Installation &amp; Verification Guide</h2>
                <div>
                    <span class="flow-step">1. Save .key &amp; -chain.pem</span> &rarr;
                    <span class="flow-step">2. Copy to /etc/ssl/</span> &rarr;
                    <span class="flow-step">3. chmod 600 &amp; 644</span> &rarr;
                    <span class="flow-step">4. Configure Apache TLS 1.2/1.3</span> &rarr;
                    <span class="flow-step">5. Verify CLI &amp; Wireshark</span>
                </div>
                <p style="margin-top:10px;"><strong>Security Reminder:</strong> Keep your private key encrypted with AES-256 when storing backups, and never share private keys over untrusted channels.</p>
                <pre><strong># Step A — Install files &amp; permissions on Apache2 Webserver:</strong>
sudo cp <?= htmlspecialchars($issued_cn) ?>-chain.pem /etc/ssl/certs/<?= htmlspecialchars($issued_cn) ?>-chain.pem
sudo chmod 644 /etc/ssl/certs/<?= htmlspecialchars($issued_cn) ?>-chain.pem
sudo cp <?= htmlspecialchars($issued_cn) ?>.key /etc/ssl/private/<?= htmlspecialchars($issued_cn) ?>.key
sudo chmod 600 /etc/ssl/private/<?= htmlspecialchars($issued_cn) ?>.key
sudo chown root:root /etc/ssl/private/<?= htmlspecialchars($issued_cn) ?>.key

<strong># Step B — Update /etc/apache2/sites-available/<?= htmlspecialchars($issued_cn) ?>-ssl.conf (TLS 1.2/1.3 + OCSP Stapling):</strong>
&lt;VirtualHost *:443&gt;
    ServerName <?= htmlspecialchars($lab_domain) ?>

    ServerAlias *.<?= htmlspecialchars($lab_domain) ?>

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/<?= htmlspecialchars($issued_cn) ?>-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/<?= htmlspecialchars($issued_cn) ?>.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLUseStapling on
&lt;/VirtualHost&gt;
sudo a2enmod ssl &amp;&amp; sudo a2ensite <?= htmlspecialchars($issued_cn) ?>-ssl.conf &amp;&amp; sudo apache2ctl configtest &amp;&amp; sudo systemctl restart apache2

<strong># Step C — Verify TLS 1.2, TLS 1.3 &amp; OCSP Stapling from CLI:</strong>
openssl s_client -connect www.<?= htmlspecialchars($lab_domain) ?>:443 -tls1_2 &lt; /dev/null
openssl s_client -connect www.<?= htmlspecialchars($lab_domain) ?>:443 -tls1_3 -status &lt; /dev/null

<strong># Step D — Verify in Wireshark:</strong>
Filter: ip.addr == <?= htmlspecialchars($server_ip) ?> &amp;&amp; tls  (inspect Client Hello, Server Hello, Certificate, and Encrypted Data)</pre>
                <a class="btn" href="/instructions.pdf">Download Full Instructions PDF</a>
            </div>
        <?php endif; ?>

        <?php if (!empty($decoded_info)): ?>
            <div class="card">
                <h2>OpenSSL Decoded Parameters (Key / CSR / Certificate)</h2>
                <pre><?= htmlspecialchars($decoded_info) ?></pre>
            </div>
        <?php endif; ?>

        <div class="card">
            <h2>3. <?= $urole === 'admin' ? 'All Issued Certificates (Admin View)' : 'My Issued Certificates (' . htmlspecialchars($uname) . ')' ?></h2>
            <table>
                <thead>
                    <tr>
                        <th>Status</th>
                        <th>Serial</th>
                        <th>Owner</th>
                        <th>Tier</th>
                        <th>Expiration (UTC)</th>
                        <th>Subject DN</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($records)): ?>
                        <tr><td colspan="7">No certificates issued under your account yet.</td></tr>
                    <?php else: ?>
                        <?php foreach (array_reverse($records) as $r): ?>
                            <tr>
                                <td><?= $r['status'] === 'V' ? '<span class="badge-v">Valid</span>' : '<span class="badge-r">Revoked</span>' ?></td>
                                <td><code><?= htmlspecialchars($r['serial']) ?></code></td>
                                <td><?= htmlspecialchars($r['owner']) ?></td>
                                <td><?= htmlspecialchars($r['tier']) ?></td>
                                <td><?= htmlspecialchars($r['expiry']) ?></td>
                                <td><?= htmlspecialchars($r['subject']) ?></td>
                                <td style="white-space:nowrap;">
                                    <?php if ($r['status'] === 'V'): ?>
                                        <form method="post" style="display:inline;margin:0;">
                                            <input type="hidden" name="renew_serial" value="<?= htmlspecialchars($r['serial']) ?>">
                                            <input type="hidden" name="cert_tier" value="<?= htmlspecialchars($r['tier']) ?>">
                                            <button type="submit" class="btn-renew" onclick="return confirm('Renew <?= htmlspecialchars($r['tier']) ?> certificate <?= htmlspecialchars($r['serial']) ?>?');">Renew</button>
                                        </form>
                                        <form method="post" style="display:inline;margin:0;">
                                            <input type="hidden" name="revoke_serial" value="<?= htmlspecialchars($r['serial']) ?>">
                                            <input type="hidden" name="cert_tier" value="<?= htmlspecialchars($r['tier']) ?>">
                                            <button type="submit" class="btn-danger" onclick="return confirm('Revoke <?= htmlspecialchars($r['tier']) ?> certificate <?= htmlspecialchars($r['serial']) ?>?');">Revoke</button>
                                        </form>
                                    <?php else: ?>
                                        Revoked at <?= htmlspecialchars($r['revoked']) ?>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <div class="card">
            <h2>4. PGP Web-of-Trust Mutual Certification</h2>
            <div class="grid">
                <div>
                    <label>Server PGP Public Key (<?= htmlspecialchars($pgp_email) ?>)</label>
                    <textarea id="server_pgp_box" class="out" rows="8" readonly><?= htmlspecialchars($server_pgp_pub) ?></textarea>
                    <button type="button" onclick="dlText('server_pgp_box', 'server-pgp.asc')">Download Server PGP Key (.asc)</button>
                </div>
                <div>
                    <form method="post">
                        <label>Paste Client PGP Public Key (.asc) to Mutually Sign</label>
                        <textarea name="client_pgp_asc" rows="7" placeholder="Paste -----BEGIN PGP PUBLIC KEY BLOCK----- from Client VM..."></textarea>
                        <label>Server PGP Passphrase (leave blank if passwordless demo key)</label>
                        <input type="password" name="pgp_pass_in" placeholder="Optional passphrase">
                        <button type="submit" name="sign_client_pgp">Import &amp; Sign Client PGP Key</button>
                    </form>
                </div>
            </div>
            <?php if (!empty($pgp_out)): ?>
                <label>Server-Signed Client PGP Public Key (Exported)</label>
                <textarea id="signed_pgp_box" class="out" rows="7" readonly><?= htmlspecialchars($pgp_out) ?></textarea>
                <button type="button" class="btn-renew" onclick="dlText('signed_pgp_box', 'client-pgp-signed.asc')">Download Signed PGP Key (.asc)</button>
                <label>PGP Signatures (`gpg --list-sigs`)</label>
                <pre><?= htmlspecialchars($pgp_sigs) ?></pre>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</div>
</body>
</html>
EOF

php -l /var/www/html/index.php
sudo apache2ctl configtest
ok "Apache2 HTTPS, OCSP Stapling, local-demo.test revoked site & Full CA Portal deployed."

# ==============================================================================
# PHASE 7: UFW Firewall & Suricata IDS
# ==============================================================================
log "Phase 7: Configuring UFW Firewall and Suricata IDS..."
sudo apt install -y ufw suricata
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 53
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8888/tcp
sudo ufw allow 8889/tcp
sudo ufw allow 8890/tcp
sudo ufw allow 9000/tcp
sudo ufw limit 22/tcp
sudo ufw logging medium
sudo ufw --force enable

sudo suricata-update || true
sudo systemctl enable --now suricata || true
ok "UFW Firewall and Suricata IDS active."

# ==============================================================================
# BONUS 1: step-ca ACME Server & 5-Minute Short-Lived Certificates
# ==============================================================================
log "Bonus 1: Installing step-cli & step-ca from GitHub Releases..."
if ! command -v step &>/dev/null || ! command -v step-ca &>/dev/null; then
    rm -f /tmp/step-cli_amd64.deb /tmp/step-ca_amd64.deb
    CLI_TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/smallstep/cli/releases/latest | awk -F'/' '{print $NF}')
    CA_TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/smallstep/certificates/releases/latest | awk -F'/' '{print $NF}')
    CLI_PATH=$(curl -fsSL "https://github.com/smallstep/cli/releases/expanded_assets/$CLI_TAG" | grep -oE '/smallstep/cli/releases/download/[^"]+amd64\.deb' | head -n 1)
    CA_PATH=$(curl -fsSL "https://github.com/smallstep/certificates/releases/expanded_assets/$CA_TAG" | grep -oE '/smallstep/certificates/releases/download/[^"]+amd64\.deb' | head -n 1)

    curl -fL -o /tmp/step-cli_amd64.deb "https://github.com${CLI_PATH}"
    curl -fL -o /tmp/step-ca_amd64.deb "https://github.com${CA_PATH}"
    sudo dpkg -i /tmp/step-cli_amd64.deb /tmp/step-ca_amd64.deb
    rm -f /tmp/step-cli_amd64.deb /tmp/step-ca_amd64.deb
fi

mkdir -p "$HOME/.step"
echo "$STEP_PASS" > "$HOME/.step/password.txt"
chmod 600 "$HOME/.step/password.txt"

if [[ ! -f "$HOME/.step/config/ca.json" ]] || ! grep -q "\"$SERVER_IP\"" "$HOME/.step/config/ca.json" || ! grep -q "\"$DOMAIN\"" "$HOME/.step/config/ca.json"; then
    sudo systemctl stop step-ca 2>/dev/null || true
    pkill -f "step-ca" 2>/dev/null || true
    rm -rf "$HOME/.step/certs" "$HOME/.step/config" "$HOME/.step/db" "$HOME/.step/secrets" "$HOME/.step/templates"
    step ca init \
      --name="CyberSec ACME CA" \
      --dns="$SERVER_IP,127.0.0.1,$DOMAIN,acme.$DOMAIN,www.$DOMAIN" \
      --address=":9000" \
      --provisioner="admin@acme.$DOMAIN" \
      --password-file="$HOME/.step/password.txt"
    step ca provisioner add acme --type ACME
fi

python3 -c '
import json, os
p = os.path.expanduser("~/.step/config/ca.json")
with open(p) as f:
    d = json.load(f)
for prov in d["authority"]["provisioners"]:
    if prov.get("type") == "ACME":
        prov["claims"] = {
            "minTLSCertDuration": "1m",
            "maxTLSCertDuration": "5m",
            "defaultTLSCertDuration": "5m"
        }
with open(p, "w") as f:
    json.dump(d, f, indent=2)
'

sudo cp "$HOME/.step/certs/root_ca.crt" /var/www/html/ACMERootCA.pem
sudo chmod 644 /var/www/html/ACMERootCA.pem

sudo cp "$HOME/pki/rootca/certs/rootca.crt" /usr/local/share/ca-certificates/acme-rootca.crt
sudo cp "$HOME/.step/certs/root_ca.crt" /usr/local/share/ca-certificates/acme-step-rootca.crt
sudo chmod 644 /usr/local/share/ca-certificates/acme-rootca.crt /usr/local/share/ca-certificates/acme-step-rootca.crt
sudo update-ca-certificates

for PROF_DIR in "$HOME"/.librewolf/*.default* "$HOME"/.mozilla/firefox/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -A -n "ACME RootCA" -t "CT,C,C" -i "$HOME/pki/rootca/certs/rootca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "CyberSec ACME CA" -t "CT,C,C" -i "$HOME/.step/certs/root_ca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
    fi
done
ok "step-ca ACME configured & Root CAs trusted in OS + LibreWolf/Firefox!"

# ==============================================================================
# BONUS 2: CRL, Live OCSP Responders (DV/OV/EV), RSA vs ECC & PGP Mutual Cert
# ==============================================================================
log "Bonus 2: Setting up CRLs, OCSP Responders, ECC/RSA keys & PGP..."
rm -f "$HOME/test-revoke.key" "$HOME/test-revoke.csr" "$HOME/test-revoke.crt"
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/test-revoke.key" -out "$HOME/test-revoke.csr" \
  -subj "/C=BD/ST=Dhaka/O=CSE487/CN=revoke-test.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -in "$HOME/test-revoke.csr" -out "$HOME/test-revoke.crt" -batch
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -revoke "$HOME/test-revoke.crt" -crl_reason keyCompromise

for TIER in dv ov ev; do
    openssl ca -config "$HOME/pki/${TIER}subca/openssl.cnf" -gencrl -out "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl"
    sudo cp "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl" "/var/www/html/crl/${TIER}subca.crl"
done

openssl genrsa -out "$HOME/rsa.key" 2048
openssl ecparam -name prime256v1 -genkey -noout -out "$HOME/ecc.key"

if ! gpg --list-keys "$PGP_EMAIL" &>/dev/null; then
    GPG_BATCH=$(mktemp)
    if [[ -z "$PGP_PASS" ]]; then
        cat << EOF > "$GPG_BATCH"
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: $PGP_NAME
Name-Email: $PGP_EMAIL
Expire-Date: 0
%commit
EOF
    else
        cat << EOF > "$GPG_BATCH"
Passphrase: $PGP_PASS
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: $PGP_NAME
Name-Email: $PGP_EMAIL
Expire-Date: 0
%commit
EOF
    fi
    gpg --batch --generate-key "$GPG_BATCH"
    rm -f "$GPG_BATCH"
fi

gpg --export -a "$PGP_EMAIL" > "$HOME/server-pgp.asc"
sudo cp "$HOME/server-pgp.asc" /var/www/html/server-pgp.asc
sudo chmod 644 /var/www/html/server-pgp.asc

# Seed portal GPG keyring (/var/lib/ca-portal/gnupg) so web UI can sign Client PGP keys
if [[ -z "$PGP_PASS" ]]; then
    TMP_SEC_PGP=$(mktemp)
    gpg --batch --yes --export-secret-keys -a "$PGP_EMAIL" > "$TMP_SEC_PGP" 2>/dev/null || true
    if [[ -s "$TMP_SEC_PGP" ]]; then
        sudo -u www-data GNUPGHOME=/var/lib/ca-portal/gnupg gpg --batch --import "$TMP_SEC_PGP" 2>/dev/null || true
    fi
    rm -f "$TMP_SEC_PGP"
else
    TMP_SEC_PGP=$(mktemp)
    gpg --batch --yes --pinentry-mode loopback --passphrase "$PGP_PASS" --export-secret-keys -a "$PGP_EMAIL" > "$TMP_SEC_PGP" 2>/dev/null || true
    if [[ -s "$TMP_SEC_PGP" ]]; then
        sudo -u www-data GNUPGHOME=/var/lib/ca-portal/gnupg gpg --batch --pinentry-mode loopback --passphrase "$PGP_PASS" --import "$TMP_SEC_PGP" 2>/dev/null || true
    fi
    rm -f "$TMP_SEC_PGP"
fi

if [[ -n "$CLIENT_PGP_PATH" && -f "$CLIENT_PGP_PATH" ]]; then
    gpg --import "$CLIENT_PGP_PATH"
    CLIENT_UID=$(gpg --with-colons --import-options show-only --import "$CLIENT_PGP_PATH" | awk -F: '/^uid:/ {print $10; exit}')
    if [[ -n "$CLIENT_UID" ]]; then
        gpg --batch --yes --sign-key "$CLIENT_UID" || gpg --sign-key "$CLIENT_UID"
        ok "Signed client PGP key: $CLIENT_UID"
    fi
fi
ok "Bonus 2 (CRLs, RSA/ECC keys, PGP export & portal keyring) complete."

# ==============================================================================
# BONUS 3 & PERSISTENT SYSTEMD SERVICES (step-ca, OCSP DV/OV/EV, auto_defense)
# ==============================================================================
log "Bonus 3 & Persistence: Creating deduplicated auto_defense.sh & persistent services..."
cat << 'EOF' > "$HOME/auto_defense.sh"
#!/bin/bash
LOG_FILE="/var/log/apache2/access.log"
STATE_FILE="/var/run/cse487_defense.offset"
[[ -f "$LOG_FILE" ]] || exit 0

LAST_LINE=0
[[ -f "$STATE_FILE" ]] && LAST_LINE=$(cat "$STATE_FILE" 2>/dev/null || echo 0)
TOTAL_LINES=$(wc -l < "$LOG_FILE" 2>/dev/null || echo 0)
[[ "$TOTAL_LINES" -lt "$LAST_LINE" ]] && LAST_LINE=0
[[ "$TOTAL_LINES" -eq "$LAST_LINE" ]] && exit 0

mapfile -t ATTACKER_IPS < <(
    sed -n "$((LAST_LINE + 1)),${TOTAL_LINES}p" "$LOG_FILE" \
    | awk '($9 == 404 || $9 == 403) && $7 != "/favicon.ico" {print $1}' \
    | sort | uniq -c | awk '$1 > 20 {print $2}'
)

BANNED_ANY=0
for ATTACKER_IP in "${ATTACKER_IPS[@]}"; do
    [[ -z "$ATTACKER_IP" || "$ATTACKER_IP" == "127.0.0.1" || "$ATTACKER_IP" == "::1" ]] && continue
    ESCAPED_IP="${ATTACKER_IP//./\\.}"
    if ! sudo ufw status | grep -qE "DENY.*\b${ESCAPED_IP}\b"; then
        echo "[AI-Defense Agent] Automated probe detected from $ATTACKER_IP — blocking via UFW!"
        sudo ufw insert 1 deny from "$ATTACKER_IP"
    fi
    BANNED_ANY=1
done

if [[ "$BANNED_ANY" -eq 1 ]]; then
    echo "$TOTAL_LINES" > "$STATE_FILE"
fi
EOF
chmod +x "$HOME/auto_defense.sh"

pkill -f "step-ca" 2>/dev/null || true
pkill -f "openssl ocsp" 2>/dev/null || true

STEP_BIN=$(command -v step-ca)
OPENSSL_BIN=$(command -v openssl)

sudo tee /etc/systemd/system/step-ca.service > /dev/null << EOF
[Unit]
Description=Smallstep step-ca ACME Server
After=network.target

[Service]
Type=simple
User=$USER
Environment=STEPPATH=$HOME/.step
ExecStart=$STEP_BIN $HOME/.step/config/ca.json --password-file $HOME/.step/password.txt
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/cse487-ocsp.service > /dev/null << EOF
[Unit]
Description=CSE487 DVSubCA OpenSSL OCSP Responder (Port 8888)
After=network.target
Before=apache2.service

[Service]
Type=simple
User=$USER
ExecStart=$OPENSSL_BIN ocsp -index $HOME/pki/dvsubca/index.txt -port 8888 -rsigner $HOME/pki/dvsubca/certs/dvsubca.crt -rkey $HOME/pki/dvsubca/private/dvsubca-nopass.key -CA $HOME/pki/dvsubca/certs/dvsubca.crt -ndays 1 -text
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/cse487-ocsp-ov.service > /dev/null << EOF
[Unit]
Description=CSE487 OVSubCA OpenSSL OCSP Responder (Port 8889)
After=network.target

[Service]
Type=simple
User=$USER
ExecStart=$OPENSSL_BIN ocsp -index $HOME/pki/ovsubca/index.txt -port 8889 -rsigner $HOME/pki/ovsubca/certs/ovsubca.crt -rkey $HOME/pki/ovsubca/private/ovsubca-nopass.key -CA $HOME/pki/ovsubca/certs/ovsubca.crt -ndays 1 -text
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/cse487-ocsp-ev.service > /dev/null << EOF
[Unit]
Description=CSE487 EVSubCA OpenSSL OCSP Responder (Port 8890)
After=network.target

[Service]
Type=simple
User=$USER
ExecStart=$OPENSSL_BIN ocsp -index $HOME/pki/evsubca/index.txt -port 8890 -rsigner $HOME/pki/evsubca/certs/evsubca.crt -rkey $HOME/pki/evsubca/private/evsubca-nopass.key -CA $HOME/pki/evsubca/certs/evsubca.crt -ndays 1 -text
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/cse487-defense.service > /dev/null << EOF
[Unit]
Description=CSE487 Automated Log-Triage Defense Agent
After=network.target apache2.service ufw.service

[Service]
Type=simple
User=root
ExecStart=/bin/bash -c 'while true; do $HOME/auto_defense.sh; sleep 2; done'
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now step-ca.service cse487-ocsp.service cse487-ocsp-ov.service cse487-ocsp-ev.service cse487-defense.service
sleep 2
# Restart Apache2 after OCSP responders are active so OCSP stapling works immediately
sudo systemctl restart apache2
ok "All services (apache2, named, ssh, ufw, suricata, step-ca, ocsp 8888-8890, defense) are enabled & running!"

# ==============================================================================
# FINAL VERIFICATION & LOGIN INSTRUCTIONS
# ==============================================================================
echo ""
echo -e "${GREEN}=================================================================${NC}"
echo -e "${GREEN}   ALL PHASES (1-7) & BONUS TASKS (1-3) DEPLOYED SUCCESSFULLY!   ${NC}"
echo -e "${GREEN}=================================================================${NC}"
echo ""
echo -e "${YELLOW}>>> OPEN THE CA WEB PORTAL IN YOUR BROWSER NOW <<<${NC}"
echo -e "  Domain Portal URL: ${CYAN}https://$DOMAIN/index.php${NC}"
echo -e "  IP Portal URL:     ${CYAN}https://$SERVER_IP/index.php${NC}"
echo -e "  Revoked Demo URL:  ${CYAN}https://local-demo.test${NC}"
echo -e "  Admin Username:    ${GREEN}$PORTAL_ADMIN_USER${NC}"
echo -e "  Admin Password:    ${GREEN}$PORTAL_ADMIN_PASS${NC}"
echo ""
echo "  DNS Resolution Check:"
echo "  - $DOMAIN:          $(dig +short "$DOMAIN" @127.0.0.1 | head -n 1 || true)"
echo "  - client.$DOMAIN:   $(dig +short "client.$DOMAIN" @127.0.0.1 | head -n 1 || true)"
echo "  - local-demo.test:  $(dig +short local-demo.test @127.0.0.1 | head -n 1 || true)"
echo ""
echo "  Active Listeners:"
ss -tulpn | grep -E ':(53|80|443|8888|8889|8890|9000)\b' || true
echo ""
echo "  Other Endpoints:"
echo "  - Root CA Download: http://$SERVER_IP/RootCA.pem"
echo "  - ACME Directory:   https://$SERVER_IP:9000/acme/acme/directory"
echo "  - ACME Root CA:     http://$SERVER_IP/ACMERootCA.pem"
echo "  - CRL Endpoints:    http://$SERVER_IP/crl/{dv,ov,ev}subca.crl"
echo "  - OCSP Responders:  http://$SERVER_IP:{8888,8889,8890}"
echo "  - Server PGP Key:   http://$SERVER_IP/server-pgp.asc"
echo "  - Install PDF:      https://$DOMAIN/instructions.pdf"
echo ""
