#!/usr/bin/env bash
# ==============================================================================
# CSE487 Server VM Automated Setup & Persistent Deployment Script (v6)
# Target OS: Debian 12/13, Ubuntu 22.04/24.04, Kali, Linux Mint (apt + systemd)
# Fixes & Upgrades in v6:
#  1. Fixes "Server Not Found" for cse487.com on Server VM: configures BIND9
#     upstream forwarders (8.8.8.8, 1.1.1.1) + sets local DNS to 127.0.0.1
#  2. Fixes "Not Secured" warning in LibreWolf/Firefox & curl: installs RootCA.pem
#     into OS trust store (/usr/local/share/ca-certificates) & NSS browser profiles
#  3. True Multi-Tier Signing (DV, OV, EV Sub-CAs) + unique_subject = no (fixes
#     TXT_DB error 2 on duplicate CNs/renewals) + arbitrary domain/SAN support
#  4. Direct one-click Download buttons (.key, .csr, -chain.pem) in Web Portal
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

# Prefer Host-Only IP (192.168.56.x) if already assigned; otherwise fallback to first IP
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
ok "Configuration locked: DOMAIN=$DOMAIN | SERVER_IP=$SERVER_IP | USER=$USER"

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
# PHASE 3: Apache2, BIND9 DNS (with Forwarders & Local Resolution) & OpenSSH
# ==============================================================================
log "Phase 3: Installing and configuring Apache2, BIND9 DNS, and OpenSSH..."
sudo apt install -y apache2 curl bind9 bind9-utils bind9-doc bind9-dnsutils openssh-server libnss3-tools
sudo systemctl enable --now apache2 ssh
sudo systemctl enable --now named 2>/dev/null || sudo systemctl start named

# Configure BIND9 options with upstream forwarders so local + internet DNS both work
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
            5       ; Serial
            604800  ; Refresh
            86400   ; Retry
            2419200 ; Expire
            604800 ); Negative Cache TTL
;
@   IN  NS  ns1.$DOMAIN.
ns1 IN  A   $SERVER_IP
@   IN  A   $SERVER_IP
*   IN  A   $SERVER_IP
EOF

sudo tee /etc/bind/db.local-demo.test > /dev/null << EOF
\$TTL 604800
@   IN  SOA ns1.local-demo.test. admin.local-demo.test. (
            5       ; Serial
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
            5       ; Serial
            604800  ; Refresh
            86400   ; Retry
            2419200 ; Expire
            604800 ); Negative Cache TTL
;
@       IN  NS  ns1.$DOMAIN.
$OCT4   IN  PTR server.$DOMAIN.
EOF

sudo named-checkconf
sudo systemctl restart named

# Force this Server VM's own DNS resolver to use local BIND9 (127.0.0.1) so LibreWolf resolves cse487.com!
if command -v nmcli &>/dev/null; then
    while IFS= read -r CONN_NAME; do
        [[ -z "$CONN_NAME" || "$CONN_NAME" == "lo" ]] && continue
        sudo nmcli connection modify "$CONN_NAME" ipv4.dns "127.0.0.1" 2>/dev/null || true
        sudo nmcli connection modify "$CONN_NAME" ipv4.ignore-auto-dns yes 2>/dev/null || true
        sudo nmcli connection up "$CONN_NAME" 2>/dev/null || true
    done < <(nmcli -t -f NAME connection show --active)
fi
echo -e "search $DOMAIN\nnameserver 127.0.0.1" | sudo tee /etc/resolv.conf > /dev/null

ok "Apache2, BIND9 (named: $DOMAIN -> $SERVER_IP), and local DNS resolver active."

# ==============================================================================
# PHASE 4: Two-Tier PKI (RootCA + DV, OV, EV Sub-CAs — OpenSSL 3.5+ Safe)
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

# 4.1 Root CA (10 years)
openssl req -x509 -sha256 -days 3650 -newkey rsa:4096 -nodes \
  -keyout "$HOME/pki/rootca/private/rootca.key" \
  -out "$HOME/pki/rootca/certs/rootca.crt" \
  -subj "/C=BD/ST=Dhaka/L=Dhaka/O=ACME CA Bangladesh/CN=ACME RootCA"
chmod 400 "$HOME/pki/rootca/private/rootca.key"

# 4.2 Sub-CA Extension Policy & 3 Sub-CAs (DV, OV, EV) + OpenSSL configs for all 3
cat << 'EOF' > "$HOME/pki/subca.ext"
[ v3_subca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
EOF

for TIER in dv ov ev; do
    UPPER_TIER=$(echo "$TIER" | tr '[:lower:]' '[:upper:]')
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
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888
EOF
done
ok "Two-Tier PKI (RootCA + DV, OV, EV Sub-CAs) built."

# ==============================================================================
# PHASE 5: Wildcard SSL Certificate & Chain Bundle
# ==============================================================================
log "Phase 5: Issuing Wildcard Certificate (*.$DOMAIN) & building chain bundle..."
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/wildcard-$DOMAIN.key" \
  -out "$HOME/pki/wildcard-$DOMAIN.csr" \
  -subj "/C=BD/ST=Dhaka/O=Example Org/CN=*.$DOMAIN" \
  -addext "subjectAltName = DNS:$DOMAIN, DNS:*.$DOMAIN, DNS:local-demo.test, DNS:*.local-demo.test, IP:$SERVER_IP, IP:127.0.0.1"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -in "$HOME/pki/wildcard-$DOMAIN.csr" \
  -out "$HOME/pki/wildcard-$DOMAIN.crt" -batch

cat "$HOME/pki/wildcard-$DOMAIN.crt" \
    "$HOME/pki/dvsubca/certs/dvsubca.crt" \
    "$HOME/pki/rootca/certs/rootca.crt" \
    > "$HOME/pki/wildcard-$DOMAIN-chain.pem"
ok "Wildcard certificate and full chain generated."

# ==============================================================================
# PHASE 6: Apache2 HTTPS (TLS 1.2/1.3) & Multi-Tier SQLite CA Web Portal
# ==============================================================================
log "Phase 6: Configuring Apache2 TLS 1.2/1.3 and deploying Login + Multi-Tier CA Portal..."
sudo cp "$HOME/pki/wildcard-$DOMAIN-chain.pem" "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo cp "$HOME/pki/wildcard-$DOMAIN.key" "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chmod 644 "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo chmod 600 "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chown root:root "/etc/ssl/private/wildcard-$DOMAIN.key"

sudo a2enmod ssl headers rewrite
sudo mkdir -p /var/www/html/crl /var/lib/ca-portal
sudo cp "$HOME/pki/rootca/certs/rootca.crt" /var/www/html/RootCA.pem

# Redirect HTTP portal traffic to HTTPS while keeping /RootCA.pem, /crl/, /ACMERootCA.pem, /server-pgp.asc accessible over HTTP
sudo tee /etc/apache2/sites-available/000-default.conf > /dev/null << EOF
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias *.$DOMAIN local-demo.test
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
    ServerAlias *.$DOMAIN local-demo.test
    DocumentRoot /var/www/html
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder off
</VirtualHost>
EOF

sudo a2ensite "$DOMAIN-ssl.conf"
sudo apt install -y php libapache2-mod-php php-sqlite3
echo "%PDF-1.4 Sample Project File" | sudo tee /var/www/html/instructions.pdf > /dev/null

sudo chown -R www-data:www-data /var/lib/ca-portal
sudo chmod 770 /var/lib/ca-portal
for TIER in dv ov ev; do
    sudo chown -R "$USER":www-data "$HOME/pki/${TIER}subca"
    sudo chmod -R 775 "$HOME/pki/${TIER}subca"
    sudo chmod 640 "$HOME/pki/${TIER}subca/private/${TIER}subca-nopass.key"
    openssl ca -config "$HOME/pki/${TIER}subca/openssl.cnf" -gencrl -out "/var/www/html/crl/${TIER}subca.crl"
done
sudo chown -R "$USER":www-data /var/www/html/crl
sudo chmod -R 775 /var/www/html/crl

ADMIN_U_B64=$(printf '%s' "$PORTAL_ADMIN_USER" | base64 -w0)
ADMIN_P_B64=$(printf '%s' "$PORTAL_ADMIN_PASS" | base64 -w0)

sudo tee /var/www/html/index.php > /dev/null << EOF
<?php
session_start();

\$base_pki     = "$HOME/pki";
\$rootca_crt   = @file_get_contents("\$base_pki/rootca/certs/rootca.crt") ?: "";
\$seed_admin_u = base64_decode("$ADMIN_U_B64");
\$seed_admin_p = base64_decode("$ADMIN_P_B64");
\$tiers = [
    'DV' => [
        'cnf'      => "\$base_pki/dvsubca/openssl.cnf",
        'index'    => "\$base_pki/dvsubca/index.txt",
        'newcerts' => "\$base_pki/dvsubca/newcerts",
        'crl_out'  => "/var/www/html/crl/dvsubca.crl",
        'subca'    => @file_get_contents("\$base_pki/dvsubca/certs/dvsubca.crt") ?: ""
    ],
    'OV' => [
        'cnf'      => "\$base_pki/ovsubca/openssl.cnf",
        'index'    => "\$base_pki/ovsubca/index.txt",
        'newcerts' => "\$base_pki/ovsubca/newcerts",
        'crl_out'  => "/var/www/html/crl/ovsubca.crl",
        'subca'    => @file_get_contents("\$base_pki/ovsubca/certs/ovsubca.crt") ?: ""
    ],
    'EV' => [
        'cnf'      => "\$base_pki/evsubca/openssl.cnf",
        'index'    => "\$base_pki/evsubca/index.txt",
        'newcerts' => "\$base_pki/evsubca/newcerts",
        'crl_out'  => "/var/www/html/crl/evsubca.crl",
        'subca'    => @file_get_contents("\$base_pki/evsubca/certs/evsubca.crt") ?: ""
    ]
];
EOF

sudo tee -a /var/www/html/index.php > /dev/null << 'EOF'

// Public CA / CRL downloads
if (isset($_GET['download'])) {
    if ($_GET['download'] === 'rootca') {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="rootca.crt"');
        echo $rootca_crt;
        exit;
    }
    if ($_GET['download'] === 'dvsubca') {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="dvsubca.crt"');
        echo $tiers['DV']['subca'];
        exit;
    }
    if ($_GET['download'] === 'ovsubca') {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="ovsubca.crt"');
        echo $tiers['OV']['subca'];
        exit;
    }
    if ($_GET['download'] === 'evsubca') {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="evsubca.crt"');
        echo $tiers['EV']['subca'];
        exit;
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

$auth_msg = "";
$msg = "";
$chain_out = "";
$gen_key = "";
$gen_csr = "";
$issued_cn = "cert";
$decoded_info = "";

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

// 1. Generate Key Pair & CSR for ANY domain
if ($logged_in && isset($_POST['gen_key_csr'])) {
    $cn_raw  = trim($_POST['cn'] ?? '');
    $org_raw = trim($_POST['org'] ?? 'ACME Subscriber');
    $safe_cn  = str_replace(["'", "/", "\n", "\r"], "", $cn_raw ?: "example.com");
    $safe_org = str_replace(["'", "/", "\n", "\r"], "", $org_raw ?: "ACME Subscriber");
    $issued_cn = preg_replace('/[^a-zA-Z0-9._-]/', '_', $safe_cn);
    $alg = $_POST['alg'] ?? 'RSA';
    $pass = $_POST['key_pass'] ?? '';

    $tmp_k = tempnam(sys_get_temp_dir(), 'k');
    $tmp_c = tempnam(sys_get_temp_dir(), 'c');

    if ($alg === 'ECC') {
        shell_exec("openssl ecparam -name prime256v1 -genkey -noout -out $tmp_k 2>&1");
        $decoded_info = shell_exec("openssl ec -in $tmp_k -text -noout 2>&1");
    } else {
        shell_exec("openssl genrsa -out $tmp_k 2048 2>&1");
        $decoded_info = shell_exec("openssl rsa -in $tmp_k -pubout 2>/dev/null | openssl rsa -pubin -text -noout 2>&1");
    }

    shell_exec("openssl req -new -key $tmp_k -out $tmp_c -subj '/C=BD/ST=Dhaka/O=$safe_org/CN=$safe_cn' 2>&1");

    if (!empty($pass)) {
        $ep = escapeshellarg($pass);
        $gen_key = shell_exec("openssl pkey -in $tmp_k -aes256 -passout pass:$ep 2>&1");
    } else {
        $gen_key = file_get_contents($tmp_k);
    }

    $gen_csr = file_get_contents($tmp_c);
    @unlink($tmp_k);
    @unlink($tmp_c);
    $msg = "Generated $alg Private Key and CSR for domain CN: $safe_cn (auto-filled in Step 2; also enter SANs if needed).";
}

// 2. Sign Submitted CSR using selected Sub-CA (DV, OV, or EV)
if ($logged_in && isset($_POST['submit_csr'])) {
    $tier = strtoupper($_POST['tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];

    $csr_pem = trim($_POST['csr_pem'] ?? '');
    $san_input = trim($_POST['san'] ?? '');

    if (empty($csr_pem)) {
        $msg = "Error: Please paste a valid PEM CSR.";
    } else {
        $tmp_csr = tempnam(sys_get_temp_dir(), 'csr');
        $tmp_crt = tempnam(sys_get_temp_dir(), 'crt');
        $tmp_ext = tempnam(sys_get_temp_dir(), 'ext');
        file_put_contents($tmp_csr, $csr_pem . "\n");

        // Extract CN from CSR so it is automatically included in SAN if user leaves SAN blank
        $csr_subj = shell_exec("openssl req -in " . escapeshellarg($tmp_csr) . " -subject -noout 2>/dev/null");
        $csr_cn = "";
        if (preg_match('/CN\s*=\s*([^\n,\/]+)/', $csr_subj, $cm)) {
            $csr_cn = trim($cm[1]);
            $issued_cn = preg_replace('/[^a-zA-Z0-9._-]/', '_', $csr_cn);
        }

        $san_list = [];
        if (!empty($san_input)) {
            foreach (explode(',', $san_input) as $item) {
                $item = trim($item);
                if (!empty($item)) $san_list[] = (strpos($item, ':') !== false) ? $item : "DNS:$item";
            }
        } elseif (!empty($csr_cn)) {
            $san_list[] = filter_var($csr_cn, FILTER_VALIDATE_IP) ? "IP:$csr_cn" : "DNS:$csr_cn";
        }

        $ext_content = "basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n";
        if (!empty($san_list)) {
            $ext_content .= "subjectAltName = " . implode(', ', array_unique($san_list)) . "\n";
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
            $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

            $serial_raw = trim(shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
            $serial_hex = strtoupper(str_replace("serial=", "", $serial_raw));
            $subj_raw   = trim(shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));

            if (!empty($serial_hex)) {
                $ins = $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, created_at) VALUES (?, ?, ?, ?, ?)");
                $ins->execute([$serial_hex, $uid, $tier, $subj_raw, gmdate('Y-m-d H:i:s') . ' UTC']);
            }
            $msg = "Certificate (Serial: $serial_hex) issued to user '$uname' under $tier Sub-CA.";
        } else {
            $msg = "Signing failed:\n" . htmlspecialchars($out);
        }
        @unlink($tmp_csr);
        @unlink($tmp_crt);
        @unlink($tmp_ext);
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
        $rev_out = shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -revoke " . escapeshellarg($cert_file) . " 2>&1");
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
        $x509_txt = shell_exec("openssl x509 -in " . escapeshellarg($old_cert_file) . " -text -noout 2>/dev/null");

        $cn = "example.com";
        if (preg_match('/Subject:.*CN\s*=\s*([^\n,\/]+)/', $x509_txt, $m)) {
            $cn = trim($m[1]);
        }
        $issued_cn = preg_replace('/[^a-zA-Z0-9._-]/', '_', $cn);

        $san_line = "";
        if (preg_match('/X509v3 Subject Alternative Name:\s*\n\s*([^\n]+)/', $x509_txt, $sm)) {
            $raw_sans = str_replace("IP Address:", "IP:", trim($sm[1]));
            $san_line = "subjectAltName = $raw_sans\n";
        }

        $tmp_k   = tempnam(sys_get_temp_dir(), 'rk');
        $tmp_csr = tempnam(sys_get_temp_dir(), 'rcsr');
        $tmp_crt = tempnam(sys_get_temp_dir(), 'rcrt');
        $tmp_ext = tempnam(sys_get_temp_dir(), 'rext');

        shell_exec("openssl genrsa -out $tmp_k 2048 2>&1");
        $safe_cn = str_replace(["'", "/", "\n", "\r"], "", $cn);
        shell_exec("openssl req -new -key $tmp_k -out $tmp_csr -subj '/C=BD/ST=Dhaka/O=ACME Subscriber/CN=$safe_cn' 2>&1");

        $ext_content = "basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n" . $san_line;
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
            $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

            $new_ser_raw = trim(shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
            $new_serial  = strtoupper(str_replace("serial=", "", $new_ser_raw));
            $subj_raw    = trim(shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));

            if (!empty($new_serial)) {
                $ins = $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, created_at) VALUES (?, ?, ?, ?, ?)");
                $ins->execute([$new_serial, $uid, $tier, $subj_raw, gmdate('Y-m-d H:i:s') . ' UTC']);
            }

            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -revoke " . escapeshellarg($old_cert_file) . " 2>&1");
            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -gencrl -out " . escapeshellarg($tcfg['crl_out']) . " 2>&1");

            $msg = "Renewed $tier certificate $old_serial -> New Serial: $new_serial (old certificate revoked & CRL updated). Download your new Private Key and Chain Bundle above.";
        } else {
            $msg = "Renewal failed:\n" . htmlspecialchars($out);
        }

        @unlink($tmp_k);
        @unlink($tmp_csr);
        @unlink($tmp_crt);
        @unlink($tmp_ext);
    } else {
        $msg = "Error: Original certificate file for serial $old_serial not found.";
    }
}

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
        .container { max-width: 1160px; margin: auto; }
        .card { background: #fff; padding: 20px; margin-bottom: 20px; border-radius: 6px; box-shadow: 0 1px 4px rgba(0,0,0,0.1); }
        .topbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
        h1, h2 { margin-top: 0; color: #1a365d; }
        label { display: block; font-weight: bold; margin: 10px 0 4px; }
        input, select, textarea { width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; font-family: monospace; }
        button, .btn { background: #2b6cb0; color: #fff; border: none; padding: 9px 14px; border-radius: 4px; cursor: pointer; text-decoration: none; display: inline-block; margin-top: 10px; font-size: 13px; }
        button:hover, .btn:hover { background: #2c5282; }
        .btn-renew { background: #2f855a; padding: 5px 10px; margin: 0 4px 0 0; }
        .btn-renew:hover { background: #276749; }
        .btn-danger { background: #c53030; padding: 5px 10px; margin: 0; }
        .btn-danger:hover { background: #9b2c2c; }
        .btn-secondary { background: #4a5568; margin-top: 0; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        pre, textarea.out { background: #1e293b; color: #e2e8f0; padding: 12px; border-radius: 4px; overflow-x: auto; font-size: 12px; }
        .alert { background: #ebf8ff; border-left: 4px solid #3182ce; padding: 12px; margin-bottom: 20px; white-space: pre-wrap; }
        .warn { background: #fffbeb; border-left: 4px solid #d69e2e; padding: 10px; margin-bottom: 15px; font-size: 13px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background: #edf2f7; }
        .badge-v { color: #22543d; background: #c6f6d5; padding: 2px 6px; border-radius: 3px; font-weight: bold; }
        .badge-r { color: #742a2a; background: #fed7d7; padding: 2px 6px; border-radius: 3px; font-weight: bold; }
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
                <small>Public Trust Anchors (RootCA + DV / OV / EV Sub-CAs) &amp; Revocation Lists</small>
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
                <h2>1. Generate Key Pair &amp; CSR (Any Domain)</h2>
                <div class="warn"><strong>Security Notice:</strong> Download and save your Private Key locally before submitting the CSR.</div>
                <form method="post">
                    <label>Domain Common Name (CN)</label>
                    <input type="text" name="cn" placeholder="e.g., app.cse487.com, *.mydomain.org, bank.local" value="*.cse487.com" required>
                    <label>Organization Name (O)</label>
                    <input type="text" name="org" placeholder="e.g., Example Corp" value="ACME Subscriber">
                    <label>Key Algorithm</label>
                    <select name="alg">
                        <option value="RSA">RSA (2048-bit)</option>
                        <option value="ECC">ECC (prime256v1 / P-256)</option>
                    </select>
                    <label>Private Key Passphrase (Optional)</label>
                    <input type="password" name="key_pass" placeholder="Leave blank for unencrypted key">
                    <button type="submit" name="gen_key_csr">Generate Key &amp; CSR</button>
                </form>

                <?php if (!empty($gen_key)): ?>
                    <label>Generated Private Key</label>
                    <textarea id="priv_key_box" class="out" rows="7" readonly><?= htmlspecialchars($gen_key) ?></textarea>
                    <button type="button" class="btn-renew" onclick="dlText('priv_key_box', '<?= htmlspecialchars($issued_cn) ?>.key')">Download Private Key (.key)</button>

                    <label>Generated CSR</label>
                    <textarea id="csr_box" class="out" rows="6" readonly><?= htmlspecialchars($gen_csr) ?></textarea>
                    <button type="button" onclick="dlText('csr_box', '<?= htmlspecialchars($issued_cn) ?>.csr')">Download CSR (.csr)</button>
                <?php endif; ?>
            </div>

            <div class="card">
                <h2>2. Submit CSR for Signing (DV / OV / EV)</h2>
                <form method="post">
                    <label>Validation Tier</label>
                    <select name="tier">
                        <option value="DV">Domain Validated (DV Sub-CA)</option>
                        <option value="OV">Organization Validated (OV Sub-CA)</option>
                        <option value="EV">Extended Validation (EV Sub-CA)</option>
                    </select>
                    <label>Subject Alternative Names (comma-separated domains/IPs)</label>
                    <input type="text" name="san" placeholder="e.g., mydomain.com, www.mydomain.com, IP:192.168.56.10">
                    <label>PEM Certificate Signing Request (CSR)</label>
                    <textarea name="csr_pem" rows="9" placeholder="Paste any PEM CSR here or generate one on the left..."><?= htmlspecialchars($gen_csr) ?></textarea>
                    <button type="submit" name="submit_csr">Sign Certificate</button>
                </form>

                <?php if (!empty($chain_out)): ?>
                    <label>Issued Full Chain Bundle (Leaf + SubCA + RootCA)</label>
                    <textarea id="chain_box" class="out" rows="9" readonly><?= htmlspecialchars($chain_out) ?></textarea>
                    <button type="button" class="btn-renew" onclick="dlText('chain_box', '<?= htmlspecialchars($issued_cn) ?>-chain.pem')">Download Full Chain (.pem)</button>
                <?php endif; ?>
            </div>
        </div>

        <?php if (!empty($decoded_info)): ?>
            <div class="card">
                <h2>OpenSSL Decoded Parameters</h2>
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
    <?php endif; ?>
</div>
</body>
</html>
EOF

php -l /var/www/html/index.php
sudo apache2ctl configtest
sudo systemctl restart apache2
ok "Apache2 HTTPS & Multi-Domain CA Web Portal deployed."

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

if [[ ! -f "$HOME/.step/config/ca.json" ]]; then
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

# Install both RootCA.pem and ACMERootCA.pem into Server OS & LibreWolf/Firefox NSS trust stores!
sudo cp "$HOME/pki/rootca/certs/rootca.crt" /usr/local/share/ca-certificates/acme-rootca.crt
sudo cp "$HOME/.step/certs/root_ca.crt" /usr/local/share/ca-certificates/acme-step-rootca.crt
sudo update-ca-certificates

for PROF_DIR in "$HOME"/.librewolf/*.default* "$HOME"/.mozilla/firefox/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -A -n "ACME RootCA" -t "CT,C,C" -i "$HOME/pki/rootca/certs/rootca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "CyberSec ACME CA" -t "CT,C,C" -i "$HOME/.step/certs/root_ca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
    fi
done
ok "step-ca ACME configured & Root CAs trusted in OS + LibreWolf/Firefox!"

# ==============================================================================
# BONUS 2: CRL, Live OCSP Responder, RSA vs ECC & PGP Mutual Certification
# ==============================================================================
log "Bonus 2: Setting up CRL, OCSP Responder (8888), ECC keys & PGP..."
rm -f "$HOME/test-revoke.key" "$HOME/test-revoke.csr" "$HOME/test-revoke.crt"
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/test-revoke.key" -out "$HOME/test-revoke.csr" \
  -subj "/C=BD/ST=Dhaka/O=CSE487/CN=revoke-test.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -in "$HOME/test-revoke.csr" -out "$HOME/test-revoke.crt" -batch
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -revoke "$HOME/test-revoke.crt"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -gencrl -out "$HOME/pki/dvsubca/crl/dvsubca.crl"
sudo cp "$HOME/pki/dvsubca/crl/dvsubca.crl" /var/www/html/crl/dvsubca.crl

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

if [[ -n "$CLIENT_PGP_PATH" && -f "$CLIENT_PGP_PATH" ]]; then
    gpg --import "$CLIENT_PGP_PATH"
    CLIENT_UID=$(gpg --with-colons --import-options show-only --import "$CLIENT_PGP_PATH" | awk -F: '/^uid:/ {print $10; exit}')
    if [[ -n "$CLIENT_UID" ]]; then
        gpg --batch --yes --sign-key "$CLIENT_UID" || gpg --sign-key "$CLIENT_UID"
        ok "Signed client PGP key: $CLIENT_UID"
    fi
fi
ok "Bonus 2 (CRL, RSA/ECC keys, PGP export) complete."

# ==============================================================================
# BONUS 3 & PERSISTENT SYSTEMD SERVICES (step-ca, OCSP, auto_defense)
# ==============================================================================
log "Bonus 3 & Persistence: Creating auto_defense.sh & persistent systemd services..."
cat << 'EOF' > "$HOME/auto_defense.sh"
#!/bin/bash
ATTACKER_IP=$(awk '$9 == 404 || $9 == 403 {print $1}' /var/log/apache2/access.log | sort | uniq -c | awk '$1 > 20 {print $2}' | head -n 1)
if [ -n "$ATTACKER_IP" ]; then
  echo "[AI-Defense Agent] Automated probe detected from $ATTACKER_IP — blocking via UFW!"
  sudo ufw insert 1 deny from "$ATTACKER_IP"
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
Description=CSE487 OpenSSL OCSP Responder
After=network.target

[Service]
Type=simple
User=$USER
ExecStart=$OPENSSL_BIN ocsp -index $HOME/pki/dvsubca/index.txt -port 8888 -rsigner $HOME/pki/dvsubca/certs/dvsubca.crt -rkey $HOME/pki/dvsubca/private/dvsubca-nopass.key -CA $HOME/pki/dvsubca/certs/dvsubca.crt -text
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
sudo systemctl enable --now step-ca.service cse487-ocsp.service cse487-defense.service
sleep 2
ok "All services (apache2, named, ssh, ufw, suricata, step-ca, ocsp, defense) are enabled & running permanently!"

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
echo -e "  Admin Username:    ${GREEN}$PORTAL_ADMIN_USER${NC}"
echo -e "  Admin Password:    ${GREEN}$PORTAL_ADMIN_PASS${NC}"
echo ""
echo "  DNS Resolution Check:"
dig +short "$DOMAIN" @127.0.0.1 || true
echo ""
echo "  Active Listeners:"
ss -tulpn | grep -E ':(53|80|443|8888|9000)\b' || true
echo ""
echo "  Other Endpoints:"
echo "  - Root CA Download: http://$SERVER_IP/RootCA.pem"
echo "  - ACME Directory:   https://$SERVER_IP:9000/acme/acme/directory"
echo "  - ACME Root CA:     http://$SERVER_IP/ACMERootCA.pem"
echo "  - CRL Endpoint:     http://$SERVER_IP/crl/dvsubca.crl"
echo "  - OCSP Responder:   http://$SERVER_IP:8888"
echo "  - Server PGP Key:   http://$SERVER_IP/server-pgp.asc"
echo ""
