#!/usr/bin/env bash
# Unified PKI installer and upgrader.
# This is one self-contained shell script; it embeds both complete scripts below.
set -euo pipefail

if [[ "${EUID}" -eq 0 ]]; then
  echo "Run this script as your normal sudo user, not directly as root." >&2
  exit 1
fi

if [[ -f /var/www/html/index.php && -d "$HOME/pki" ]]; then
  echo "Existing PKI installation detected."
  echo "1) Upgrade existing server UI & security controls (preserves existing CA keys and database)"
  echo "2) Fresh installation (rebuilds PKI, portals, DNS, SSH hardening, UFW & Suricata)"
  read -rp "Choose [1/2] (default 1): " CHOICE
  CHOICE="${CHOICE:-1}"
  case "$CHOICE" in
    1) MODE=upgrade ;;
    2) MODE=fresh ;;
    *) echo "Invalid choice." >&2; exit 2 ;;
  esac
else
  echo "No complete existing PKI installation detected; starting fresh installation."
  MODE=fresh
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/shared_ui.py" <<'__SHARED_UI__'
# Helper marker — embedded directly in fresh.sh and upgrade.sh
__SHARED_UI__

cat > "$TMP_DIR/fresh.sh" <<'__FRESH_SCRIPT__'
#!/usr/bin/env bash
# ==============================================================================
# CSE487 Server VM Automated Setup & Persistent Deployment Script (v9)
# Target OS: Peppermint OS, Debian 12/13, Lubuntu, Xubuntu, Mint XFCE, Q4OS,
#            Bodhi, MX (systemd), Ubuntu 22.04/24.04/26.04, Kali (apt + systemd)
# Aligned with CSE487 Fall 2026 Track 2 (Dhrubotara Diagnostics) + Demo Best Practices:
#  - Dynamic NIC / IP / DNS detection (NAT vs Host-Only)
#  - Hardened OpenSSH (migrated off port 22 -> default 3000, PermitRootLogin no, AllowUsers)
#  - Two-Tier OpenSSL PKI: Offline Root CA (chmod 000) + Online DV/OV/EV Sub-CAs
#  - Strict EKU separation (serverAuth vs clientAuth vs doc_sign)
#  - Strict TLS 1.2/1.3 + strong ciphers + HSTS + HTTP->HTTPS redirect (/crl/ exempt)
#  - Modernized Medical-Security UI across all Dhrubotara portals:
#      <domain>/home.html  (Lab Service Directory & Trust Anchors)
#      <domain>/index.php  (CA Admin & Subscriber Portal: Argon2id, 5-attempt Lockout,
#                           Tokenized Password Reset, Browser WebCrypto Keygen + CSR,
#                           CSRF & Ownership Enforcement, Dual-Approval PIN 2026)
#      portal.<domain>     (Patient Portal + Signed PDF Reports)
#      doctor.<domain>     (Doctor Portal + OpenSSL CMS PDF Report Verifier)
#      upload.<domain>     (mTLS Branch Upload Service — clientAuth + all-tier CRL check)
#      revoke-demo.<domain>(Live HTTPS site where Revoke removes HTTPS)
#      local-demo.test     (Pre-revoked SEC_ERROR_REVOKED_CERTIFICATE demo)
#  - Core: step-ca ACME (:9000), OCSP (:8888-8890) + Stapling, CRLs, Append-only Audit Log
#  - Bonus: UFW Default-Deny + Suricata IDS (custom SYN/SSH/ICMP rules) + auto_defense.sh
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
echo -e "${CYAN}   CSE487 Server VM Automated Installer v9 (PKI + Web + Defense) ${NC}"
echo -e "${CYAN}=================================================================${NC}"
sudo -v

# Keep sudo alive while script runs (closed stdin/stdout + EXIT cleanup prevents subshell/pipe hangs)
while true; do sudo -n true; sleep 60; kill -0 "$$" || exit; done </dev/null >/dev/null 2>&1 &
SUDO_KEEPALIVE_PID=$!
trap 'kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true' EXIT

# ==============================================================================
# DYNAMIC NETWORK DETECTION & INTERACTIVE PROMPTS
# ==============================================================================
NAT_DEV=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)
HO_DEV=$(ip -o link show | awk -F': ' '{print $2}' | grep -E '^(en|eth)' | grep -v "^${NAT_DEV}$" | head -n 1 || true)

HO_IP=""
if [[ -n "$HO_DEV" ]]; then
    HO_IP=$(ip -4 -o addr show dev "$HO_DEV" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
fi
HOSTONLY_IP=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)
FIRST_IP=$(hostname -I | awk '{print $1}' || true)
DETECTED_IP="${HO_IP:-${HOSTONLY_IP:-${FIRST_IP:-192.168.56.3}}}"

IFS='.' read -r DO1 DO2 DO3 DO4 <<< "$DETECTED_IP"
if [[ "$DO4" == "105" ]]; then
    SUGGEST_CLIENT_IP="${DO1}.${DO2}.${DO3}.106"
elif [[ "$DO4" == "4" ]]; then
    SUGGEST_CLIENT_IP="${DO1}.${DO2}.${DO3}.5"
else
    SUGGEST_CLIENT_IP="${DO1}.${DO2}.${DO3}.4"
fi

echo ""
read -rp "1. Enter primary domain name [default: dhrubotara.test]: " INPUT_DOMAIN
export DOMAIN="${INPUT_DOMAIN:-dhrubotara.test}"

echo ""
echo "2. Network Configuration:"
echo "   NAT Interface:       ${NAT_DEV:-not detected}"
echo "   Host-Only Interface: ${HO_DEV:-not detected}"
echo "   Detected Active IPs: $(hostname -I)"
echo "   Selected Server IP:  ${DETECTED_IP}"
read -rp "   Configure/modify static Host-Only IP via NetworkManager? (y/N) [default: N]: " CONFIG_STATIC
CONFIG_STATIC="${CONFIG_STATIC:-N}"

if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]]; then
    if command -v nmcli &>/dev/null; then
        nmcli connection show || true
        AUTO_NM_CONN=""
        if [[ -n "$HO_DEV" ]]; then
            AUTO_NM_CONN=$(nmcli -t -f NAME,DEVICE connection show | awk -F: -v d="$HO_DEV" '$2==d {print $1; exit}' || true)
        fi
        read -rp "   Enter nmcli connection name [default: ${AUTO_NM_CONN:-Wired connection 2}]: " NM_CONN
        NM_CONN="${NM_CONN:-${AUTO_NM_CONN:-Wired connection 2}}"
    fi
    read -rp "   Enter static Server IP [default: ${DETECTED_IP}]: " INPUT_IP
    export SERVER_IP="${INPUT_IP:-${DETECTED_IP}}"
else
    read -rp "   Confirm Server IP to bind in DNS/Certs/ACME [default: ${DETECTED_IP}]: " INPUT_IP
    export SERVER_IP="${INPUT_IP:-${DETECTED_IP}}"
fi

IFS='.' read -r SO1 SO2 SO3 SO4 <<< "$SERVER_IP"
if [[ "$SO4" == "105" ]]; then
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.106"
elif [[ "$SO4" == "4" ]]; then
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.5"
else
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.4"
fi

read -rp "   Enter Client VM Host-Only IP (for ACME DNS & PTR) [default: ${SUGGEST_CLIENT_IP}]: " INPUT_CLIENT_IP
export CLIENT_IP="${INPUT_CLIENT_IP:-${SUGGEST_CLIENT_IP}}"

echo ""
read -rp "3. Hardened OpenSSH Port (migrates off port 22; PermitRootLogin=no) [default: 3000]: " INPUT_SSH_PORT
export SSH_PORT="${INPUT_SSH_PORT:-3000}"

echo ""
while true; do
    read -rsp "4. Enter passphrase for Sub-CA private keys (min 4 chars) [Enter = generate a random one]: " SUBCA_PASS
    echo ""
    SUBCA_PASS="${SUBCA_PASS:-$(openssl rand -base64 18 | tr -d '/+=')}"
    [[ ${#SUBCA_PASS} -ge 4 ]] && break
    warn "Passphrase must be at least 4 characters."
done

while true; do
    read -rsp "5. Enter password for step-ca ACME server [Enter = generate a random one]: " STEP_PASS
    echo ""
    STEP_PASS="${STEP_PASS:-$(openssl rand -base64 18 | tr -d '/+=')}"
    [[ ${#STEP_PASS} -ge 4 ]] && break
    warn "Password must be at least 4 characters."
done

while true; do
    read -rsp "4b. Enter passphrase for the ROOT CA key (kept on the offline Root VM) [Enter = generate a random one]: " ROOT_PASS
    echo ""
    ROOT_PASS="${ROOT_PASS:-$(openssl rand -base64 24 | tr -d '/+=')}"
    [[ ${#ROOT_PASS} -ge 8 ]] && break
    warn "Root passphrase must be at least 8 characters."
done

echo ""
echo "6. CA Web Portal Admin Login Credentials:"
read -rp "   Portal Admin Username [default: admin]: " PORTAL_ADMIN_USER
PORTAL_ADMIN_USER="${PORTAL_ADMIN_USER:-admin}"
while true; do
    read -rsp "   Portal Admin Password (min 4 chars) [Enter = generate a random one]: " PORTAL_ADMIN_PASS
    echo ""
    PORTAL_ADMIN_PASS="${PORTAL_ADMIN_PASS:-$(openssl rand -base64 12 | tr -d '/+=')}"
    [[ ${#PORTAL_ADMIN_PASS} -ge 4 ]] && break
    warn "Portal password must be at least 4 characters."
done

echo ""
echo "7. Server PGP Key Details (for Mutual Certification):"
read -rp "   PGP Real Name [default: Dhrubotara Diagnostics CA]: " PGP_NAME
PGP_NAME="${PGP_NAME:-Dhrubotara Diagnostics CA}"
read -rp "   PGP Email Address [default: admin@$DOMAIN]: " PGP_EMAIL
PGP_EMAIL="${PGP_EMAIL:-admin@$DOMAIN}"
read -rsp "   PGP Key Passphrase (leave empty for passwordless demo key): " PGP_PASS
echo ""

echo ""
read -rp "8. Do you already have client-pgp.asc on this machine to sign now? (y/N) [default: N]: " HAS_CLIENT_PGP
CLIENT_PGP_PATH=""
if [[ "${HAS_CLIENT_PGP:-N}" =~ ^[Yy]$ ]]; then
    read -rp "   Enter full path to client-pgp.asc [default: $HOME/client-pgp.asc]: " CLIENT_PGP_PATH
    CLIENT_PGP_PATH="${CLIENT_PGP_PATH:-$HOME/client-pgp.asc}"
fi

echo ""
# Lab secrets are written once to a root-only file, never to the repo or the screen log
sudo install -m 600 -o root -g root /dev/null /root/dhrubotara-lab-secrets.txt
printf 'ROOT_CA_PASSPHRASE=%s\nSUBCA_PASSPHRASE=%s\nSTEP_CA_PASSWORD=%s\nPORTAL_ADMIN=%s\nPORTAL_PASSWORD=%s\n' \
  "$ROOT_PASS" "$SUBCA_PASS" "$STEP_PASS" "$PORTAL_ADMIN_USER" "$PORTAL_ADMIN_PASS" | sudo tee /root/dhrubotara-lab-secrets.txt > /dev/null
ok "Secrets saved to /root/dhrubotara-lab-secrets.txt (root only). Read with: sudo cat /root/dhrubotara-lab-secrets.txt"
ok "Configuration locked: DOMAIN=$DOMAIN | SERVER_IP=$SERVER_IP | CLIENT_IP=$CLIENT_IP | SSH_PORT=$SSH_PORT | USER=$USER"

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
if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]] && command -v nmcli &>/dev/null; then
    log "Phase 2: Configuring static IP $SERVER_IP/24 on '$NM_CONN'..."
    if ! nmcli -t -f NAME connection show | grep -qx "$NM_CONN" && [[ -n "$HO_DEV" ]]; then
        sudo nmcli connection add type ethernet ifname "$HO_DEV" con-name "$NM_CONN" >/dev/null 2>&1 || true
    fi
    sudo nmcli connection modify "$NM_CONN" ipv4.addresses "$SERVER_IP/24"
    sudo nmcli connection modify "$NM_CONN" ipv4.method manual
    sudo nmcli connection modify "$NM_CONN" ipv4.gateway ""
    sudo nmcli connection modify "$NM_CONN" ipv4.never-default yes
    sudo nmcli connection modify "$NM_CONN" ipv4.dns "127.0.0.1"
    sudo nmcli connection modify "$NM_CONN" ipv4.ignore-auto-dns yes
    sudo nmcli connection up "$NM_CONN"
    ok "Static IP $SERVER_IP configured."
else
    log "Phase 2: Keeping active IP ($SERVER_IP)."
fi

# ==============================================================================
# PHASE 3: Apache2, BIND9 DNS, and Hardened OpenSSH
# ==============================================================================
log "Phase 3: Installing and configuring Apache2, BIND9 DNS, and Hardened OpenSSH (Port $SSH_PORT)..."
sudo apt install -y apache2 curl bind9 bind9-utils bind9-doc bind9-dnsutils openssh-server libnss3-tools python3 sqlite3
sudo systemctl enable apache2 >/dev/null 2>&1 || true
sudo systemctl enable --now named 2>/dev/null || sudo systemctl start named

# Harden OpenSSH (migrate off port 22 -> $SSH_PORT, PermitRootLogin no, AllowUsers $USER)
sudo mkdir -p /etc/ssh/sshd_config.d
sudo tee /etc/ssh/sshd_config.d/99-cse487-hardening.conf > /dev/null << EOF
# CSE487 Hardened OpenSSH Configuration
Port $SSH_PORT
PermitRootLogin no
AllowUsers $USER
PasswordAuthentication yes
PubkeyAuthentication yes
MaxAuthTries 4
EOF
# Disable ssh.socket (Ubuntu 24.04+/26.04) so sshd binds Port $SSH_PORT directly
sudo systemctl disable --now ssh.socket 2>/dev/null || true
sudo sshd -t
sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd
sudo systemctl restart ssh 2>/dev/null || sudo systemctl restart sshd

# Ensure www-data has /usr/sbin/nologin shell (defence-in-depth)
sudo usermod -s /usr/sbin/nologin www-data 2>/dev/null || true

# Detect upstream DNS from NAT interface if available, fallback to 8.8.8.8 / 1.1.1.1
UPSTREAM_DNS=$(grep -E '^nameserver[[:space:]]+' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | grep -vE '^(127\.|::1)' | head -n 2 || true)
FWD_BLOCK="        8.8.8.8;\n        1.1.1.1;"
if [[ -n "$UPSTREAM_DNS" ]]; then
    FWD_BLOCK=""
    for d in $UPSTREAM_DNS 8.8.8.8 1.1.1.1; do
        FWD_BLOCK="${FWD_BLOCK}        ${d};\n"
    done
fi

sudo tee /etc/bind/named.conf.options > /dev/null << EOF
options {
    directory "/var/cache/bind";

    forwarders {
$(echo -e "$FWD_BLOCK")    };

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
LAB_SUBNET="${OCT1}.${OCT2}.${OCT3}.0/24"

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
sudo chattr -i /etc/resolv.conf 2>/dev/null || true
sudo rm -f /etc/resolv.conf
echo -e "search $DOMAIN\nnameserver 127.0.0.1" | sudo tee /etc/resolv.conf > /dev/null

ok "Apache2, BIND9 (named: $DOMAIN -> $SERVER_IP, client -> $CLIENT_IP), and OpenSSH (Port $SSH_PORT) active."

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

openssl req -x509 -sha256 -days 3650 -newkey rsa:4096 \
  -passout "pass:$ROOT_PASS" \
  -keyout "$HOME/pki/rootca/private/rootca.key" \
  -out "$HOME/pki/rootca/certs/rootca.crt" \
  -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Dhrubotara Diagnostics Ltd (Lab PKI)/CN=Dhrubotara Lab Root CA"
chmod 400 "$HOME/pki/rootca/private/rootca.key"

cat << EOF > "$HOME/pki/subca.ext"
[ v3_subca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
crlDistributionPoints = URI:http://$SERVER_IP/crl/rootca.crl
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
      -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd (Lab PKI)/CN=Dhrubotara ${UPPER_TIER} Issuing CA"

    openssl x509 -req \
      -in "$HOME/pki/${TIER}subca/${TIER}subca.csr" \
      -CA "$HOME/pki/rootca/certs/rootca.crt" \
      -CAkey "$HOME/pki/rootca/private/rootca.key" -passin "pass:$ROOT_PASS" \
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

[ server_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:$OCSP_PORT

[ client_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:$OCSP_PORT

[ doc_sign_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, nonRepudiation
extendedKeyUsage = 1.3.6.1.5.5.7.3.36, emailProtection
crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:$OCSP_PORT
EOF
done

# Root CA database + CRL so an issuing CA can be revoked later from the offline Root VM (R4, R7)
cat << EOF > "$HOME/pki/rootca/openssl.cnf"
[ ca ]
default_ca = CA_root
[ CA_root ]
dir = $HOME/pki/rootca
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
crlnumber = \$dir/crlnumber
certificate = \$dir/certs/rootca.crt
private_key = \$dir/private/rootca.key
default_md = sha256
default_crl_days = 180
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
[ v3_subca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
crlDistributionPoints = URI:http://$SERVER_IP/crl/rootca.crl
EOF
for TIER in dv ov ev; do
    openssl ca -config "$HOME/pki/rootca/openssl.cnf" -passin "pass:$ROOT_PASS" \
      -valid "$HOME/pki/${TIER}subca/certs/${TIER}subca.crt" 2>/dev/null || true
done
openssl ca -config "$HOME/pki/rootca/openssl.cnf" -passin "pass:$ROOT_PASS" -gencrl \
  -out "$HOME/pki/rootca/crl/rootca.crl"

# Take Root CA private key offline after signing Sub-CAs (R4)
chmod 000 "$HOME/pki/rootca/private/rootca.key"
echo "Root CA private key (AES-256 encrypted) locked (chmod 000). Move it to the powered-off Root CA VM with: RootCA/root_ceremony.sh export-from-server. Locked at $(date -u '+%Y-%m-%d %H:%M:%S UTC') after signing DV/OV/EV Issuing Sub-CAs." > "$HOME/pki/rootca/OFFLINE_STATUS.txt"
ok "Two-Tier PKI (Offline RootCA + Online DV:8888, OV:8889, EV:8890 Sub-CAs) built."

# ==============================================================================
# PHASE 5: Server, Revoke-Demo, Expiring-Soon, mTLS Branch & Doc-Signing Certs
# ==============================================================================
log "Phase 5: Issuing Wildcard, Revoke-Demo, Expiring-Soon, mTLS Branch & Doc-Signing Certs..."
cat << EOF > "$HOME/pki/wildcard.ext"
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
tlsfeature = status_request
crlDistributionPoints = URI:http://$SERVER_IP/crl/dvsubca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888
subjectAltName = DNS:$DOMAIN, DNS:*.$DOMAIN, IP:$SERVER_IP, IP:127.0.0.1
EOF

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/wildcard-$DOMAIN.key" \
  -out "$HOME/pki/wildcard-$DOMAIN.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/CN=*.$DOMAIN"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -in "$HOME/pki/wildcard-$DOMAIN.csr" \
  -out "$HOME/pki/wildcard-$DOMAIN.crt" \
  -extfile "$HOME/pki/wildcard.ext" -batch

cat "$HOME/pki/wildcard-$DOMAIN.crt" \
    "$HOME/pki/dvsubca/certs/dvsubca.crt" \
    "$HOME/pki/rootca/certs/rootca.crt" \
    > "$HOME/pki/wildcard-$DOMAIN-chain.pem"

# Live Revocable Demo site: https://revoke-demo.<domain>
cat << EOF > "$HOME/pki/revoke-demo.ext"
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://$SERVER_IP/crl/dvsubca.crl
authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888
subjectAltName = DNS:revoke-demo.$DOMAIN
EOF

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/revoke-demo.$DOMAIN.key" \
  -out "$HOME/pki/revoke-demo.$DOMAIN.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/CN=revoke-demo.$DOMAIN"

openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" \
  -in "$HOME/pki/revoke-demo.$DOMAIN.csr" \
  -out "$HOME/pki/revoke-demo.$DOMAIN.crt" \
  -extfile "$HOME/pki/revoke-demo.ext" -batch

cat "$HOME/pki/revoke-demo.$DOMAIN.crt" \
    "$HOME/pki/dvsubca/certs/dvsubca.crt" \
    "$HOME/pki/rootca/certs/rootca.crt" \
    > "$HOME/pki/revoke-demo.$DOMAIN-chain.pem"

# Short-validity (1 day) certificate to trigger R7 Expiry Warning monitor
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/expiring-soon.$DOMAIN.key" \
  -out "$HOME/pki/expiring-soon.$DOMAIN.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/CN=expiring-soon.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -days 1 -extensions server_cert \
  -in "$HOME/pki/expiring-soon.$DOMAIN.csr" \
  -out "$HOME/pki/expiring-soon.$DOMAIN.crt" -batch

# Document-signing certificates (R8: genuine pathologist + revoked pathologist)
mkdir -p "$HOME/pki/docsign" "$HOME/pki/mtls-samples"
chmod 700 "$HOME/pki/docsign" "$HOME/pki/mtls-samples"

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/docsign/pathologist1.key" \
  -out "$HOME/pki/docsign/pathologist1.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/OU=Pathology/CN=Dr. Synthetic Pathologist/emailAddress=pathologist1@$DOMAIN"
openssl ca -config "$HOME/pki/ovsubca/openssl.cnf" -extensions doc_sign_cert \
  -in "$HOME/pki/docsign/pathologist1.csr" \
  -out "$HOME/pki/docsign/pathologist1.crt" -batch
cat "$HOME/pki/docsign/pathologist1.crt" "$HOME/pki/ovsubca/certs/ovsubca.crt" "$HOME/pki/rootca/certs/rootca.crt" \
  > "$HOME/pki/docsign/pathologist1-chain.pem"

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/docsign/pathologist-revoked.key" \
  -out "$HOME/pki/docsign/pathologist-revoked.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/OU=Pathology/CN=Dr. Revoked Signer/emailAddress=pathologist-revoked@$DOMAIN"
openssl ca -config "$HOME/pki/ovsubca/openssl.cnf" -extensions doc_sign_cert \
  -in "$HOME/pki/docsign/pathologist-revoked.csr" \
  -out "$HOME/pki/docsign/pathologist-revoked.crt" -batch
openssl ca -config "$HOME/pki/ovsubca/openssl.cnf" -revoke "$HOME/pki/docsign/pathologist-revoked.crt" -crl_reason keyCompromise

# Branch mTLS Client Certificates (R6: valid, revoked, expired)
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/mtls-samples/branch1-valid.key" \
  -out "$HOME/pki/mtls-samples/branch1-valid.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/OU=Branch-01/CN=branch1.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -extensions client_cert \
  -in "$HOME/pki/mtls-samples/branch1-valid.csr" \
  -out "$HOME/pki/mtls-samples/branch1-valid.crt" -batch

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/mtls-samples/branch-revoked.key" \
  -out "$HOME/pki/mtls-samples/branch-revoked.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/OU=Branch-Revoked/CN=branch-revoked.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -extensions client_cert \
  -in "$HOME/pki/mtls-samples/branch-revoked.csr" \
  -out "$HOME/pki/mtls-samples/branch-revoked.crt" -batch
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -revoke "$HOME/pki/mtls-samples/branch-revoked.crt" -crl_reason affiliationChanged

openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/pki/mtls-samples/branch-expired.key" \
  -out "$HOME/pki/mtls-samples/branch-expired.csr" \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/OU=Branch-Expired/CN=branch-expired.$DOMAIN"
openssl ca -config "$HOME/pki/dvsubca/openssl.cnf" -extensions client_cert \
  -startdate 20240101000000Z -enddate 20240102000000Z \
  -in "$HOME/pki/mtls-samples/branch-expired.csr" \
  -out "$HOME/pki/mtls-samples/branch-expired.crt" -batch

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
# PHASE 6: Apache2 Strict TLS 1.2/1.3, HSTS, mTLS, Modern UI Portals & Helpers
# ==============================================================================
log "Phase 6: Configuring Apache2 TLS 1.2/1.3, HSTS, OCSP Stapling, mTLS & Modern Web Portals..."
# Reset ports.conf and stale VirtualHosts from any prior/cloned installation
sudo tee /etc/apache2/ports.conf > /dev/null << 'EOF'
Listen 80

<IfModule ssl_module>
	Listen 443
</IfModule>

<IfModule mod_gnutls.c>
	Listen 443
</IfModule>
EOF
for OLD_SITE in /etc/apache2/sites-enabled/*.conf; do
    [[ -e "$OLD_SITE" ]] || continue
    BASE_S=$(basename "$OLD_SITE")
    [[ "$BASE_S" == "000-default.conf" ]] || sudo a2dissite "$BASE_S" >/dev/null 2>&1 || true
done
sudo a2ensite 000-default.conf >/dev/null 2>&1 || true
sudo tee /etc/apache2/conf-available/servername.conf > /dev/null << EOF
ServerName $DOMAIN
EOF
sudo a2enconf servername >/dev/null 2>&1 || true
sudo cp "$HOME/pki/wildcard-$DOMAIN-chain.pem" "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo cp "$HOME/pki/wildcard-$DOMAIN.key" "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chmod 644 "/etc/ssl/certs/wildcard-$DOMAIN-chain.pem"
sudo chmod 600 "/etc/ssl/private/wildcard-$DOMAIN.key"
sudo chown root:root "/etc/ssl/private/wildcard-$DOMAIN.key"

sudo cp "$HOME/pki/revoke-demo.$DOMAIN-chain.pem" "/etc/ssl/certs/revoke-demo.$DOMAIN-chain.pem"
sudo cp "$HOME/pki/revoke-demo.$DOMAIN.key" "/etc/ssl/private/revoke-demo.$DOMAIN.key"
sudo chmod 644 "/etc/ssl/certs/revoke-demo.$DOMAIN-chain.pem"
sudo chmod 600 "/etc/ssl/private/revoke-demo.$DOMAIN.key"
sudo chown root:root "/etc/ssl/private/revoke-demo.$DOMAIN.key"

sudo cp "$HOME/pki/local-demo.test-chain.pem" "/etc/ssl/certs/local-demo.test-chain.pem"
sudo cp "$HOME/pki/local-demo.test.key" "/etc/ssl/private/local-demo.test.key"
sudo chmod 644 "/etc/ssl/certs/local-demo.test-chain.pem"
sudo chmod 600 "/etc/ssl/private/local-demo.test.key"
sudo chown root:root "/etc/ssl/private/local-demo.test.key"

cat "$HOME/pki/dvsubca/certs/dvsubca.crt" "$HOME/pki/ovsubca/certs/ovsubca.crt" "$HOME/pki/rootca/certs/rootca.crt" \
  | sudo tee /etc/ssl/certs/dhrubotara-ca-chain.pem > /dev/null
sudo chmod 644 /etc/ssl/certs/dhrubotara-ca-chain.pem

sudo a2enmod ssl headers rewrite
sudo mkdir -p /var/www/html/crl /var/www/local-demo /var/www/portal/reports /var/www/doctor /var/www/upload/received /var/www/revoke-demo /var/lib/ca-portal/gnupg /var/log/pki-audit
sudo cp "$HOME/pki/rootca/certs/rootca.crt" /var/www/html/RootCA.pem
sudo chmod 644 /var/www/html/RootCA.pem
sudo chattr -a /var/log/pki-audit/issuance.log 2>/dev/null || true
sudo touch /var/log/dhrubotara-upload.log /var/log/pki-audit/issuance.log /var/log/pki-audit/alerts.log /var/log/pki-audit/expiry_warnings.log
sudo chown www-data:www-data /var/www/upload/received /var/log/dhrubotara-upload.log
sudo chmod 755 /var/log/pki-audit
sudo chmod 644 /var/log/pki-audit/*.log

# Self-signed invalid fallback cert used when a domain's cert is revoked
if [[ ! -f /etc/ssl/certs/revoked-snakeoil.pem ]]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
      -keyout /etc/ssl/private/revoked-snakeoil.key \
      -out /etc/ssl/certs/revoked-snakeoil.pem \
      -subj "/CN=revoked.invalid" 2>/dev/null || true
    sudo chmod 600 /etc/ssl/private/revoked-snakeoil.key 2>/dev/null || true
fi

# Global OCSP Stapling + Strict TLS 1.2/1.3 Strong Ciphers + HSTS (R5)
sudo tee /etc/apache2/conf-available/ocsp-stapling.conf > /dev/null << 'EOF'
SSLStaplingCache "shmcb:${APACHE_RUN_DIR}/ssl_stapling(32768)"
SSLStaplingResponderTimeout 5
SSLStaplingReturnResponderErrors off
SSLStaplingFakeTryLater off
EOF

sudo tee /etc/apache2/conf-available/tls-hardening.conf > /dev/null << 'EOF'
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
SSLHonorCipherOrder on
SSLCompression off
SSLSessionTickets off
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
EOF
sudo a2enconf ocsp-stapling tls-hardening

# Shared Modern UI CSS served across portals
sudo tee /var/www/html/portal-theme.css > /dev/null << 'EOF'
:root {
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #1a2335;
  --border: #263248;
  --text: #e5e7eb;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --accent-dim: rgba(56, 189, 248, 0.14);
  --green: #34d399;
  --green-dim: rgba(52, 211, 153, 0.14);
  --amber: #fbbf24;
  --amber-dim: rgba(251, 191, 36, 0.14);
  --red: #f87171;
  --red-dim: rgba(248, 113, 113, 0.14);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; line-height: 1.5; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre { font-family: var(--mono); }
.topbar { background: var(--surface); border-bottom: 1px solid var(--border); }
.topbar-inner { max-width: 1220px; margin: 0 auto; padding: 12px 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.brand { font-size: 16px; font-weight: 700; color: #fff; display: flex; align-items: center; gap: 10px; }
.brand-pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: var(--accent-dim); color: var(--accent); border: 1px solid rgba(56,189,248,0.35); font-weight: 600; }
.nav { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.nav a { padding: 6px 11px; border-radius: 6px; font-size: 12.5px; font-weight: 600; color: var(--muted); border: 1px solid transparent; }
.nav a:hover, .nav a.active { color: #fff; background: var(--surface-2); border-color: var(--border); text-decoration: none; }
.nav a.active { color: var(--accent); background: var(--accent-dim); border-color: rgba(56,189,248,0.35); }
.nav a.danger-link { color: var(--red); border-color: rgba(248,113,113,0.35); background: var(--red-dim); }
.wrap { max-width: 1220px; margin: 0 auto; padding: 20px 18px 48px; }
.hero { background: #131c31; border: 1px solid var(--border); border-radius: 8px; padding: 18px 20px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; }
.hero h1 { margin: 0 0 6px; font-size: 20px; color: #fff; }
.hero p { margin: 0; color: var(--muted); max-width: 780px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; margin-bottom: 14px; }
.card h2 { margin: 0 0 10px; font-size: 16.5px; color: #fff; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.card h3 { margin: 14px 0 8px; font-size: 14.5px; color: #f1f5f9; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
.stat-strip { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
.stat-pill { background: var(--surface); border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; font-size: 12px; color: var(--muted); }
.stat-pill strong { color: var(--accent); }
label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin: 10px 0 4px; }
input[type=text], input[type=password], input[type=email], input[type=number], select, textarea {
  width: 100%; padding: 8px 10px; background: var(--bg); color: #fff; border: 1px solid var(--border);
  border-radius: 6px; font-family: var(--mono); font-size: 12.5px; outline: none;
}
input:focus, select:focus, textarea:focus { border-color: var(--accent); }
input[type=checkbox] { width: auto; margin-right: 6px; accent-color: var(--accent); }
button, .btn {
  display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 6px;
  font-size: 12.5px; font-weight: 700; cursor: pointer; border: 1px solid transparent;
  background: var(--accent); color: #081221; text-decoration: none; margin: 8px 6px 0 0;
}
button:hover, .btn:hover { background: #7dd3fc; text-decoration: none; }
.btn-sm { padding: 5px 10px; font-size: 11.5px; margin: 2px 4px 2px 0; }
.btn-green { background: var(--green); color: #052e16; }
.btn-green:hover { background: #6ee7b7; }
.btn-red { background: var(--red); color: #450a0a; }
.btn-red:hover { background: #fca5a5; }
.btn-amber { background: var(--amber); color: #451a03; }
.btn-ghost { background: var(--surface-2); color: var(--text); border-color: var(--border); }
.btn-ghost:hover { border-color: var(--accent); color: #fff; background: var(--surface-2); }
.alert { padding: 12px 14px; border-radius: 8px; margin-bottom: 14px; white-space: pre-wrap; font-size: 13px; border-left: 4px solid var(--accent); background: var(--accent-dim); color: #e0f2fe; }
.alert.ok { border-left-color: var(--green); background: var(--green-dim); color: #d1fae5; }
.alert.warn { border-left-color: var(--amber); background: var(--amber-dim); color: #fef3c7; }
.alert.err { border-left-color: var(--red); background: var(--red-dim); color: #fee2e2; }
.danger-box { background: var(--red-dim); border: 1px solid rgba(248,113,113,0.45); border-radius: 8px; padding: 14px; margin-bottom: 12px; }
pre, textarea.out { background: #050811; color: #a5f3fc; border: 1px solid #1e293b; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 12px; line-height: 1.45; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border: 1px solid var(--border); padding: 9px 10px; text-align: left; vertical-align: top; }
th { background: var(--surface-2); color: #f8fafc; font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
.badge-v { background: var(--green-dim); color: var(--green); border: 1px solid rgba(52,211,153,0.35); }
.badge-r { background: var(--red-dim); color: var(--red); border: 1px solid rgba(248,113,113,0.35); }
.badge-amber { background: var(--amber-dim); color: var(--amber); border: 1px solid rgba(251,191,36,0.35); }
.badge-info { background: var(--accent-dim); color: var(--accent); border: 1px solid rgba(56,189,248,0.35); }
.tabs { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.tab-btn { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; margin: 0; }
.tab-btn.active { background: var(--accent-dim); color: var(--accent); border-color: rgba(56,189,248,0.45); }
.tab-pane { display: none; }
.tab-pane.active { display: block; }
.ws-bar { display: flex; gap: 6px; flex-wrap: wrap; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 6px; margin-bottom: 14px; }
.ws-tab { background: transparent; color: var(--muted); border: 1px solid transparent; padding: 8px 14px; border-radius: 6px; font-size: 13px; font-weight: 700; cursor: pointer; margin: 0; }
.ws-tab:hover { color: #fff; background: var(--surface-2); }
.ws-tab.active { background: var(--accent-dim); color: var(--accent); border-color: rgba(56,189,248,0.45); }
.ws-pane { display: none; }
.ws-pane.active { display: block; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 14px; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
.kpi-num { font-size: 24px; font-weight: 800; color: #fff; line-height: 1.1; }
.kpi-lbl { font-size: 12px; color: var(--muted); margin-top: 4px; }
.filter-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
.filter-bar input, .filter-bar select { width: auto; min-width: 150px; flex: 1; }
details.compact { background: var(--surface-2); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; margin-top: 10px; }
details.compact summary { cursor: pointer; font-weight: 700; font-size: 12.5px; color: var(--accent); }
.flow-strip { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 10px 0; }
.flow-step { background: var(--surface-2); border: 1px solid var(--border); padding: 5px 10px; border-radius: 5px; font-size: 12px; font-weight: 600; color: #e2e8f0; }
.foot { margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.pki-modal-backdrop { position: fixed; inset: 0; background: rgba(4, 8, 18, 0.78); backdrop-filter: blur(3px); display: none; align-items: center; justify-content: center; padding: 16px; z-index: 9999; }
.pki-modal-backdrop.open { display: flex; }
.pki-modal { width: 100%; max-width: 780px; max-height: 92vh; overflow-y: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 20px; box-shadow: 0 20px 50px rgba(0,0,0,0.6); }
.pki-modal-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 14px; }
.pki-modal-head h2 { margin: 0; font-size: 17px; color: #fff; }
.path-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 8px; margin: 10px 0 14px; }
.path-item { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 12px; word-break: break-all; }
.path-item strong { display: block; color: var(--muted); font-size: 11px; text-transform: uppercase; margin-bottom: 2px; }
EOF

# Helper to install portal pages consistently (used by both fresh.sh and upgrade.sh)
install_portal_static_pages() {
local DOM="$1"
cat << EOF | sudo tee /var/www/html/index.html /var/www/html/home.html > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dhrubotara Diagnostics — Security &amp; PKI Infrastructure ($DOM)</title>
  <link rel="stylesheet" href="/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Dhrubotara Diagnostics PKI <span class="brand-pill">$DOM</span></div>
      <nav class="nav">
        <a href="/home.html" class="active">Lab Home</a>
        <a href="/index.php">CA &amp; Admin Portal</a>
        <a href="https://portal.$DOM/">Patient Portal</a>
        <a href="https://doctor.$DOM/">Doctor Verifier</a>
        <a href="https://upload.$DOM/">Branch mTLS</a>
        <a href="https://revoke-demo.$DOM/">Revoke Demo</a>
        <a href="https://local-demo.test/" class="danger-link">Pre-Revoked Site</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <section class="hero">
      <div>
        <h1>Dhrubotara Diagnostics Ltd. — Zero-Trust PKI Lab</h1>
        <p>Isolated 2-VM Cybersecurity Infrastructure (CSE487 Track 2): Offline 4096-bit Root CA, DV/OV/EV Issuing Sub-CAs, TLS 1.2/1.3 + HSTS, Mutual TLS Branch Uploads, OpenSSL CMS Signed PDF Reports, Browser WebCrypto Keygen, and UFW/Suricata Active Defense.</p>
      </div>
      <span class="badge badge-v">TLS 1.3 &bull; HSTS &bull; OCSP Stapling</span>
    </section>

    <div class="stat-strip">
      <span class="stat-pill"><strong>Root CA:</strong> Offline (chmod 000)</span>
      <span class="stat-pill"><strong>Sub-CAs:</strong> DV (:8888) &bull; OV (:8889) &bull; EV (:8890)</span>
      <span class="stat-pill"><strong>ACME:</strong> step-ca (:9000, 5-min certs)</span>
      <span class="stat-pill"><strong>IDS/Firewall:</strong> Suricata + UFW Default-Deny</span>
      <span class="stat-pill"><strong>SSH:</strong> Hardened Non-Standard Port</span>
    </div>

    <div class="grid-3">
      <div class="card">
        <h2>CA &amp; Admin Portal <span class="badge badge-info">Core</span></h2>
        <p style="color:var(--muted);">Register/Login (Argon2id + 5-attempt lockout), generate keys locally via WebCrypto API, sign CSRs under DV/OV/EV, deploy websites, revoke certs, and inspect SHA-256 audit logs.</p>
        <a class="btn" href="https://$DOM/index.php">Open CA Portal &rarr;</a>
      </div>
      <div class="card">
        <h2>Patient Portal <span class="badge badge-v">Signed PDFs</span></h2>
        <p style="color:var(--muted);">Download synthetic diagnostic lab reports signed by Dr. Synthetic Pathologist using OpenSSL CMS (<code>.p7s</code>), plus tampered and revoked-signer test cases.</p>
        <a class="btn btn-green" href="https://portal.$DOM/">Open Patient Portal &rarr;</a>
      </div>
      <div class="card">
        <h2>Doctor PDF Verifier <span class="badge badge-v">R8 Verify</span></h2>
        <p style="color:var(--muted);">One-click verification for referring doctors and employers: validates detached CMS signatures against Dhrubotara's CA chain and live CRLs.</p>
        <a class="btn btn-green" href="https://doctor.$DOM/">Open Doctor Verifier &rarr;</a>
      </div>
      <div class="card">
        <h2>Branch Upload (mTLS) <span class="badge badge-info">R6 mTLS</span></h2>
        <p style="color:var(--muted);">Strict client-certificate authenticated endpoint. Rejects missing, rogue-CA, revoked, expired, and wrong-EKU (<code>serverAuth</code>) certificates.</p>
        <a class="btn" href="https://upload.$DOM/">Open mTLS Service &rarr;</a>
      </div>
      <div class="card">
        <h2>Revoke-Demo Site <span class="badge badge-info">Live R7</span></h2>
        <p style="color:var(--muted);">Live HTTPS site whose Apache VirtualHost is automatically torn down and replaced with a snakeoil block when revoked in the CA Portal.</p>
        <a class="btn" href="https://revoke-demo.$DOM/">Visit Revoke-Demo &rarr;</a>
      </div>
      <div class="card">
        <h2>Pre-Revoked Demo <span class="badge badge-r">Revoked</span></h2>
        <p style="color:var(--muted);">Intentionally revoked in DVSubCA to demonstrate browser CRL/OCSP rejection (<code>SEC_ERROR_REVOKED_CERTIFICATE</code>).</p>
        <a class="btn btn-red" href="https://local-demo.test/">Test Revoked Site &rarr;</a>
      </div>
    </div>

    <div class="card">
      <h2>Public Trust Anchors, CRLs &amp; Documentation</h2>
      <a class="btn btn-sm" href="/RootCA.pem">RootCA.pem</a>
      <a class="btn btn-sm" href="/ACMERootCA.pem">ACMERootCA.pem</a>
      <a class="btn btn-sm btn-ghost" href="/index.php?download=dvsubca">DVSubCA.crt</a>
      <a class="btn btn-sm btn-ghost" href="/index.php?download=ovsubca">OVSubCA.crt</a>
      <a class="btn btn-sm btn-ghost" href="/index.php?download=evsubca">EVSubCA.crt</a>
      <a class="btn btn-sm btn-ghost" href="/crl/dvsubca.crl">dvsubca.crl</a>
      <a class="btn btn-sm btn-ghost" href="/crl/ovsubca.crl">ovsubca.crl</a>
      <a class="btn btn-sm btn-ghost" href="/crl/evsubca.crl">evsubca.crl</a>
      <a class="btn btn-sm btn-ghost" href="/server-pgp.asc">server-pgp.asc</a>
      <a class="btn btn-sm btn-green" href="/instructions.pdf">Installation Guide (.pdf)</a>
    </div>

    <footer class="foot">
      <span>Dhrubotara Diagnostics Ltd. (Fictional Synthetic Lab — CSE487 Fall 2026)</span>
      <span>Strictly Isolated Host-Only Lab Network</span>
    </footer>
  </main>
</body>
</html>
EOF

cat << EOF | sudo tee /var/www/portal/index.html > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Patient Portal — portal.$DOM</title>
  <link rel="stylesheet" href="https://$DOM/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Patient Diagnostic Portal <span class="brand-pill">portal.$DOM</span></div>
      <nav class="nav">
        <a href="https://$DOM/home.html">Lab Home</a>
        <a href="https://$DOM/index.php">CA Portal</a>
        <a href="/" class="active">Patient Portal</a>
        <a href="https://doctor.$DOM/">Doctor Verifier</a>
        <a href="https://upload.$DOM/">Branch mTLS</a>
        <a href="https://revoke-demo.$DOM/">Revoke Demo</a>
        <a href="https://local-demo.test/" class="danger-link">Pre-Revoked</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <section class="hero">
      <div>
        <h1>Patient Portal — Cryptographically Signed PDF Reports</h1>
        <p>Every genuine report is signed with an Issuing-CA Document Signing certificate (<code>codeSigning, emailProtection</code>) using OpenSSL CMS (<code>.p7s</code>). Edited or revoked-key reports are immediately detected by the Doctor Verifier.</p>
      </div>
      <span class="badge badge-v">R8 Document Signing</span>
    </section>
    <div class="card">
      <h2>Available Synthetic Lab Reports</h2>
      <table>
        <thead>
          <tr><th>Patient ID (Synthetic)</th><th>Test Panel</th><th>Verification Case</th><th>Downloads</th></tr>
        </thead>
        <tbody>
          <tr>
            <td><code>PAT-1001</code></td>
            <td>Lipid Profile &amp; HbA1c (5.4% Normal)</td>
            <td><span class="badge badge-v">Genuine Valid Signature</span></td>
            <td>
              <a class="btn btn-sm btn-green" href="/reports/report-1001.pdf">report-1001.pdf</a>
              <a class="btn btn-sm btn-ghost" href="/reports/report-1001.pdf.p7s">.p7s Signature</a>
            </td>
          </tr>
          <tr>
            <td><code>PAT-1001 (Tampered)</code></td>
            <td>HbA1c Altered to 9.8% (Forged Copy)</td>
            <td><span class="badge badge-r">Integrity Failure Test</span></td>
            <td>
              <a class="btn btn-sm btn-red" href="/reports/report-1001-tampered.pdf">report-1001-tampered.pdf</a>
              <span style="color:var(--muted);font-size:12px;">(Compare against original .p7s)</span>
            </td>
          </tr>
          <tr>
            <td><code>PAT-1002 (Revoked)</code></td>
            <td>CBC Panel (Signed by Compromised Key)</td>
            <td><span class="badge badge-r">Revoked Signer CRL Test</span></td>
            <td>
              <a class="btn btn-sm btn-amber" href="/reports/report-1002-revoked.pdf">report-1002-revoked.pdf</a>
              <a class="btn btn-sm btn-ghost" href="/reports/report-1002-revoked.pdf.p7s">.p7s Signature</a>
            </td>
          </tr>
        </tbody>
      </table>
      <div style="margin-top:14px;">
        <a class="btn" href="https://doctor.$DOM/">Verify These Reports in Doctor Portal &rarr;</a>
      </div>
    </div>
  </main>
</body>
</html>
EOF

cat << EOF | sudo tee /var/www/revoke-demo/index.html > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Revocable HTTPS Site — revoke-demo.$DOM</title>
  <link rel="stylesheet" href="https://$DOM/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Revocable HTTPS Demonstration <span class="brand-pill">revoke-demo.$DOM</span></div>
      <nav class="nav">
        <a href="https://$DOM/home.html">Lab Home</a>
        <a href="https://$DOM/index.php">CA Admin Portal</a>
        <a href="https://portal.$DOM/">Patient Portal</a>
        <a href="https://doctor.$DOM/">Doctor Verifier</a>
        <a href="https://upload.$DOM/">Branch mTLS</a>
        <a href="/" class="active">Revoke Demo</a>
        <a href="https://local-demo.test/" class="danger-link">Pre-Revoked</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <div class="card">
      <h2>Live HTTPS Site Active <span class="badge badge-v">Valid DV Certificate</span></h2>
      <p>This site currently serves an active Apache HTTPS VirtualHost (<code>revoke-demo.$DOM-ssl.conf</code>).</p>
      <p>When an administrator revokes this certificate inside the <a href="https://$DOM/index.php">CA Portal</a>, <code>revoke_and_disable_https.sh</code> revokes it in OpenSSL's database, regenerates <code>dvsubca.crl</code>, restarts the DV OCSP responder (<code>:8888</code>), and <strong>disables this HTTPS VirtualHost</strong>.</p>
      <a class="btn" href="https://$DOM/index.php">Open CA Portal to Test Revocation &rarr;</a>
    </div>
  </main>
</body>
</html>
EOF

cat << EOF | sudo tee /var/www/local-demo/index.html > /dev/null
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Local Revoked Demo — local-demo.test</title>
  <link rel="stylesheet" href="https://$DOM/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Pre-Revoked Certificate Demo <span class="brand-pill">local-demo.test</span></div>
      <nav class="nav">
        <a href="https://$DOM/home.html">Lab Home</a>
        <a href="https://$DOM/index.php">CA Portal</a>
        <a href="https://portal.$DOM/">Patient Portal</a>
        <a href="https://doctor.$DOM/">Doctor Verifier</a>
        <a href="https://upload.$DOM/">Branch mTLS</a>
        <a href="https://revoke-demo.$DOM/">Revoke Demo</a>
        <a href="/" class="danger-link active">Pre-Revoked</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <div class="card">
      <h2>Revoked Certificate Test Page <span class="badge badge-r">Status: REVOKED</span></h2>
      <p>This site intentionally presents a certificate revoked in <code>DVSubCA</code> (<code>dvsubca.crl</code> / OCSP port <code>8888</code>) with reason <code>keyCompromise</code>.</p>
      <p>A properly configured Firefox or LibreWolf client using <code>policies.json</code> and <code>user.js</code> CRL testing blocks this page with <code>SEC_ERROR_REVOKED_CERTIFICATE</code>.</p>
    </div>
  </main>
</body>
</html>
EOF
}

install_portal_static_pages "$DOMAIN"

# Generate 3 synthetic PDF lab reports & sign with OpenSSL CMS (R8)
sudo python3 - << 'PYEOF'
def write_pdf(path, title, body_lines):
    lines = [title, "=" * len(title)] + body_lines
    def esc(s): return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = "BT\n/F1 10 Tf\n40 750 Td\n15 TL\n" + "".join(f"({esc(l)}) Tj T*\n" for l in lines) + "ET\n"
    sb = stream.encode("latin-1", "replace")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(sb)} >>\nstream\n".encode() + sb + b"endstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offs = []
    for o in objs:
        offs.append(len(pdf)); pdf.extend(o)
    xp = len(pdf)
    pdf.extend(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode())
    for off in offs: pdf.extend(f"{off:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xp}\n%%EOF\n".encode())
    with open(path, "wb") as f: f.write(pdf)

write_pdf("/var/www/portal/reports/report-1001.pdf", "DHRUBOTARA DIAGNOSTICS - SYNTHETIC LAB REPORT", [
    "Report ID: REP-1001 (Synthetic Demo Data)",
    "Patient ID: PAT-1001 | Specimen: Whole Blood",
    "HbA1c: 5.4% (Normal Reference: < 5.7%)",
    "Approved By: Dr. Synthetic Pathologist (pathologist1)"
])
write_pdf("/var/www/portal/reports/report-1001-tampered.pdf", "DHRUBOTARA DIAGNOSTICS - SYNTHETIC LAB REPORT", [
    "Report ID: REP-1001 (Synthetic Demo Data)",
    "Patient ID: PAT-1001 | Specimen: Whole Blood",
    "HbA1c: 9.8% (EDITED / FORGED RESULT)",
    "Approved By: Dr. Synthetic Pathologist (pathologist1)"
])
write_pdf("/var/www/portal/reports/report-1002-revoked.pdf", "DHRUBOTARA DIAGNOSTICS - SYNTHETIC LAB REPORT", [
    "Report ID: REP-1002 (Signed with Compromised/Revoked Key)",
    "Patient ID: PAT-1002 | Specimen: Serum",
    "CBC Panel: Within Reference Range",
    "Approved By: Dr. Revoked Signer (REVOKED)"
])
PYEOF

sudo openssl cms -sign -binary -in /var/www/portal/reports/report-1001.pdf \
  -signer "$HOME/pki/docsign/pathologist1.crt" -inkey "$HOME/pki/docsign/pathologist1.key" \
  -certfile "$HOME/pki/ovsubca/certs/ovsubca.crt" -outform DER -out /var/www/portal/reports/report-1001.pdf.p7s
sudo openssl cms -sign -binary -in /var/www/portal/reports/report-1002-revoked.pdf \
  -signer "$HOME/pki/docsign/pathologist-revoked.crt" -inkey "$HOME/pki/docsign/pathologist-revoked.key" \
  -certfile "$HOME/pki/ovsubca/certs/ovsubca.crt" -outform DER -out /var/www/portal/reports/report-1002-revoked.pdf.p7s
sudo chmod 644 /var/www/portal/reports/*

# Doctor Portal: OpenSSL CMS PDF Report Verifier (R8)
sudo tee /var/www/doctor/index.php > /dev/null << EOF
<?php
\$ca_chain = "/etc/ssl/certs/dhrubotara-ca-chain.pem";
\$dv_crl   = "/var/www/html/crl/dvsubca.crl";
\$ov_crl   = "/var/www/html/crl/ovsubca.crl";
\$ev_crl   = "/var/www/html/crl/evsubca.crl";
\$res_msg  = "";
\$res_cls  = "info";

function verify_pdf_report(\$pdf_path, \$p7s_path, \$ca_chain, \$crls) {
    if (!file_exists(\$pdf_path) || !file_exists(\$p7s_path)) {
        return ["err", "Missing PDF or .p7s signature file."];
    }
    \$tmp_signer = tempnam(sys_get_temp_dir(), 'sig');
    \$cmd = "openssl cms -verify -binary -in " . escapeshellarg(\$p7s_path)
         . " -inform DER -content " . escapeshellarg(\$pdf_path)
         . " -CAfile " . escapeshellarg(\$ca_chain)
         . " -signer " . escapeshellarg(\$tmp_signer) . " -out /dev/null 2>&1";
    \$out = (string)shell_exec(\$cmd);
    if (strpos(\$out, "Verification successful") === false) {
        @unlink(\$tmp_signer);
        return ["err", "FAILED — Signature invalid or PDF report was tampered/edited!\nDetails: " . \$out];
    }
    \$subj = trim((string)shell_exec("openssl x509 -in " . escapeshellarg(\$tmp_signer) . " -subject -noout 2>/dev/null"));
    \$ser  = strtoupper(str_replace("serial=", "", trim((string)shell_exec("openssl x509 -in " . escapeshellarg(\$tmp_signer) . " -serial -noout 2>/dev/null"))));
    @unlink(\$tmp_signer);
    foreach (\$crls as \$crl_path) {
        if (!file_exists(\$crl_path)) continue;
        \$crl_txt = (string)shell_exec("openssl crl -in " . escapeshellarg(\$crl_path) . " -text -noout 2>/dev/null");
        if (\$ser !== "" && stripos(\$crl_txt, "Serial Number: \$ser") !== false) {
            return ["warn", "FLAGGED — Cryptographic signature matches file, BUT Signer Certificate (Serial \$ser) is REVOKED in CRL!\nSigner: \$subj"];
        }
    }
    return ["ok", "VERIFIED GENUINE — Authentic Dhrubotara Diagnostics PDF report.\nSigner: \$subj\nSerial: \$ser (Not Revoked)"];
}

if (isset(\$_POST['sample_case'])) {
    \$c = \$_POST['sample_case'];
    \$crls = [\$dv_crl, \$ov_crl, \$ev_crl];
    if (\$c === 'genuine') {
        [\$res_cls, \$res_msg] = verify_pdf_report("/var/www/portal/reports/report-1001.pdf", "/var/www/portal/reports/report-1001.pdf.p7s", \$ca_chain, \$crls);
    } elseif (\$c === 'tampered') {
        [\$res_cls, \$res_msg] = verify_pdf_report("/var/www/portal/reports/report-1001-tampered.pdf", "/var/www/portal/reports/report-1001.pdf.p7s", \$ca_chain, \$crls);
    } elseif (\$c === 'revoked') {
        [\$res_cls, \$res_msg] = verify_pdf_report("/var/www/portal/reports/report-1002-revoked.pdf", "/var/www/portal/reports/report-1002-revoked.pdf.p7s", \$ca_chain, \$crls);
    }
} elseif (isset(\$_FILES['pdf_file'], \$_FILES['p7s_file']) && is_uploaded_file(\$_FILES['pdf_file']['tmp_name']) && is_uploaded_file(\$_FILES['p7s_file']['tmp_name'])) {
    [\$res_cls, \$res_msg] = verify_pdf_report(\$_FILES['pdf_file']['tmp_name'], \$_FILES['p7s_file']['tmp_name'], \$ca_chain, [\$dv_crl, \$ov_crl, \$ev_crl]);
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Doctor Portal — PDF Verifier (doctor.$DOMAIN)</title>
  <link rel="stylesheet" href="https://$DOMAIN/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Referring Doctor Verifier <span class="brand-pill">doctor.$DOMAIN</span></div>
      <nav class="nav">
        <a href="https://$DOMAIN/home.html">Lab Home</a>
        <a href="https://$DOMAIN/index.php">CA Portal</a>
        <a href="https://portal.$DOMAIN/">Patient Portal</a>
        <a href="/" class="active">Doctor Verifier</a>
        <a href="https://$DOMAIN/index.php?tab=certs">Certificates</a>
        <a href="https://upload.$DOMAIN/">Branch mTLS</a>
        <a href="https://revoke-demo.$DOMAIN/">Revoke Demo</a>
        <a href="https://local-demo.test/" class="danger-link">Pre-Revoked</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <section class="hero">
      <div>
        <h1>Referring Doctor Portal — PDF Report Verifier</h1>
        <p>Verify any forwarded patient PDF report using its detached OpenSSL CMS signature (<code>.p7s</code>) against Dhrubotara's Issuing CA chain and live CRLs.</p>
      </div>
      <span class="badge badge-v">CMS + CRL Verification</span>
    </section>
    <?php if (\$res_msg !== ""): ?>
      <div class="alert <?= htmlspecialchars(\$res_cls) ?>"><?= htmlspecialchars(\$res_msg) ?></div>
    <?php endif; ?>
    <div class="grid-2">
      <div class="card">
        <h2>1. One-Click Lab Report Verification Demos (R8)</h2>
        <p style="color:var(--muted);">Test all three security outcomes directly without downloading files manually:</p>
        <form method="post">
          <button type="submit" class="btn-green" name="sample_case" value="genuine">Verify Genuine Report (report-1001.pdf)</button>
          <button type="submit" class="btn-red" name="sample_case" value="tampered">Verify Edited/Tampered Copy</button>
          <button type="submit" class="btn-amber" name="sample_case" value="revoked">Verify Revoked Signer Report</button>
        </form>
      </div>
      <div class="card">
        <h2>2. Upload &amp; Verify Custom PDF + .p7s Signature</h2>
        <form method="post" enctype="multipart/form-data">
          <label>PDF Report File (.pdf)</label>
          <input type="file" name="pdf_file" required style="color:var(--text);">
          <label>Detached CMS Signature (.p7s)</label>
          <input type="file" name="p7s_file" required style="color:var(--text);">
          <button type="submit">Verify Uploaded Report</button>
        </form>
      </div>
    </div>
  </main>
</body>
</html>
EOF

# Branch Upload Service (mTLS Protected — R6)
sudo tee /var/www/upload/index.php > /dev/null << EOF
<?php
\$log_file = "/var/log/dhrubotara-upload.log";
\$verify   = \$_SERVER['SSL_CLIENT_VERIFY'] ?? 'NONE';
\$dn       = \$_SERVER['SSL_CLIENT_S_DN'] ?? 'UNKNOWN';
\$cert_pem = \$_SERVER['SSL_CLIENT_CERT'] ?? '';
\$ip       = \$_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

\$eku_ok = false;
if (\$cert_pem !== '') {
    \$tmp = tempnam(sys_get_temp_dir(), 'mcert');
    file_put_contents(\$tmp, \$cert_pem);
    \$txt = (string)shell_exec("openssl x509 -in " . escapeshellarg(\$tmp) . " -text -noout 2>/dev/null");
    @unlink(\$tmp);
    if (strpos(\$txt, 'TLS Web Client Authentication') !== false) {
        \$eku_ok = true;
    }
}

if (\$verify !== 'SUCCESS' || !\$eku_ok) {
    \$reason = (\$verify !== 'SUCCESS') ? "SSL_CLIENT_VERIFY=\$verify" : "Wrong certificate type (missing TLS Web Client Authentication EKU)";
    @file_put_contents(\$log_file, gmdate('Y-m-d H:i:s') . " UTC [REFUSED] ip=\$ip dn=\"\$dn\" reason=\"\$reason\"\n", FILE_APPEND);
    http_response_code(403);
    echo "403 Forbidden — Branch mTLS upload refused (\$reason). Nothing stored.\n";
    exit;
}

\$upload_msg = "";
if (\$_SERVER['REQUEST_METHOD'] === 'POST') {
    \$sample_id = preg_replace('/[^a-zA-Z0-9._-]/', '_', \$_POST['sample_id'] ?? ('sample_' . time()));
    \$payload   = \$_POST['payload'] ?? 'synthetic-sample-registration';
    @file_put_contents("/var/www/upload/received/{\$sample_id}.txt", "DN: \$dn\n\$payload\n");
    @file_put_contents(\$log_file, gmdate('Y-m-d H:i:s') . " UTC [ACCEPTED] ip=\$ip dn=\"\$dn\" sample=\$sample_id\n", FILE_APPEND);
    if (strpos(\$_SERVER['HTTP_USER_AGENT'] ?? '', 'curl') !== false) {
        echo "UPLOAD ACCEPTED (mTLS verified): \$sample_id stored.\n";
        exit;
    }
    \$upload_msg = "UPLOAD ACCEPTED (mTLS verified): \$sample_id stored.";
}
@file_put_contents(\$log_file, gmdate('Y-m-d H:i:s') . " UTC [MTLS-OK] ip=\$ip dn=\"\$dn\"\n", FILE_APPEND);
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Branch Upload Service (mTLS) — upload.$DOMAIN</title>
  <link rel="stylesheet" href="https://$DOMAIN/portal-theme.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">Branch Upload Service <span class="brand-pill">mTLS Required</span></div>
      <nav class="nav">
        <a href="https://$DOMAIN/home.html">Lab Home</a>
        <a href="https://$DOMAIN/index.php">CA Portal</a>
        <a href="https://portal.$DOMAIN/">Patient Portal</a>
        <a href="https://doctor.$DOMAIN/">Doctor Verifier</a>
        <a href="/" class="active">Branch mTLS</a>
        <a href="https://revoke-demo.$DOMAIN/">Revoke Demo</a>
        <a href="https://local-demo.test/" class="danger-link">Pre-Revoked</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <section class="hero">
      <div>
        <h1>Dhrubotara Branch Upload Service (mTLS Verified)</h1>
        <p><strong>Authenticated Client DN:</strong> <code><?= htmlspecialchars(\$dn) ?></code></p>
      </div>
      <span class="badge badge-v">clientAuth EKU Verified</span>
    </section>
    <?php if (\$upload_msg !== ""): ?>
      <div class="alert ok"><?= htmlspecialchars(\$upload_msg) ?></div>
    <?php endif; ?>
    <div class="card">
      <h2>Submit Synthetic Sample Registration</h2>
      <form method="post">
        <label>Sample Batch ID</label>
        <input type="text" name="sample_id" value="SMP-2026-001" required>
        <label>Synthetic Payload</label>
        <input type="text" name="payload" value="CBC sample batch (synthetic)" required>
        <button type="submit" class="btn-green">Upload Sample Registration</button>
      </form>
    </div>
    <details class="compact">
      <summary>How to Test mTLS Rejection Cases (Missing / Rogue CA / Revoked / Expired / Wrong EKU)</summary>
      <p style="color:var(--muted);margin:8px 0 6px;">Run Option <code>3</code> in <code>~/client-certs/viva_demo.sh</code> on your Client VM, or test manually with curl:</p>
      <pre>curl --cert ~/client-certs/mtls/branch1-valid.crt --key ~/client-certs/mtls/branch1-valid.key \
  -X POST -d "sample_id=SMP-01&amp;payload=synthetic" https://upload.$DOMAIN/</pre>
    </details>
      </form>
    </div>
  </main>
</body>
</html>
EOF

# Global OCSP Stapling & HTTP->HTTPS Redirect (R5) — CRL/Trust downloads exempted over plain HTTP
sudo tee /etc/apache2/sites-available/000-default.conf > /dev/null << EOF
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias *.$DOMAIN local-demo.test www.local-demo.test
    DocumentRoot /var/www/html
    CustomLog /var/log/apache2/access.log combined

    <Directory /var/www/html>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>

    RewriteEngine On
    RewriteCond %{REQUEST_URI} !^/RootCA\.pem$
    RewriteCond %{REQUEST_URI} !^/ACMERootCA\.pem$
    RewriteCond %{REQUEST_URI} !^/server-pgp\.asc$
    RewriteCond %{REQUEST_URI} !^/crl/
    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/
    RewriteCond %{QUERY_STRING} !download=
    RewriteRule ^/(.*)$ https://%{HTTP_HOST}/\$1 [R=302,L]
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN ca.$DOMAIN
    DocumentRoot /var/www/html
    CustomLog /var/log/apache2/access.log combined
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLUseStapling on
    <Directory /var/www/html>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/portal.$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName portal.$DOMAIN
    DocumentRoot /var/www/portal
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLUseStapling on
    <Directory /var/www/portal>
        Options -Indexes +FollowSymLinks
        Require all granted
    </Directory>
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/doctor.$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName doctor.$DOMAIN
    DocumentRoot /var/www/doctor
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLUseStapling on
    <Directory /var/www/doctor>
        Options -Indexes +FollowSymLinks
        Require all granted
    </Directory>
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/upload.$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName upload.$DOMAIN
    DocumentRoot /var/www/upload
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/wildcard-$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/wildcard-$DOMAIN.key
    SSLVerifyClient require
    SSLVerifyDepth 2
    SSLCACertificateFile /etc/ssl/certs/dhrubotara-ca-chain.pem
    SSLCARevocationCheck chain
    SSLCARevocationFile /etc/ssl/certs/dhrubotara-all-crls.pem
    SSLOptions +ExportCertData +StdEnvVars
    SSLUseStapling on
    # R6: TLS-layer refusals (missing/untrusted/expired/revoked) are logged here; blue_team.py reads it
    ErrorLog /var/log/apache2/upload-ssl-error.log
    LogLevel warn ssl:info
    <Directory /var/www/upload>
        Options -Indexes +FollowSymLinks
        Require all granted
    </Directory>
</VirtualHost>
EOF

sudo tee "/etc/apache2/sites-available/revoke-demo.$DOMAIN-ssl.conf" > /dev/null << EOF
<VirtualHost *:443>
    ServerName revoke-demo.$DOMAIN
    DocumentRoot /var/www/revoke-demo
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/revoke-demo.$DOMAIN-chain.pem
    SSLCertificateKeyFile /etc/ssl/private/revoke-demo.$DOMAIN.key
    SSLUseStapling off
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
    SSLUseStapling off
</VirtualHost>
EOF

# Helper to combine all Sub-CA PEM CRLs for Apache mTLS SSLCARevocationFile (must exist before enabling upload vhost)
sudo tee /usr/local/bin/rebuild_combined_crl.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat /var/www/html/crl/rootca.crl /var/www/html/crl/dvsubca.crl /var/www/html/crl/ovsubca.crl /var/www/html/crl/evsubca.crl \
  > /etc/ssl/certs/dhrubotara-all-crls.pem 2>/dev/null || true
chmod 644 /etc/ssl/certs/dhrubotara-all-crls.pem 2>/dev/null || true
EOF
sudo chmod 755 /usr/local/bin/rebuild_combined_crl.sh

for TIER in dv ov ev; do
    openssl ca -config "$HOME/pki/${TIER}subca/openssl.cnf" -gencrl -out "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl"
    sudo cp "$HOME/pki/${TIER}subca/crl/${TIER}subca.crl" "/var/www/html/crl/${TIER}subca.crl"
done
sudo cp "$HOME/pki/rootca/crl/rootca.crl" /var/www/html/crl/rootca.crl
sudo /usr/local/bin/rebuild_combined_crl.sh

sudo apt install -y php libapache2-mod-php php-sqlite3 php-mbstring
sudo a2ensite "$DOMAIN-ssl.conf" "portal.$DOMAIN-ssl.conf" "doctor.$DOMAIN-ssl.conf" "upload.$DOMAIN-ssl.conf" "revoke-demo.$DOMAIN-ssl.conf" local-demo.test-ssl.conf
sudo apache2ctl configtest
sudo systemctl enable apache2 >/dev/null 2>&1 || true
sudo systemctl restart apache2

# Append-only SHA-256 Issuance Audit Log + Policy Alerts (Extension X4)
sudo tee /usr/local/bin/pki_audit_log.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
LOG="/var/log/pki-audit/issuance.log"
ALERT="/var/log/pki-audit/alerts.log"
EVENT="${1:-INFO}"
DETAILS="${2:-}"
TS=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
PREV_HASH="GENESIS"
if [[ -s "$LOG" ]]; then
    PREV_HASH=$(tail -n 1 "$LOG" | sha256sum | awk '{print $1}')
fi
ENTRY="[$TS] PREV=$PREV_HASH EVENT=$EVENT $DETAILS"
chattr -a "$LOG" 2>/dev/null || true
echo "$ENTRY" >> "$LOG"
chattr +a "$LOG" 2>/dev/null || true
if [[ "$EVENT" == "POLICY_ALERT" || "$EVENT" == "AI_THREAT_BLOCKED" ]]; then
    echo "[$TS] [POLICY-ALERT] $DETAILS" >> "$ALERT"
fi
EOF
sudo chmod 755 /usr/local/bin/pki_audit_log.sh

# Reload matching OpenSSL OCSP responder so newly issued/renewed certs are immediately known (prevents SEC_ERROR_OCSP_UNKNOWN_CERT)
sudo tee /usr/local/bin/reload_ocsp.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
TIER="${1:-all}"
case "${TIER,,}" in
    dv)  systemctl restart cse487-ocsp.service 2>/dev/null || true ;;
    ov)  systemctl restart cse487-ocsp-ov.service 2>/dev/null || true ;;
    ev)  systemctl restart cse487-ocsp-ev.service 2>/dev/null || true ;;
    all) systemctl restart cse487-ocsp.service cse487-ocsp-ov.service cse487-ocsp-ev.service 2>/dev/null || true ;;
esac
EOF
sudo chmod 755 /usr/local/bin/reload_ocsp.sh

# Revoke System Helper: revokes cert, updates CRL, restarts matching tier OCSP, removes HTTPS vhost!
sudo tee /usr/local/bin/revoke_and_disable_https.sh > /dev/null << EOF
#!/usr/bin/env bash
set -euo pipefail
SERIAL="\${1:?Missing serial}"
TIER="\${2:-DV}"
REASON="\${3:-keyCompromise}"
TIER_L=\$(echo "\$TIER" | tr '[:upper:]' '[:lower:]')
CNF="$HOME/pki/\${TIER_L}subca/openssl.cnf"
CERT_FILE="$HOME/pki/\${TIER_L}subca/newcerts/\${SERIAL}.pem"
CRL_OUT="/var/www/html/crl/\${TIER_L}subca.crl"

if [[ ! -f "\$CERT_FILE" ]]; then
    echo "Certificate \$CERT_FILE not found." >&2
    exit 1
fi

openssl ca -config "\$CNF" -revoke "\$CERT_FILE" -crl_reason "\$REASON"
openssl ca -config "\$CNF" -gencrl -out "\$CRL_OUT"
cp "\$CRL_OUT" "$HOME/pki/\${TIER_L}subca/crl/\${TIER_L}subca.crl"
/usr/local/bin/rebuild_combined_crl.sh

CN=\$(openssl x509 -in "\$CERT_FILE" -subject -noout | sed -n 's/.*CN *= *//p' | cut -d',' -f1 | tr -d ' ')
CN_ESC="\${CN//./\\\\.}"
CN_ESC="\${CN_ESC//\\*/\\\\*}"
REMOVED_VHOSTS=""
for SITE in /etc/apache2/sites-enabled/*-ssl.conf; do
    [[ -f "\$SITE" ]] || continue
    BASE=\$(basename "\$SITE" -ssl.conf)
    if [[ -n "\$CN" ]] && { [[ "\$BASE" == "\$CN" ]] || grep -qE "ServerName[[:space:]]+\${CN_ESC}(\\s|\$)" "\$SITE"; }; then
        a2dissite "\$(basename "\$SITE")" >/dev/null 2>&1 || true
        SAFE_CN=\$(echo "\$CN" | tr -cd 'a-zA-Z0-9._-')
        cat > "/etc/apache2/sites-available/revoked-\${SAFE_CN}-block.conf" << BEOF
<VirtualHost *:443>
    ServerName \$CN
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/revoked-snakeoil.pem
    SSLCertificateKeyFile /etc/ssl/private/revoked-snakeoil.key
    SSLUseStapling off
    <Location />
        Require all denied
    </Location>
</VirtualHost>
BEOF
        a2ensite "revoked-\${SAFE_CN}-block.conf" >/dev/null 2>&1 || true
        REMOVED_VHOSTS="\$REMOVED_VHOSTS \$(basename "\$SITE")"
    fi
done
systemctl reload apache2 2>/dev/null || true
case "\$TIER_L" in
    dv) systemctl restart cse487-ocsp.service 2>/dev/null || true ;;
    ov) systemctl restart cse487-ocsp-ov.service 2>/dev/null || true ;;
    ev) systemctl restart cse487-ocsp-ev.service 2>/dev/null || true ;;
esac
/usr/local/bin/pki_audit_log.sh "REVOKED" "serial=\$SERIAL tier=\$TIER cn=\$CN reason=\$REASON https_removed=[\$REMOVED_VHOSTS]"
echo "Revoked \$SERIAL (\$TIER), updated CRL, restarted OCSP. Removed HTTPS sites: \${REMOVED_VHOSTS:-none}"
EOF
sudo chmod 755 /usr/local/bin/revoke_and_disable_https.sh

# Expiry Warning Scanner (R7)
sudo tee /usr/local/bin/check_cert_expiry.sh > /dev/null << EOF
#!/usr/bin/env bash
OUT="/var/log/pki-audit/expiry_warnings.log"
: > "\$OUT"
NOW=\$(date -u +%s)
WARN_DAYS=14
for TIER in dv ov ev; do
    for CRT in "$HOME/pki/\${TIER}subca/newcerts"/*.pem; do
        [[ -f "\$CRT" ]] || continue
        SER=\$(basename "\$CRT" .pem)
        awk -F'\t' -v s="\$SER" '\$1=="V" && \$4==s {ok=1} END{exit !ok}' "$HOME/pki/\${TIER}subca/index.txt" || continue
        END_STR=\$(openssl x509 -in "\$CRT" -enddate -noout | cut -d= -f2)
        END_TS=\$(date -u -d "\$END_STR" +%s 2>/dev/null || echo 0)
        REM_SECS=\$(( END_TS - NOW ))
        REM_DAYS=\$(( REM_SECS / 86400 ))
        if [[ "\$REM_SECS" -le 0 ]]; then
            SUBJ=\$(openssl x509 -in "\$CRT" -subject -noout | sed 's/subject=//')
            echo "[EXPIRED] tier=\${TIER^^} serial=\$SER expired='\$END_STR' \$SUBJ" >> "\$OUT"
        elif [[ "\$REM_DAYS" -le "\$WARN_DAYS" ]]; then
            SUBJ=\$(openssl x509 -in "\$CRT" -subject -noout | sed 's/subject=//')
            if [[ "\$REM_DAYS" -eq 0 ]]; then
                REM_MINS=\$(( (REM_SECS + 59) / 60 ))
                echo "[EXPIRY-WARNING] tier=\${TIER^^} serial=\$SER time_left=\${REM_MINS}m expires='\$END_STR' \$SUBJ" >> "\$OUT"
            else
                echo "[EXPIRY-WARNING] tier=\${TIER^^} serial=\$SER days_left=\$REM_DAYS expires='\$END_STR' \$SUBJ" >> "\$OUT"
            fi
        fi
    done
done
EOF
sudo chmod 755 /usr/local/bin/check_cert_expiry.sh

# Root-only automated site deployment helper
sudo tee /usr/local/sbin/pki_deploy_site.sh > /dev/null << EOF
#!/usr/bin/env bash
set -euo pipefail
DOMAIN="\${1:?domain required}"
TIER="\${2:?tier required}"
SERIAL="\${3:?serial required}"
KEY_TMP="\${4:?temporary private-key file required}"
PKI_HOME="$HOME/pki"
SERVER_IP="$SERVER_IP"
MAIN_DOMAIN="$DOMAIN"

[[ "\$DOMAIN" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$ ]] || { echo "Invalid DNS domain: \$DOMAIN" >&2; exit 2; }
[[ "\$TIER" =~ ^(DV|OV|EV)$ ]] || { echo "Invalid certificate tier." >&2; exit 2; }
[[ "\$SERIAL" =~ ^[0-9A-Fa-f]+$ ]] || { echo "Invalid certificate serial." >&2; exit 2; }
[[ -s "\$KEY_TMP" ]] || { echo "Private key upload is empty." >&2; exit 2; }
[[ "\$KEY_TMP" == /tmp/pki-deploy-key-* && -f "\$KEY_TMP" && ! -L "\$KEY_TMP" ]] || { echo "Invalid temporary key-file path." >&2; exit 2; }
[[ "\$(stat -c %U "\$KEY_TMP")" == www-data ]] || { echo "Temporary key file must be owned by www-data." >&2; exit 2; }

TIER_L=\$(echo "\$TIER" | tr '[:upper:]' '[:lower:]')
CERT="\$PKI_HOME/\${TIER_L}subca/newcerts/\${SERIAL}.pem"
SUBCA="\$PKI_HOME/\${TIER_L}subca/certs/\${TIER_L}subca.crt"
ROOT="\$PKI_HOME/rootca/certs/rootca.crt"
[[ -s "\$CERT" && -s "\$SUBCA" && -s "\$ROOT" ]] || { echo "Issued certificate chain files not found." >&2; exit 3; }

openssl x509 -in "\$CERT" -checkhost "\$DOMAIN" -noout >/dev/null 2>&1 || { echo "Certificate SAN/CN does not cover \$DOMAIN." >&2; exit 4; }
CERT_PUB=\$(openssl x509 -in "\$CERT" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print \$1}')
KEY_PUB=\$(openssl pkey -in "\$KEY_TMP" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print \$1}')
[[ -n "\$CERT_PUB" && "\$CERT_PUB" == "\$KEY_PUB" ]] || { echo "The uploaded private key does not match the issued certificate (or is encrypted/invalid)." >&2; exit 5; }

SITE_ROOT="/var/www/issued-sites/\$DOMAIN"
KEY_DEST="/etc/ssl/private/issued-\$DOMAIN.key"
CHAIN_DEST="/etc/ssl/certs/issued-\$DOMAIN-chain.pem"
VHOST="/etc/apache2/sites-available/000-issued-\$DOMAIN-ssl.conf"
ZONE_FILE="/etc/bind/db.issued-\$DOMAIN"

install -d -o root -g root -m 755 "\$SITE_ROOT"
cat "\$CERT" "\$SUBCA" "\$ROOT" > "\$CHAIN_DEST"
chmod 644 "\$CHAIN_DEST"
install -o root -g root -m 600 "\$KEY_TMP" "\$KEY_DEST"

cat > "\$SITE_ROOT/index.php" << PHP
<?php
\\\$host = htmlspecialchars(\\\$_SERVER['HTTP_HOST'] ?? '\$DOMAIN', ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo \\\$host; ?> — Secured by Dhrubotara PKI</title>
<link rel="stylesheet" href="https://\$MAIN_DOMAIN/portal-theme.css">
</head>
<body>
  <header class="topbar"><div class="topbar-inner">
    <div class="brand">Issued Domain Portal <span class="brand-pill"><?php echo \\\$host; ?></span></div>
    <nav class="nav"><a href="https://\$MAIN_DOMAIN/home.html">Lab Home</a><a href="https://\$MAIN_DOMAIN/index.php">CA Portal</a></nav>
  </div></header>
  <main class="wrap">
    <section class="hero">
      <div>
        <h1>Welcome to <?php echo \\\$host; ?></h1>
        <p>Automatically provisioned by the ACME CA Admin Portal with BIND9 authoritative DNS and Apache2 HTTPS (TLS 1.2/1.3 + HSTS).</p>
      </div>
      <span class="badge badge-v">Verified Certificate Chain</span>
    </section>
    <div class="card">
      <h2>Deployment Details</h2>
      <p><strong>Hostname:</strong> <code><?php echo \\\$host; ?></code></p>
      <p><strong>Issuing Tier:</strong> <code>\$TIER Sub-CA</code> &bull; <strong>Serial:</strong> <code>\$SERIAL</code></p>
      <p><strong>Server IP:</strong> <code>\$SERVER_IP</code></p>
    </div>
  </main>
</body></html>
PHP
chown -R root:www-data "\$SITE_ROOT"
chmod 755 "\$SITE_ROOT"
chmod 644 "\$SITE_ROOT/index.php"

if ! grep -Fq "zone \"\$DOMAIN\"" /etc/bind/named.conf.local; then
    cat >> /etc/bind/named.conf.local << ZONE

zone "\$DOMAIN" {
    type master;
    file "\$ZONE_FILE";
};
ZONE
fi
ZONE_SERIAL=\$(date -u +%s)
cat > "\$ZONE_FILE" << ZONE
\\\$TTL 300
@ IN SOA ns1.\$DOMAIN. admin.\$DOMAIN. (\$ZONE_SERIAL 3600 900 604800 300)
@ IN NS ns1.\$DOMAIN.
ns1 IN A \$SERVER_IP
@ IN A \$SERVER_IP
* IN A \$SERVER_IP
ZONE
named-checkconf
named-checkzone "\$DOMAIN" "\$ZONE_FILE" >/dev/null

cat > "\$VHOST" << APACHE
<VirtualHost *:80>
    ServerName \$DOMAIN
    DocumentRoot \$SITE_ROOT
    Redirect permanent / https://\$DOMAIN/
</VirtualHost>
<VirtualHost *:443>
    ServerName \$DOMAIN
    DocumentRoot \$SITE_ROOT
    SSLEngine on
    SSLCertificateFile \$CHAIN_DEST
    SSLCertificateKeyFile \$KEY_DEST
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    <Directory \$SITE_ROOT>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
APACHE

a2enmod ssl >/dev/null
a2ensite "000-issued-\$DOMAIN-ssl.conf" >/dev/null
systemctl reload named
apache2ctl configtest
systemctl reload apache2
rm -f "\$KEY_TMP"
echo "DEPLOYED https://\$DOMAIN/index.php (DNS zone \$DOMAIN -> \$SERVER_IP)"
EOF
sudo chmod 750 /usr/local/sbin/pki_deploy_site.sh

sudo tee /etc/sudoers.d/dhrubotara-pki > /dev/null << 'EOF'
www-data ALL=(root) NOPASSWD: /usr/local/bin/revoke_and_disable_https.sh, /usr/local/bin/pki_audit_log.sh, /usr/local/bin/check_cert_expiry.sh, /usr/local/sbin/pki_deploy_site.sh, /usr/local/bin/rebuild_combined_crl.sh, /usr/local/bin/reload_ocsp.sh, /usr/local/bin/pki-approval
EOF
sudo chmod 440 /etc/sudoers.d/dhrubotara-pki

# Generate a real, valid PDF file for /var/www/html/instructions.pdf
sudo python3 - "$DOMAIN" "$SERVER_IP" << 'PYEOF'
import sys

domain = sys.argv[1]
server_ip = sys.argv[2]

lines = [
    "Dhrubotara Lab CA - SSL Certificate Installation & Verification Guide",
    "======================================================================",
    f"Primary Domain: {domain}   |   Server IP: {server_ip}",
    "",
    "1. RECOMMENDED: Generate Private Key & CSR Locally (or via Browser WebCrypto)",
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
chmod o+x "$HOME"
chmod o+x "$HOME/pki"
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
sudo /usr/local/bin/rebuild_combined_crl.sh
sudo /usr/local/bin/check_cert_expiry.sh || true

ADMIN_U_B64=$(printf '%s' "$PORTAL_ADMIN_USER" | base64 -w0)
ADMIN_P_B64=$(printf '%s' "$PORTAL_ADMIN_PASS" | base64 -w0)

write_portal_index_php() {
sudo tee /var/www/html/index.php > /dev/null << EOF
<?php
session_set_cookie_params([
    'httponly' => true,
    'samesite' => 'Lax',
    'secure'   => (!empty(\$_SERVER['HTTPS']) && \$_SERVER['HTTPS'] !== 'off'),
]);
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

function pki_hash_password(string $pw): string {
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
    return password_hash($pw, $algo);
}

function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf(): bool {
    $tok = $_POST['csrf_token'] ?? '';
    return is_string($tok) && hash_equals($_SESSION['csrf_token'] ?? '', $tok);
}

// Two-person approval (R13). Replaces the old shared PIN. The code is produced by
// `pki-approval approve` run by a DIFFERENT officer, is bound to this user and this
// action, works once, and expires after 15-30 minutes.
function pki_consume_approval(string $code, string $requester, string $action): bool {
    if ($code === '' || !is_executable('/usr/local/bin/pki-approval')) return false;
    $proc = proc_open(['sudo', '-n', '/usr/local/bin/pki-approval', 'consume',
                       '--code', $code, '--requester', $requester, '--action', $action],
                      [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) return false;
    stream_get_contents($pipes[1]); fclose($pipes[1]);
    stream_get_contents($pipes[2]); fclose($pipes[2]);
    return proc_close($proc) === 0;
}

function pki_portal_secret(): string {
    $path = '/var/lib/ca-portal/portal.secret';
    if (is_readable($path)) {
        $s = trim((string)@file_get_contents($path));
        if (strlen($s) >= 32) return $s;
    }
    $s = bin2hex(random_bytes(32));
    @file_put_contents($path, $s . "\n");
    @chmod($path, 0600);
    return $s;
}

function pki_make_dl_token(string $tier, string $serial, int $ttl = 1800): string {
    $exp = time() + $ttl;
    $sig = hash_hmac('sha256', strtoupper($tier) . ':' . strtoupper($serial) . ':' . $exp, pki_portal_secret());
    return $sig . '.' . $exp;
}

function pki_verify_dl_token(string $tok, string $tier, string $serial): bool {
    $parts = explode('.', $tok, 2);
    if (count($parts) !== 2 || !ctype_digit($parts[1])) return false;
    $exp = (int)$parts[1];
    if ($exp < time()) return false;
    $expected = hash_hmac('sha256', strtoupper($tier) . ':' . strtoupper($serial) . ':' . $exp, pki_portal_secret());
    return hash_equals($expected, $parts[0]);
}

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

// Short-lived HMAC-authenticated certificate bundle download (for pki-client-install terminal tool)
if (isset($_GET['dl_tok'], $_GET['serial'], $_GET['tier'])) {
    $dl_ser  = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_GET['serial']));
    $dl_tier = strtoupper($_GET['tier']);
    $dl_tok  = trim((string)$_GET['dl_tok']);
    if (!isset($tiers[$dl_tier]) || $dl_ser === '' || !pki_verify_dl_token($dl_tok, $dl_tier, $dl_ser)) {
        http_response_code(403);
        exit("Invalid or expired download token.");
    }
    $leaf_path = "{$tiers[$dl_tier]['newcerts']}/{$dl_ser}.pem";
    if (!file_exists($leaf_path)) {
        http_response_code(404);
        exit("Certificate not found.");
    }
    $leaf_txt = file_get_contents($leaf_path);
    header('Content-Type: application/x-pem-file');
    header("Content-Disposition: attachment; filename=\"{$dl_tier}_{$dl_ser}_bundle.pem\"");
    echo trim($leaf_txt) . "\n" . trim($tiers[$dl_tier]['subca']) . "\n" . trim($rootca_crt) . "\n";
    exit;
}

$db = new PDO('sqlite:/var/lib/ca-portal/portal.db');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec('PRAGMA journal_mode=WAL');
$db->exec('PRAGMA foreign_keys=ON');
$db->exec("CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    email TEXT DEFAULT '',
    failed_attempts INTEGER DEFAULT 0,
    locked_until TEXT DEFAULT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)");
// Safe column migration for upgraded databases
$cols = array_column($db->query("PRAGMA table_info(users)")->fetchAll(PDO::FETCH_ASSOC), 'name');
if (!in_array('email', $cols, true))           $db->exec("ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''");
if (!in_array('failed_attempts', $cols, true)) $db->exec("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0");
if (!in_array('locked_until', $cols, true))    $db->exec("ALTER TABLE users ADD COLUMN locked_until TEXT DEFAULT NULL");

$db->exec("CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
)");
$db->exec("CREATE TABLE IF NOT EXISTS user_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    serial TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    tier TEXT NOT NULL,
    cn TEXT NOT NULL,
    cert_type TEXT DEFAULT 'server_cert',
    created_at TEXT NOT NULL,
    UNIQUE(tier, serial)
)");
$ucols = array_column($db->query("PRAGMA table_info(user_certs)")->fetchAll(PDO::FETCH_ASSOC), 'name');
if (!in_array('cert_type', $ucols, true)) $db->exec("ALTER TABLE user_certs ADD COLUMN cert_type TEXT DEFAULT 'server_cert'");
$db->exec("CREATE TABLE IF NOT EXISTS hosted_domains (
    tier TEXT NOT NULL,
    serial TEXT NOT NULL,
    domain TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(tier, serial)
)");
$db->exec("CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_serial TEXT,
    result TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)");

$stmt = $db->prepare("SELECT COUNT(*) FROM users WHERE username = ?");
$stmt->execute([$seed_admin_u]);
if ((int)$stmt->fetchColumn() === 0) {
    $ins = $db->prepare("INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, 'admin', ?)");
    $ins->execute([$seed_admin_u, pki_hash_password($seed_admin_p), $pgp_email]);
}

$auth_msg        = "";
$auth_cls        = "info";
$reset_demo_link = "";
$msg             = "";
$msg_cls         = "info";
$chain_out       = "";
$leaf_out        = "";
$subca_out       = "";
$gen_key         = "";
$gen_pub         = "";
$gen_csr         = "";
$gen_self        = "";
$util_out        = "";
$util_label      = "";
$decoded_info    = "";
$issued_cn       = "cert";
$issued_tier     = "";
$issued_serial   = "";
$issued_cert_type = "";
$issued_domain   = "";
$issued_expiry_label = "";
$deployed_domain = "";
$pgp_out         = "";
$pgp_sigs        = "";
$active_tab      = $_GET['tab'] ?? ($_POST['active_tab'] ?? 'overview');
if (isset($_POST['accept_keygen_risk']) || isset($_POST['reset_keygen_risk']) || isset($_POST['gen_workbench']) || isset($_POST['run_key_util']) || isset($_POST['submit_csr'])) {
    $active_tab = 'issue';
} elseif (isset($_POST['revoke_serial']) || isset($_POST['renew_serial'])) {
    $active_tab = 'certs';
} elseif (isset($_POST['sign_client_pgp'])) {
    $active_tab = 'logs';
}
if (!in_array($active_tab, ['overview', 'issue', 'certs', 'logs'], true)) {
    $active_tab = 'overview';
}

function pki_tail_lines($path, $limit = 25) {
    if (!is_readable($path)) return '';
    $lines = @file($path, FILE_IGNORE_NEW_LINES);
    if (!$lines) return '';
    if (count($lines) > $limit) $lines = array_slice($lines, -$limit);
    return implode("\n", $lines);
}

function pki_parse_openssl_time(string $raw): int {
    $raw = trim($raw);
    if (preg_match('/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/', $raw, $m)) {
        $yr = ((int)$m[1] >= 50 ? 1900 : 2000) + (int)$m[1];
        return (int)gmmktime((int)$m[4], (int)$m[5], (int)$m[6], (int)$m[2], (int)$m[3], $yr);
    }
    if (preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/', $raw, $m)) {
        return (int)gmmktime((int)$m[4], (int)$m[5], (int)$m[6], (int)$m[2], (int)$m[3], (int)$m[1]);
    }
    return 0;
}

function pki_format_remaining(int $secs): string {
    if ($secs <= 0) return 'Expired';
    if ($secs < 3600) return max(1, (int)ceil($secs / 60)) . 'm left';
    if ($secs < 86400) return max(1, (int)floor($secs / 3600)) . 'h left';
    return max(1, (int)floor($secs / 86400)) . 'd left';
}

if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: index.php");
    exit;
}

// Authenticated certificate download (ownership enforced server-side)
if (!empty($_SESSION['user_id']) && isset($_GET['dl_cert'], $_GET['tier'], $_GET['part'])) {
    $dl_ser  = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_GET['dl_cert']));
    $dl_tier = strtoupper($_GET['tier']);
    $dl_part = $_GET['part'];
    if (isset($tiers[$dl_tier])) {
        $chk = $db->prepare("SELECT user_id FROM user_certs WHERE serial = ? AND tier = ?");
        $chk->execute([$dl_ser, $dl_tier]);
        $owner_id = $chk->fetchColumn();
        if (($_SESSION['role'] ?? '') !== 'admin' && (int)$owner_id !== (int)$_SESSION['user_id']) {
            http_response_code(403);
            exit("403 Forbidden: you do not own certificate serial $dl_ser.");
        }
        $leaf_path = "{$tiers[$dl_tier]['newcerts']}/{$dl_ser}.pem";
        if (!file_exists($leaf_path)) {
            http_response_code(404);
            exit("Certificate not found.");
        }
        $leaf_txt = file_get_contents($leaf_path);
        header('Content-Type: application/x-pem-file');
        if ($dl_part === 'leaf') {
            header("Content-Disposition: attachment; filename=\"{$dl_tier}_{$dl_ser}_leaf.crt\"");
            echo $leaf_txt;
        } elseif ($dl_part === 'subca') {
            header("Content-Disposition: attachment; filename=\"{$dl_tier}subca.crt\"");
            echo $tiers[$dl_tier]['subca'];
        } elseif ($dl_part === 'root') {
            header("Content-Disposition: attachment; filename=\"rootca.crt\"");
            echo $rootca_crt;
        } else {
            header("Content-Disposition: attachment; filename=\"{$dl_tier}_{$dl_ser}_bundle.pem\"");
            echo trim($leaf_txt) . "\n" . trim($tiers[$dl_tier]['subca']) . "\n" . trim($rootca_crt) . "\n";
        }
        exit;
    }
}

// Applicant registration (Argon2id)
if (isset($_POST['register'])) {
    if (!verify_csrf()) {
        $auth_msg = "Invalid CSRF token. Please refresh and try again."; $auth_cls = "err";
    } else {
        $u = trim($_POST['reg_user'] ?? '');
        $e = trim($_POST['reg_email'] ?? '');
        $p = $_POST['reg_pass'] ?? '';
        if (strlen($u) < 3 || strlen($p) < 6) {
            $auth_msg = "Username must be at least 3 characters and password at least 6 characters."; $auth_cls = "err";
        } else {
            try {
                $ins = $db->prepare("INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, 'user', ?)");
                $ins->execute([$u, pki_hash_password($p), $e]);
                $auth_msg = "Account '$u' created with Argon2id password hash! You may now log in."; $auth_cls = "ok";
            } catch (Exception $ex) {
                $auth_msg = "Username '$u' is already taken."; $auth_cls = "err";
            }
        }
    }
}

// Login with 5-attempt rate limiting & 5-minute persistent lockout
if (isset($_POST['login'])) {
    if (!verify_csrf()) {
        $auth_msg = "Invalid CSRF token. Please refresh and try again."; $auth_cls = "err";
    } else {
        $u = trim($_POST['log_user'] ?? '');
        $p = $_POST['log_pass'] ?? '';
        $stmt = $db->prepare("SELECT * FROM users WHERE username = ?");
        $stmt->execute([$u]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            if (!empty($row['locked_until']) && strtotime($row['locked_until']) > time()) {
                $rem = ceil((strtotime($row['locked_until']) - time()) / 60);
                $auth_msg = "Account temporarily locked due to repeated failed attempts. Try again in {$rem} minute(s).";
                $auth_cls = "err";
            } elseif (password_verify($p, $row['password_hash'])) {
                $db->prepare("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?")->execute([$row['id']]);
                session_regenerate_id(true);
                $_SESSION['user_id']  = (int)$row['id'];
                $_SESSION['username'] = $row['username'];
                $_SESSION['role']     = $row['role'];
                header("Location: index.php");
                exit;
            } else {
                $attempts = (int)$row['failed_attempts'] + 1;
                $lock = ($attempts >= 5) ? gmdate('Y-m-d H:i:s', time() + 300) : null;
                $db->prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?")->execute([$attempts, $lock, $row['id']]);
                $auth_msg = ($attempts >= 5)
                    ? "Account temporarily locked due to repeated failed attempts. Try again later."
                    : "Invalid username or password (attempt {$attempts}/5).";
                $auth_cls = "err";
            }
        } else {
            $auth_msg = "Invalid username or password."; $auth_cls = "err";
        }
    }
}

// Tokenized Password Reset Request (SHA-256 token hash, 15-min expiry, single-use)
if (isset($_POST['request_reset'])) {
    if (!verify_csrf()) {
        $auth_msg = "Invalid CSRF token."; $auth_cls = "err";
    } else {
        $ru = trim($_POST['reset_user'] ?? '');
        $stmt = $db->prepare("SELECT id, username FROM users WHERE username = ?");
        $stmt->execute([$ru]);
        $urow = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($urow) {
            $raw_tok = bin2hex(random_bytes(32));
            $tok_hash = hash('sha256', $raw_tok);
            $exp = gmdate('Y-m-d H:i:s', time() + 900);
            $db->prepare("INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)")
               ->execute([$urow['id'], $tok_hash, $exp]);
            $reset_demo_link = "?reset_token=" . urlencode($raw_tok);
            $auth_msg = "Single-use password reset token generated (valid for 15 minutes; SHA-256 hash stored in SQLite).";
            $auth_cls = "ok";
        } else {
            $auth_msg = "If that account exists, a reset token has been generated."; $auth_cls = "info";
        }
    }
}

if (isset($_POST['confirm_reset'])) {
    if (!verify_csrf()) {
        $auth_msg = "Invalid CSRF token."; $auth_cls = "err";
    } else {
        $raw_tok = trim($_POST['reset_token_val'] ?? '');
        $new_pw  = $_POST['new_password'] ?? '';
        if (strlen($new_pw) < 6) {
            $auth_msg = "New password must be at least 6 characters."; $auth_cls = "err";
        } else {
            $tok_hash = hash('sha256', $raw_tok);
            $stmt = $db->prepare("SELECT * FROM password_resets WHERE token_hash = ? AND used = 0 ORDER BY id DESC LIMIT 1");
            $stmt->execute([$tok_hash]);
            $rrow = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($rrow && strtotime($rrow['expires_at'] . ' UTC') > time()) {
                $db->prepare("UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?")
                   ->execute([pki_hash_password($new_pw), $rrow['user_id']]);
                $db->prepare("UPDATE password_resets SET used = 1 WHERE id = ?")->execute([$rrow['id']]);
                $auth_msg = "Password updated successfully (reset token consumed). You may now log in."; $auth_cls = "ok";
            } else {
                $auth_msg = "Invalid, expired, or already-used password reset token."; $auth_cls = "err";
            }
        }
    }
}

$logged_in = isset($_SESSION['user_id']);
$uid       = $_SESSION['user_id'] ?? 0;
$uname     = $_SESSION['username'] ?? '';
$urole     = $_SESSION['role'] ?? 'user';

if ($logged_in && isset($_POST['accept_keygen_risk']) && verify_csrf()) $_SESSION['risk_accepted'] = true;
if ($logged_in && isset($_POST['reset_keygen_risk']) && verify_csrf()) unset($_SESSION['risk_accepted']);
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

// 1A. Risk-Gated Server Workbench (Display-only)
if ($logged_in && $risk_accepted && isset($_POST['gen_workbench']) && verify_csrf()) {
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
    $msg = "Generated $alg material for CN: $safe_cn (display-only; nothing stored on server)."; $msg_cls = "ok";
}

// 1B. Cryptool-style Utilities
if ($logged_in && isset($_POST['run_key_util']) && verify_csrf()) {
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
        $msg = "Error: Please paste a PEM or Base64 key first."; $msg_cls = "err";
    } elseif ($action === 'decode_pub') {
        $pub_pem = $in_pem;
        if (strpos($pub_pem, 'BEGIN ') === false) {
            $clean_b64 = preg_replace('/\s+/', '', $pub_pem);
            $pub_pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split($clean_b64, 64, "\n") . "-----END PUBLIC KEY-----\n";
        }
        file_put_contents($tmp_in, $pub_pem . "\n");
        $decoded_info = shell_exec("openssl pkey -pubin -in " . escapeshellarg($tmp_in) . " -text -noout 2>&1");
        $msg = "Decoded Public Key parameters."; $msg_cls = "ok";
    } else {
        file_put_contents($tmp_in, $in_pem . "\n");
        $pass_arg = $in_pass !== '' ? " -passin " . escapeshellarg("pass:$in_pass") : " -passin pass:";
        if ($action === 'derive_pub') {
            $util_out = shell_exec("openssl pkey -in " . escapeshellarg($tmp_in) . $pass_arg . " -pubout 2>&1");
            file_put_contents($tmp_out, $util_out);
            $decoded_info = shell_exec("openssl pkey -pubin -in " . escapeshellarg($tmp_out) . " -text -noout 2>&1");
            $util_label = "Derived Public Key (PEM)";
            $msg = "Derived Public Key from pasted Private Key."; $msg_cls = "ok";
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
                $msg = "Generated CSR from existing Private Key."; $msg_cls = "ok";
            } else {
                $msg = "CSR generation failed:\n$cmd_out"; $msg_cls = "err";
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
                $msg = "Generated Self-Signed Certificate from existing Private Key."; $msg_cls = "ok";
            } else {
                $msg = "Self-signed certificate generation failed:\n$cmd_out"; $msg_cls = "err";
            }
        }
    }
    @unlink($tmp_in); @unlink($tmp_out); @unlink($tmp_ext);
}

// 2. Sign Submitted CSR using selected Sub-CA (DV, OV, or EV)
if ($logged_in && isset($_POST['submit_csr']) && verify_csrf()) {
    $tier = strtoupper($_POST['tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];

    $cert_type     = $_POST['cert_type'] ?? 'server_cert';
    $csr_pem       = trim($_POST['csr_pem'] ?? '');
    $san_input     = trim($_POST['san'] ?? '');
    $must_staple   = !empty($_POST['must_staple']);
    $validity_unit = $_POST['validity_unit'] ?? 'days';
    if (!in_array($validity_unit, ['minutes', 'hours', 'days'], true)) $validity_unit = 'days';
    $validity_val  = max(1, (int)($_POST['validity_val'] ?? ($_POST['days_req'] ?? 365)));
    $unit_mult     = ($validity_unit === 'minutes') ? 60 : (($validity_unit === 'hours') ? 3600 : 86400);
    $total_secs    = $validity_val * $unit_mult;
    $days_equiv    = (int)ceil($total_secs / 86400);
    $dur_label     = $validity_val . ' ' . ($validity_val === 1 ? rtrim($validity_unit, 's') : $validity_unit);
    $urgent_req    = !empty($_POST['urgent_override']);
    $dual_pin      = trim($_POST['dual_pin'] ?? '');

    if (empty($csr_pem)) {
        $msg = "Error: Please paste a valid PEM CSR."; $msg_cls = "err";
    } elseif ($urgent_req && !pki_consume_approval($dual_pin, $uname, 'ISSUE_URGENT')) {
        shell_exec("sudo /usr/local/bin/pki_audit_log.sh AI_THREAT_BLOCKED " . escapeshellarg("user=$uname urgent_override_without_dual_approval"));
        $db->prepare("INSERT INTO audit_log (actor, action, target_serial, result) VALUES (?, 'AI_THREAT_BLOCKED', '-', 'Urgent request blocked: no valid second-officer approval code')")->execute([$uname]);
        $msg = "BLOCKED (AI-Impersonation / Social-Engineering Guard — R13): Urgent/Emergency issuance needs a one-time approval code from a SECOND IT officer (pki-approval approve). Attempt logged!";
        $msg_cls = "err";
    } elseif (!$urgent_req && $total_secs > (365 * 86400) && !pki_consume_approval($dual_pin, $uname, 'ISSUE_LONG_VALIDITY')) {
        shell_exec("sudo /usr/local/bin/pki_audit_log.sh POLICY_ALERT " . escapeshellarg("user=$uname requested=$dur_label exceeds_365d_policy"));
        $db->prepare("INSERT INTO audit_log (actor, action, target_serial, result) VALUES (?, 'POLICY_ALERT', '-', ?)")->execute([$uname, "Requested {$dur_label} > 365d without approval code"]);
        $msg = "POLICY ALERT (Extension X4): Requested validity ($dur_label) exceeds the 365-day policy without a second-officer approval code. Blocked and logged!";
        $msg_cls = "err";
    } else {
        // Verify CSR cryptographically via proc_open (no shell interpolation)
        $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open(['openssl', 'req', '-noout', '-verify'], $desc, $pipes);
        $csr_ok = false;
        if (is_resource($proc)) {
            fwrite($pipes[0], $csr_pem);
            fclose($pipes[0]);
            stream_get_contents($pipes[1]); fclose($pipes[1]);
            $csr_err = stream_get_contents($pipes[2]); fclose($pipes[2]);
            $csr_ok = (proc_close($proc) === 0);
        }
        if (!$csr_ok) {
            $msg = "CSR cryptographic verification failed: " . trim($csr_err ?? 'Invalid PEM CSR.');
            $msg_cls = "err";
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

            if ($cert_type === 'client_cert') {
                $ku_line  = "keyUsage = critical, digitalSignature\n";
                $eku_line = "extendedKeyUsage = clientAuth\n";
            } elseif ($cert_type === 'doc_sign_cert') {
                $ku_line  = "keyUsage = critical, digitalSignature, nonRepudiation\n";
                $eku_line = "extendedKeyUsage = codeSigning, emailProtection\n";
            } else {
                $ku_line  = "keyUsage = critical, digitalSignature, keyEncipherment\n";
                $eku_line = "extendedKeyUsage = serverAuth\n";
            }

            $san_str = build_san_line($san_input, $csr_cn);
            $ext_content = "basicConstraints = CA:FALSE\n"
                         . $ku_line . $eku_line
                         . "subjectKeyIdentifier = hash\n"
                         . "authorityKeyIdentifier = keyid,issuer\n"
                         . "crlDistributionPoints = URI:{$tcfg['crl_url']}\n"
                         . "authorityInfoAccess = OCSP;URI:{$tcfg['ocsp_url']}\n";
            if ($must_staple) $ext_content .= "tlsfeature = status_request\n";
            if ($san_str !== '' && $cert_type === 'server_cert') $ext_content .= "subjectAltName = $san_str\n";
            file_put_contents($tmp_ext, $ext_content);

            if ($validity_unit === 'minutes' || $validity_unit === 'hours') {
                $now_ts    = time();
                $start_utc = gmdate('YmdHis\Z', $now_ts - 30);
                $end_utc   = gmdate('YmdHis\Z', $now_ts + $total_secs);
                $val_flags = "-startdate " . escapeshellarg($start_utc) . " -enddate " . escapeshellarg($end_utc);
            } else {
                $val_flags = "-days " . min(3650, max(1, $validity_val));
            }

            $cmd = "openssl ca -batch $val_flags -config " . escapeshellarg($tcfg['cnf'])
                 . " -in " . escapeshellarg($tmp_csr)
                 . " -out " . escapeshellarg($tmp_crt)
                 . " -extfile " . escapeshellarg($tmp_ext) . " 2>&1";
            $out = shell_exec($cmd);

            if (file_exists($tmp_crt) && filesize($tmp_crt) > 0) {
                $leaf_out    = file_get_contents($tmp_crt);
                $subca_out   = $tcfg['subca'];
                $chain_out   = trim($leaf_out) . "\n" . trim($subca_out) . "\n" . trim($rootca_crt) . "\n";
                $issued_tier = $tier;
                $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

                $serial_raw = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
                $serial_hex = strtoupper(str_replace("serial=", "", $serial_raw));
                $subj_raw   = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));
                $end_raw    = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -enddate -noout 2>/dev/null"));
                $issued_expiry_label = str_replace("notAfter=", "", $end_raw);

                if (!empty($serial_hex)) {
                    $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, cert_type, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                       ->execute([$serial_hex, $uid, $tier, $subj_raw, $cert_type, gmdate('Y-m-d H:i:s') . ' UTC']);
                    $db->prepare("INSERT INTO audit_log (actor, action, target_serial, result) VALUES (?, 'ISSUED', ?, ?)")
                       ->execute([$uname, "$tier:$serial_hex", "Issued $cert_type for CN=$csr_cn ($dur_label)"]);
                    shell_exec("sudo /usr/local/bin/pki_audit_log.sh ISSUED " . escapeshellarg("serial=$serial_hex tier=$tier type=$cert_type validity=$dur_label user=$uname cn=$csr_cn"));
                    shell_exec("sudo /usr/local/bin/check_cert_expiry.sh 2>/dev/null");
                    shell_exec("sudo /usr/local/bin/reload_ocsp.sh " . escapeshellarg($tier) . " 2>/dev/null");
                }
                $issued_serial    = $serial_hex;
                $issued_cert_type = $cert_type;
                if ($cert_type === 'server_cert' && preg_match('/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/', $csr_cn) && strpos($csr_cn, '*') === false) {
                    $issued_domain = strtolower($csr_cn);
                }
                $msg = "Certificate (Serial: $serial_hex, Validity: $dur_label, Expires: $issued_expiry_label) issued to '$uname' under $tier Sub-CA."; $msg_cls = "ok";

                // Optional automatic website deployment: admin only, serverAuth profile only.
                $deploy_key = trim($_POST['deploy_key'] ?? '');
                if ($deploy_key !== '') {
                    if ($urole !== 'admin') {
                        $msg .= "\nWebsite deployment skipped: only an administrator can deploy hosted domains.";
                    } elseif ($cert_type !== 'server_cert') {
                        $msg .= "\nWebsite deployment skipped: only server TLS certificates can host websites.";
                    } elseif (!preg_match('/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/', $csr_cn) || strpos($csr_cn, '*') !== false) {
                        $msg .= "\nWebsite deployment skipped: CSR Common Name must be a normal DNS hostname such as domain.test (not wildcard/IP).";
                    } elseif (strpos($deploy_key, 'PRIVATE KEY-----') === false) {
                        $msg .= "\nWebsite deployment skipped: uploaded value is not a PEM private key.";
                    } else {
                        $key_tmp = tempnam(sys_get_temp_dir(), 'pki-deploy-key-');
                        file_put_contents($key_tmp, $deploy_key . "\n");
                        chmod($key_tmp, 0600);
                        $deploy_out = shell_exec("sudo /usr/local/sbin/pki_deploy_site.sh "
                            . escapeshellarg(strtolower($csr_cn)) . " "
                            . escapeshellarg($tier) . " "
                            . escapeshellarg($serial_hex) . " "
                            . escapeshellarg($key_tmp) . " 2>&1");
                        if (is_file($key_tmp)) @unlink($key_tmp);
                        if (strpos((string)$deploy_out, 'DEPLOYED https://') !== false) {
                            $deployed_domain = strtolower($csr_cn);
                            $db->prepare("INSERT OR REPLACE INTO hosted_domains (tier, serial, domain, created_at) VALUES (?, ?, ?, ?)")
                               ->execute([$tier, $serial_hex, $deployed_domain, gmdate('Y-m-d H:i:s') . ' UTC']);
                            $msg .= "\nWebsite deployed: https://$deployed_domain/index.php";
                        } else {
                            $msg .= "\nCertificate issued, but website deployment failed:\n" . trim((string)$deploy_out);
                        }
                    }
                }
            } else {
                $msg = "Signing failed:\n" . (string)$out; $msg_cls = "err";
            }
            @unlink($tmp_csr); @unlink($tmp_crt); @unlink($tmp_ext);
        }
    }
}

// 3A. One-Click Revoke
if ($logged_in && isset($_POST['revoke_serial']) && verify_csrf()) {
    $serial = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_POST['revoke_serial']));
    $tier   = strtoupper($_POST['cert_tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];
    $cert_file = "{$tcfg['newcerts']}/$serial.pem";

    $chk = $db->prepare("SELECT user_id FROM user_certs WHERE serial = ? AND tier = ?");
    $chk->execute([$serial, $tier]);
    $owner_id = $chk->fetchColumn();

    if ($urole !== 'admin' && (int)$owner_id !== (int)$uid) {
        http_response_code(403);
        $msg = "403 Forbidden: You can only revoke certificates issued by your account."; $msg_cls = "err";
    } elseif (!empty($serial) && file_exists($cert_file)) {
        $rev_out = shell_exec("sudo /usr/local/bin/revoke_and_disable_https.sh " . escapeshellarg($serial) . " " . escapeshellarg($tier) . " keyCompromise 2>&1");
        $db->prepare("INSERT INTO audit_log (actor, action, target_serial, result) VALUES (?, 'REVOKED', ?, ?)")
           ->execute([$uname, "$tier:$serial", trim((string)$rev_out)]);
        $msg = "Revocation executed by '$uname':\n$rev_out"; $msg_cls = "ok";
    } else {
        $msg = "Error: Certificate file for serial $serial under $tier Sub-CA not found."; $msg_cls = "err";
    }
}

// 3B. One-Click Renew
if ($logged_in && isset($_POST['renew_serial']) && verify_csrf()) {
    $old_serial = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $_POST['renew_serial']));
    $tier       = strtoupper($_POST['cert_tier'] ?? 'DV');
    if (!isset($tiers[$tier])) $tier = 'DV';
    $tcfg = $tiers[$tier];
    $old_cert_file = "{$tcfg['newcerts']}/$old_serial.pem";

    $chk = $db->prepare("SELECT user_id FROM user_certs WHERE serial = ? AND tier = ?");
    $chk->execute([$old_serial, $tier]);
    $owner_id = $chk->fetchColumn();

    if ($urole !== 'admin' && (int)$owner_id !== (int)$uid) {
        http_response_code(403);
        $msg = "403 Forbidden: You can only renew certificates issued by your account."; $msg_cls = "err";
    } elseif (!empty($old_serial) && file_exists($old_cert_file)) {
        $x509_txt = (string)shell_exec("openssl x509 -in " . escapeshellarg($old_cert_file) . " -text -noout 2>/dev/null");
        $cn = $lab_domain;
        if (preg_match('/Subject:.*CN\s*=\s*([^\n,\/]+)/', $x509_txt, $m)) $cn = trim($m[1]);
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
            $leaf_out  = file_get_contents($tmp_crt);
            $subca_out = $tcfg['subca'];
            $chain_out = trim($leaf_out) . "\n" . trim($subca_out) . "\n" . trim($rootca_crt) . "\n";
            $issued_tier = $tier;
            $decoded_info = shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -text -noout 2>&1");

            $new_ser_raw = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -serial -noout 2>/dev/null"));
            $new_serial  = strtoupper(str_replace("serial=", "", $new_ser_raw));
            $subj_raw    = trim((string)shell_exec("openssl x509 -in " . escapeshellarg($tmp_crt) . " -subject -noout 2>/dev/null"));
            $issued_serial    = $new_serial;
            $issued_cert_type = 'server_cert';
            if (preg_match('/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/', $safe_cn) && strpos($safe_cn, '*') === false) {
                $issued_domain = strtolower($safe_cn);
            }

            if (!empty($new_serial)) {
                $db->prepare("INSERT OR REPLACE INTO user_certs (serial, user_id, tier, cn, cert_type, created_at) VALUES (?, ?, ?, ?, 'server_cert', ?)")
                   ->execute([$new_serial, $uid, $tier, $subj_raw, gmdate('Y-m-d H:i:s') . ' UTC']);
            }
            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -revoke " . escapeshellarg($old_cert_file) . " 2>&1");
            shell_exec("openssl ca -config " . escapeshellarg($tcfg['cnf']) . " -gencrl -out " . escapeshellarg($tcfg['crl_out']) . " 2>&1");
            shell_exec("sudo /usr/local/bin/rebuild_combined_crl.sh 2>/dev/null");
            shell_exec("sudo /usr/local/bin/reload_ocsp.sh " . escapeshellarg($tier) . " 2>/dev/null");
            shell_exec("sudo /usr/local/bin/pki_audit_log.sh RENEWED " . escapeshellarg("old=$old_serial new=$new_serial tier=$tier user=$uname"));
            $db->prepare("INSERT INTO audit_log (actor, action, target_serial, result) VALUES (?, 'RENEWED', ?, ?)")
               ->execute([$uname, "$tier:$old_serial->$new_serial", "Renewed CN=$safe_cn"]);
            $msg = "Renewed $tier certificate $old_serial -> New Serial: $new_serial (old certificate revoked & CRL updated)."; $msg_cls = "ok";
        } else {
            $msg = "Renewal failed:\n" . (string)$out; $msg_cls = "err";
        }
        @unlink($tmp_k); @unlink($tmp_csr); @unlink($tmp_crt); @unlink($tmp_ext);
    } else {
        $msg = "Error: Original certificate file for serial $old_serial not found."; $msg_cls = "err";
    }
}

// 4. PGP Mutual Certification
if ($logged_in && isset($_POST['sign_client_pgp']) && verify_csrf()) {
    $client_asc  = trim($_POST['client_pgp_asc'] ?? '');
    $pgp_pass_in = $_POST['pgp_pass_in'] ?? '';
    if ($client_asc === '' || strpos($client_asc, 'BEGIN PGP PUBLIC KEY BLOCK') === false) {
        $msg = "Error: Please paste a valid ASCII-armored PGP public key block."; $msg_cls = "err";
    } else {
        $tmp_asc = tempnam(sys_get_temp_dir(), 'pgp');
        file_put_contents($tmp_asc, $client_asc . "\n");
        $g_env = "GNUPGHOME=" . escapeshellarg($portal_gnupg) . " gpg --batch --yes";
        $fpr_line = (string)shell_exec("$g_env --with-colons --import-options show-only --import " . escapeshellarg($tmp_asc) . " 2>/dev/null");
        $fpr = "";
        if (preg_match('/^fpr:::::::::([0-9A-F]+):/m', $fpr_line, $fm)) $fpr = $fm[1];
        $imp_out = shell_exec("$g_env --import " . escapeshellarg($tmp_asc) . " 2>&1");
        if ($fpr !== '') {
            $sign_out = shell_exec("$g_env --pinentry-mode loopback --passphrase " . escapeshellarg($pgp_pass_in) . " --quick-sign-key " . escapeshellarg($fpr) . " 2>&1");
            $pgp_out  = (string)shell_exec("$g_env --export -a " . escapeshellarg($fpr) . " 2>/dev/null");
            $pgp_sigs = (string)shell_exec("$g_env --list-sigs " . escapeshellarg($fpr) . " 2>/dev/null");
            $msg = "PGP key ($fpr) imported and signed by Server PGP key ($pgp_email).\n$imp_out $sign_out"; $msg_cls = "ok";
        } else {
            $msg = "Could not extract PGP key fingerprint:\n$imp_out"; $msg_cls = "err";
        }
        @unlink($tmp_asc);
    }
}

$server_pgp_pub = @file_get_contents("/var/www/html/server-pgp.asc") ?: "";
$owners = [];
$ctypes = [];
foreach ($db->query("SELECT uc.tier, uc.serial, uc.cert_type, u.username FROM user_certs uc JOIN users u ON uc.user_id = u.id")->fetchAll(PDO::FETCH_ASSOC) as $r) {
    $k = $r['tier'] . ':' . strtoupper($r['serial']);
    $owners[$k] = $r['username'];
    $ctypes[$k] = $r['cert_type'] ?: 'server_cert';
}
$hosted = [];
foreach ($db->query("SELECT tier, serial, domain FROM hosted_domains")->fetchAll(PDO::FETCH_ASSOC) as $h) {
    $hosted[$h['tier'] . ':' . strtoupper($h['serial'])] = $h['domain'];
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
                        $cn_host = '';
                        if (preg_match('/\/CN=([^\/\n]+)/', $parts[5], $cnm)) {
                            $cand = strtolower(trim($cnm[1]));
                            if (preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $cand)) {
                                $cn_host = $cand;
                            }
                        }
                        $ctype   = $ctypes["$tname:$ser"] ?? 'server_cert';
                        $exp_ts  = pki_parse_openssl_time($parts[1]);
                        $rem_s   = $exp_ts > 0 ? ($exp_ts - time()) : 0;
                        $is_exp  = ($parts[0] === 'V' && $exp_ts > 0 && $rem_s <= 14 * 86400);
                        $records[] = [
                            'status'     => $parts[0],
                            'expiry'     => $parts[1],
                            'exp_human'  => $exp_ts > 0 ? gmdate('Y-m-d H:i', $exp_ts) . ' UTC' : $parts[1],
                            'exp_rem'    => $exp_ts > 0 ? pki_format_remaining($rem_s) : '',
                            'is_expired' => ($exp_ts > 0 && $rem_s <= 0),
                            'is_exp_soon'=> $is_exp,
                            'revoked'    => $parts[2],
                            'serial'     => $ser,
                            'owner'      => $owner_user,
                            'tier'       => $tname,
                            'subject'    => $parts[5],
                            'domain'     => $hosted["$tname:$ser"] ?? '',
                            'cn_host'    => $cn_host,
                            'cert_type'  => $ctype,
                            'dl_tok'     => pki_make_dl_token($tname, $ser),
                            'can_dl'     => ($owner_user !== 'system/cli' || $urole === 'admin')
                        ];
                    }
                }
            }
        }
    }
}
$audit_rows = $logged_in ? $db->query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 12")->fetchAll(PDO::FETCH_ASSOC) : [];
$cnt_valid = 0;
$cnt_revoked = 0;
$cnt_exp_records = 0;
foreach ($records as $rec) {
    if ($rec['status'] === 'V') {
        $cnt_valid++;
        if (!empty($rec['is_exp_soon'])) $cnt_exp_records++;
    } else {
        $cnt_revoked++;
    }
}
$exp_raw = trim(pki_tail_lines('/var/log/pki-audit/expiry_warnings.log', 50));
$cnt_expiring = max($cnt_exp_records, $exp_raw !== '' ? count(array_filter(explode("\n", $exp_raw))) : 0);
$csrf = csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dhrubotara Lab CA — Subscriber &amp; Admin Portal</title>
  <link rel="stylesheet" href="/portal-theme.css">
  <script>
  function dlText(elementId, filename) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const blob = new Blob([el.value], { type: 'application/x-pem-file' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  function switchTab(group, paneId, btn) {
    document.querySelectorAll('[data-tab-group="' + group + '"]').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('[data-btn-group="' + group + '"]').forEach(el => el.classList.remove('active'));
    const target = document.getElementById(paneId);
    if (target) target.classList.add('active');
    if (btn) btn.classList.add('active');
  }
  function switchWorkspace(tabId) {
    document.querySelectorAll('.ws-pane').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.ws-tab').forEach(el => el.classList.remove('active'));
    const pane = document.getElementById('ws-' + tabId);
    const btn  = document.getElementById('ws-btn-' + tabId);
    if (pane) pane.classList.add('active');
    if (btn)  btn.classList.add('active');
    if (window.history && history.replaceState) {
      history.replaceState(null, '', '?tab=' + encodeURIComponent(tabId));
    }
  }
  function filterCertTable() {
    const q = (document.getElementById('cert-q')?.value || '').toLowerCase();
    const st = document.getElementById('cert-st')?.value || 'ALL';
    const tr = document.getElementById('cert-tr')?.value || 'ALL';
    document.querySelectorAll('#cert-tbody tr[data-status]').forEach(row => {
      const okQ = !q || row.textContent.toLowerCase().includes(q);
      const okS = st === 'ALL' || (st === 'EXP' ? row.dataset.exp === '1' : row.dataset.status === st);
      const okT = tr === 'ALL' || row.dataset.tier === tr;
      row.style.display = (okQ && okS && okT) ? '' : 'none';
    });
  }

  // Pure Browser-Side WebCrypto API Keypair & PKCS#10 CSR Builder (Key NEVER leaves browser)
  const wcState = { privPem: '', cn: 'site', sanTouched: false };
  try {
    const savedPriv = sessionStorage.getItem('pki_wc_priv');
    const savedCn   = sessionStorage.getItem('pki_wc_cn');
    if (savedPriv && savedCn) {
      wcState.privPem = savedPriv;
      wcState.cn = savedCn;
    }
  } catch (_) {}

  function syncWebCryptoSan() {
    if (wcState.sanTouched) return;
    const cnEl = document.getElementById('wc_cn');
    const sanEl = document.getElementById('wc_san');
    if (!cnEl || !sanEl) return;
    const v = cnEl.value.trim();
    if (!v) return;
    sanEl.value = (v.startsWith('www.') || v.startsWith('*.')) ? v : (v + ', www.' + v);
  }

  function applyValidityPreset() {
    const sel = document.getElementById('validity_preset');
    const valEl = document.getElementById('validity_val');
    const unitEl = document.getElementById('validity_unit');
    const customRow = document.getElementById('custom_validity_row');
    if (!sel || !valEl || !unitEl) return;
    const v = sel.value;
    if (v === 'custom') {
      if (customRow) customRow.style.display = 'grid';
      return;
    }
    if (customRow) customRow.style.display = 'none';
    const m = v.match(/^(\d+)([mhd])$/);
    if (m) {
      valEl.value = m[1];
      unitEl.value = m[2] === 'm' ? 'minutes' : (m[2] === 'h' ? 'hours' : 'days');
    }
  }

  function openExpiryTestPreset() {
    switchWorkspace('issue');
    const sel = document.getElementById('validity_preset');
    if (sel) {
      sel.value = '5m';
      applyValidityPreset();
    }
  }
  function derLen(n) {
    if (n < 0x80) return new Uint8Array([n]);
    const bytes = [];
    let v = n;
    while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
  }
  function concatU8(...arrs) {
    const total = arrs.reduce((a, b) => a + b.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) { out.set(a, off); off += a.length; }
    return out;
  }
  function tlv(tag, val) {
    const v = val instanceof Uint8Array ? val : new TextEncoder().encode(val);
    return concatU8(new Uint8Array([tag]), derLen(v.length), v);
  }
  function derInt(u8) {
    let i = 0;
    while (i < u8.length - 1 && u8[i] === 0) i++;
    let s = u8.slice(i);
    if (s[0] & 0x80) s = concatU8(new Uint8Array([0]), s);
    return tlv(0x02, s);
  }
  function rdn(oidBytes, str, tag = 0x0c) {
    return tlv(0x31, tlv(0x30, concatU8(tlv(0x06, new Uint8Array(oidBytes)), tlv(tag, str))));
  }
  function pemWrap(label, derU8) {
    let bin = '';
    for (let i = 0; i < derU8.length; i++) bin += String.fromCharCode(derU8[i]);
    const b64 = btoa(bin).match(/.{1,64}/g).join('\n');
    return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
  }
  async function generateBrowserKeyAndCSR() {
    const statusEl = document.getElementById('wc_status');
    const dlBtn = document.getElementById('wc_dl_key_btn');
    try {
      if (!window.crypto || !window.crypto.subtle) {
        throw new Error('Web Crypto API requires an HTTPS secure context.');
      }
      statusEl.textContent = 'Generating keypair locally in browser memory...';
      statusEl.className = 'alert info';
      statusEl.style.display = 'block';

      const algChoice = document.getElementById('wc_alg').value;
      const cn = (document.getElementById('wc_cn').value || '').trim() || 'site.dhrubotara.test';
      const org = (document.getElementById('wc_org').value || '').trim() || 'Dhrubotara Diagnostics Ltd';
      const st  = (document.getElementById('wc_st').value || '').trim() || 'Dhaka';
      const c   = (document.getElementById('wc_c').value || '').trim().toUpperCase() || 'BD';
      const sansRaw = (document.getElementById('wc_san').value || '').trim();

      let keyPair, sigAlgDer, signParams;
      if (algChoice === 'EC_P256') {
        keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        signParams = { name: 'ECDSA', hash: 'SHA-256' };
        sigAlgDer = tlv(0x30, tlv(0x06, new Uint8Array([0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02])));
      } else {
        const modLen = algChoice === 'RSA_4096' ? 4096 : 2048;
        keyPair = await crypto.subtle.generateKey({
          name: 'RSASSA-PKCS1-v1_5', modulusLength: modLen,
          publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'
        }, true, ['sign', 'verify']);
        signParams = { name: 'RSASSA-PKCS1-v1_5' };
        sigAlgDer = tlv(0x30, concatU8(tlv(0x06, new Uint8Array([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b])), new Uint8Array([0x05,0x00])));
      }

      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
      const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey));
      wcState.privPem = pemWrap('PRIVATE KEY', pkcs8);
      wcState.cn = cn.replace(/[^a-zA-Z0-9._-]/g, '_');
      try {
        sessionStorage.setItem('pki_wc_priv', wcState.privPem);
        sessionStorage.setItem('pki_wc_cn', wcState.cn);
      } catch (_) {}

      const subj = tlv(0x30, concatU8(
        rdn([0x55,0x04,0x06], c, 0x13),
        rdn([0x55,0x04,0x08], st),
        rdn([0x55,0x04,0x0a], org),
        rdn([0x55,0x04,0x03], cn)
      ));

      const sanTokens = (sansRaw || cn).split(',').map(s => s.trim()).filter(Boolean);
      const sanItems = [];
      for (const tok of sanTokens) {
        const clean = tok.replace(/^DNS:|^IP:/i, '').trim();
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
          sanItems.push(tlv(0x87, new Uint8Array(clean.split('.').map(Number))));
        } else {
          sanItems.push(tlv(0x82, clean));
        }
      }
      const sanExt = tlv(0x30, concatU8(tlv(0x06, new Uint8Array([0x55,0x1d,0x11])), tlv(0x04, tlv(0x30, concatU8(...sanItems)))));
      const extReq = tlv(0x30, concatU8(tlv(0x06, new Uint8Array([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x0e])), tlv(0x31, tlv(0x30, sanExt))));
      const attrs = tlv(0xa0, extReq);

      const cri = tlv(0x30, concatU8(derInt(new Uint8Array([0])), subj, spki, attrs));
      const rawSig = new Uint8Array(await crypto.subtle.sign(signParams, keyPair.privateKey, cri));
      let derSig = rawSig;
      if (algChoice === 'EC_P256') {
        const half = rawSig.length / 2;
        derSig = tlv(0x30, concatU8(derInt(rawSig.slice(0, half)), derInt(rawSig.slice(half))));
      }
      const csrDer = tlv(0x30, concatU8(cri, sigAlgDer, tlv(0x03, concatU8(new Uint8Array([0]), derSig))));
      const csrPem = pemWrap('CERTIFICATE REQUEST', csrDer);

      document.getElementById('wc_priv_preview').value = wcState.privPem;
      document.getElementById('wc_csr_preview').value = csrPem;
      const step2Csr = document.getElementById('submit_csr_pem');
      if (step2Csr) step2Csr.value = csrPem;
      const step2San = document.getElementById('submit_csr_san');
      if (step2San && !step2San.value.trim()) step2San.value = sanTokens.join(', ');

      dlBtn.style.display = 'inline-flex';
      statusEl.textContent = 'Success! Keypair & PKCS#10 CSR built 100% locally in your browser (zero server transmission). CSR auto-filled in Step 2!';
      statusEl.className = 'alert ok';
    } catch (e) {
      statusEl.textContent = 'WebCrypto error: ' + e.message;
      statusEl.className = 'alert err';
      statusEl.style.display = 'block';
    }
  }
  function downloadBrowserPrivKey() {
    if (!wcState.privPem) return;
    const blob = new Blob([wcState.privPem], { type: 'application/x-pem-file' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = wcState.cn + '.key';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  const installState = { domain: '', tier: 'DV', serial: '', tok: '', chainText: '' };
  function openInstallModal(domain, tier, serial, tok, chainElId) {
    installState.domain = domain;
    installState.tier = tier || 'DV';
    installState.serial = serial || 'LOCAL';
    installState.tok = tok || '';
    const cel = chainElId ? document.getElementById(chainElId) : null;
    installState.chainText = cel ? cel.value : '';
    document.getElementById('im_domain_title').textContent = domain;
    document.getElementById('im_meta').textContent = installState.tier + ' Sub-CA  |  Serial: ' + installState.serial;
    updateInstallPaths();
    document.getElementById('install-modal').classList.add('open');
  }
  function closeInstallModal() {
    document.getElementById('install-modal').classList.remove('open');
  }
  function updateInstallPaths() {
    const d = installState.domain || 'example.test';
    const tpl = (document.getElementById('im_tpl')?.value) || 'modern-portal';
    const indexFile = (tpl === 'static-html') ? 'index.html' : 'index.php';
    document.getElementById('im_p_cert').textContent  = '/etc/ssl/certs/client-' + d + '-chain.pem';
    document.getElementById('im_p_key').textContent   = '/etc/ssl/private/client-' + d + '.key';
    document.getElementById('im_p_root').textContent  = '/var/www/client-sites/' + d + '/' + indexFile;
    document.getElementById('im_p_vhost').textContent = '/etc/apache2/sites-available/client-' + d + '-ssl.conf';
    document.getElementById('im_p_dns').textContent   = '/etc/dnsmasq.d/client-sites.conf  (-> 127.0.0.1)';
    document.getElementById('im_open_site_link').href = 'https://' + d + '/';

    const caOrigin = window.location.origin;
    const dlUrl = caOrigin + '/index.php?dl_tok=' + encodeURIComponent(installState.tok)
                + '&serial=' + encodeURIComponent(installState.serial)
                + '&tier=' + encodeURIComponent(installState.tier);
    const manualCmds = [
      '# 1. Download full certificate chain (or use the Full Chain button) and locate your .key:',
      'curl -fsSL "' + dlUrl + '" -o ~/Downloads/' + d + '-chain.pem',
      '',
      '# 2. Install automatically with universal template "' + tpl + '" (asks confirmation):',
      'pki-client-install --domain ' + d + ' --tier ' + installState.tier + ' --serial ' + installState.serial + ' --tpl ' + tpl + ' --cert ~/Downloads/' + d + '-chain.pem',
      '',
      '# --- OR Follow Pure Manual Steps Below ---',
      'sudo mkdir -p /var/www/client-sites/' + d + ' /etc/ssl/certs /etc/ssl/private',
      'sudo cp ~/Downloads/' + d + '-chain.pem /etc/ssl/certs/client-' + d + '-chain.pem',
      'sudo cp ~/Downloads/' + d + '.key /etc/ssl/private/client-' + d + '.key',
      'sudo chmod 644 /etc/ssl/certs/client-' + d + '-chain.pem && sudo chmod 600 /etc/ssl/private/client-' + d + '.key',
      'sudo cp -r /usr/local/share/pki-templates/' + tpl + '/. /var/www/client-sites/' + d + '/',
      'echo "address=/' + d + '/127.0.0.1" | sudo tee -a /etc/dnsmasq.d/client-sites.conf && sudo systemctl restart dnsmasq',
      '# Then enable Apache2 SSL vhost on 127.0.0.1:443 & reload apache2:',
      'sudo a2ensite client-' + d + '-ssl.conf && sudo apache2ctl configtest && sudo systemctl reload apache2',
      '# Verify TLS:',
      'openssl s_client -connect ' + d + ':443 -servername ' + d + ' -CAfile /etc/ssl/certs/ca-certificates.crt < /dev/null'
    ].join('\n');
    document.getElementById('im_manual_cmds').textContent = manualCmds;
  }
  function launchTerminalInstall() {
    const d = installState.domain;
    if (!d) return;
    const tpl = (document.getElementById('im_tpl')?.value) || 'modern-portal';
    const msg = 'Are you sure you want to install the certificate and host https://' + d + '/ on your Client VM?\n\n'
              + 'Files to be installed:\n'
              + '  • Cert:  /etc/ssl/certs/client-' + d + '-chain.pem\n'
              + '  • Key:   /etc/ssl/private/client-' + d + '.key\n'
              + '  • Site:  /var/www/client-sites/' + d + '/ (' + tpl + ')\n'
              + '  • VHost: /etc/apache2/sites-available/client-' + d + '-ssl.conf\n'
              + '  • DNS:   /etc/dnsmasq.d/client-sites.conf\n\n'
              + 'A terminal window will open to confirm and execute the installation.';
    if (!window.confirm(msg)) return;
    if (wcState.privPem && wcState.cn === d.replace(/[^a-zA-Z0-9._-]/g, '_')) {
      downloadBrowserPrivKey();
    }
    const uri = 'pki-install://install?domain=' + encodeURIComponent(d)
              + '&tier=' + encodeURIComponent(installState.tier)
              + '&serial=' + encodeURIComponent(installState.serial)
              + '&ca=' + encodeURIComponent(window.location.origin)
              + '&tok=' + encodeURIComponent(installState.tok)
              + '&tpl=' + encodeURIComponent(tpl);
    window.location.href = uri;
  }
  function downloadInstallerScript() {
    const d = installState.domain;
    if (!d) return;
    const tpl = (document.getElementById('im_tpl')?.value) || 'modern-portal';
    const caOrigin = window.location.origin;
    if (wcState.privPem && wcState.cn === d.replace(/[^a-zA-Z0-9._-]/g, '_')) {
      downloadBrowserPrivKey();
    }
    const chainBlock = installState.chainText
      ? "CERT_TMP=$(mktemp /tmp/pki-cert-XXXXXX.pem)\ncat << 'PEM_EOF' > \"$CERT_TMP\"\n" + installState.chainText.trim() + "\nPEM_EOF\nCERT_ARG=\"--cert $CERT_TMP\"\n"
      : "CERT_ARG=\"\"\n";
    const script = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      chainBlock,
      'if command -v pki-client-install >/dev/null 2>&1; then',
      '  pki-client-install --domain ' + JSON.stringify(d)
        + ' --tier ' + JSON.stringify(installState.tier)
        + ' --serial ' + JSON.stringify(installState.serial)
        + ' --ca ' + JSON.stringify(caOrigin)
        + ' --tok ' + JSON.stringify(installState.tok)
        + ' --tpl ' + JSON.stringify(tpl)
        + ' $CERT_ARG',
      'else',
      '  echo "pki-client-install not found. Re-run Client/setup_client.sh on your Client VM first."',
      '  exit 1',
      'fi',
      '[[ -n "${CERT_TMP:-}" ]] && rm -f "$CERT_TMP"'
    ].join('\n') + '\n';
    const blob = new Blob([script], { type: 'text/x-shellscript' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'install-' + d + '.sh';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  function copyManualCmds() {
    const txt = document.getElementById('im_manual_cmds')?.textContent || '';
    if (navigator.clipboard && txt) navigator.clipboard.writeText(txt);
  }
  </script>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">Dhrubotara Lab CA <span class="brand-pill">Multi-Domain PKI Portal</span></div>
    <nav class="nav">
      <a href="/home.html">Lab Home</a>
      <a href="/index.php" class="active">CA Portal</a>
      <a href="https://portal.<?= htmlspecialchars($lab_domain) ?>/">Patient Portal</a>
      <a href="https://doctor.<?= htmlspecialchars($lab_domain) ?>/">Doctor Verifier</a>
      <a href="https://upload.<?= htmlspecialchars($lab_domain) ?>/">Branch mTLS</a>
      <a href="https://revoke-demo.<?= htmlspecialchars($lab_domain) ?>/">Revoke Demo</a>
      <a href="https://local-demo.test/" class="danger-link">Pre-Revoked</a>
      <?php if ($logged_in): ?>
        <span style="color:var(--green);font-size:12px;font-weight:700;padding:0 6px;"><?= htmlspecialchars($uname) ?> (<?= htmlspecialchars($urole) ?>)</span>
        <a href="?logout=1">Logout</a>
      <?php endif; ?>
    </nav>
  </div>
</header>

<main class="wrap">
  <?php if (!empty($auth_msg)): ?>
    <div class="alert <?= htmlspecialchars($auth_cls) ?>"><?= htmlspecialchars($auth_msg) ?>
    <?php if ($reset_demo_link !== ''): ?>
      <div style="margin-top:8px;"><strong>Lab Reset Link (no SMTP in isolated VM):</strong> <a href="<?= htmlspecialchars($reset_demo_link) ?>">Click here to reset password</a></div>
    <?php endif; ?></div>
  <?php endif; ?>

  <?php if (!$logged_in): ?>
    <?php if (isset($_GET['reset_token'])): ?>
      <div class="card" style="max-width:520px;margin:20px auto;">
        <h2>Set New Password (Tokenized Reset)</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
          <input type="hidden" name="reset_token_val" value="<?= htmlspecialchars($_GET['reset_token']) ?>">
          <label>New Password (min 6 characters)</label>
          <input type="password" name="new_password" required>
          <button type="submit" name="confirm_reset" class="btn-green">Update Password</button>
          <a class="btn btn-ghost" href="index.php">Back to Login</a>
        </form>
      </div>
    <?php else: ?>
      <div class="hero">
        <div>
          <h1>Dhrubotara CA &amp; Certificate Portal</h1>
          <p>Sign in as administrator or subscriber to issue TLS/mTLS/CMS certificates (5 minutes to 365+ days), host websites with universal templates, or inspect revocation status.</p>
        </div>
        <span class="badge badge-v">TLS 1.2/1.3 &bull; Argon2id</span>
      </div>
      <div class="flow-strip" style="margin-bottom:14px;">
        <span class="flow-step">1. Register or Sign In</span><span>&rarr;</span>
        <span class="flow-step">2. Generate Key &amp; CSR (Browser WebCrypto)</span><span>&rarr;</span>
        <span class="flow-step">3. Sign Cert (5m Test to 365d)</span><span>&rarr;</span>
        <span class="flow-step">4. Click &ldquo;Install / Host&rdquo; to Launch HTTPS Site</span>
      </div>
      <div class="grid-2">
        <div class="card">
          <h2>Subscriber / Admin Login <span class="badge badge-info">5-Attempt Lockout</span></h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
            <label>Username</label>
            <input type="text" name="log_user" placeholder="Enter username" required>
            <label>Password</label>
            <input type="password" name="log_pass" placeholder="Enter password" required>
            <button type="submit" name="login">Sign In</button>
          </form>
          <details class="compact">
            <summary>Forgot Password? Single-Use Reset Token</summary>
            <form method="post" style="margin-top:8px;">
              <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
              <div style="display:flex;gap:8px;align-items:center;">
                <input type="text" name="reset_user" placeholder="Enter username" required>
                <button type="submit" name="request_reset" class="btn-ghost" style="margin:0;white-space:nowrap;">Get Token</button>
              </div>
            </form>
          </details>
        </div>
        <div class="card">
          <h2>Register Applicant Account <span class="badge badge-v">Argon2id Hashed</span></h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
            <label>Choose Username (min 3 chars)</label>
            <input type="text" name="reg_user" placeholder="e.g., alice" required>
            <label>Email (optional)</label>
            <input type="email" name="reg_email" placeholder="alice@<?= htmlspecialchars($lab_domain) ?>">
            <label>Choose Password (min 6 chars)</label>
            <input type="password" name="reg_pass" placeholder="Minimum 6 characters" required>
            <button type="submit" name="register" class="btn-green">Create Account</button>
          </form>
        </div>
      </div>
      <div class="card">
        <h2>Public Trust Anchors, CRLs &amp; Setup Guide</h2>
        <div style="margin-top:6px;">
          <a class="btn btn-sm" href="?download=rootca">Root CA (.crt)</a>
          <a class="btn btn-sm btn-ghost" href="?download=dvsubca">DV Sub-CA</a>
          <a class="btn btn-sm btn-ghost" href="?download=ovsubca">OV Sub-CA</a>
          <a class="btn btn-sm btn-ghost" href="?download=evsubca">EV Sub-CA</a>
          <a class="btn btn-sm btn-ghost" href="/crl/dvsubca.crl">DV CRL</a>
          <a class="btn btn-sm btn-ghost" href="/crl/ovsubca.crl">OV CRL</a>
          <a class="btn btn-sm btn-ghost" href="/crl/evsubca.crl">EV CRL</a>
          <a class="btn btn-sm btn-ghost" href="/server-pgp.asc">Server PGP</a>
          <a class="btn btn-sm btn-green" href="/instructions.pdf">Install Guide (.pdf)</a>
        </div>
      </div>
    <?php endif; ?>
  <?php else: ?>
    <div class="ws-bar" role="tablist">
      <button type="button" id="ws-btn-overview" class="ws-tab <?= $active_tab === 'overview' ? 'active' : '' ?>" onclick="switchWorkspace('overview')">1. Overview &amp; Portals</button>
      <button type="button" id="ws-btn-issue" class="ws-tab <?= $active_tab === 'issue' ? 'active' : '' ?>" onclick="switchWorkspace('issue')">2. Issue &amp; Deploy</button>
      <button type="button" id="ws-btn-certs" class="ws-tab <?= $active_tab === 'certs' ? 'active' : '' ?>" onclick="switchWorkspace('certs')">3. Certificates (<?= count($records) ?>)</button>
      <button type="button" id="ws-btn-logs" class="ws-tab <?= $active_tab === 'logs' ? 'active' : '' ?>" onclick="switchWorkspace('logs')">4. PGP &amp; Security Logs</button>
    </div>

    <?php if (!empty($msg)): ?>
      <div class="alert <?= htmlspecialchars($msg_cls) ?>"><?= htmlspecialchars($msg) ?></div>
    <?php endif; ?>

    <!-- TAB 1: OVERVIEW & PORTALS -->
    <section id="ws-overview" class="ws-pane <?= $active_tab === 'overview' ? 'active' : '' ?>">
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-num" style="color:var(--green);"><?= $cnt_valid ?></div><div class="kpi-lbl">Valid Certificates (<?= $urole === 'admin' ? 'All Tiers' : 'My Account' ?>)</div></div>
        <div class="kpi"><div class="kpi-num" style="color:var(--red);"><?= $cnt_revoked ?></div><div class="kpi-lbl">Revoked Certificates</div></div>
        <div class="kpi"><div class="kpi-num" style="color:<?= $cnt_expiring > 0 ? 'var(--amber)' : 'var(--accent)' ?>;"><?= $cnt_expiring ?></div><div class="kpi-lbl">Expiring Within 14 Days</div></div>
        <div class="kpi"><div class="kpi-num" style="color:var(--accent);">4</div><div class="kpi-lbl">Responders (OCSP 8888–8890 + ACME 9000)</div></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Connected Clinical &amp; Demo Web Pages</h2>
          <div style="display:grid;gap:8px;margin-top:8px;">
            <a class="btn btn-ghost" style="justify-content:space-between;margin:0;" href="https://portal.<?= htmlspecialchars($lab_domain) ?>/"><span>Patient Portal (Signed PDFs)</span><span class="badge badge-v">portal.<?= htmlspecialchars($lab_domain) ?></span></a>
            <a class="btn btn-ghost" style="justify-content:space-between;margin:0;" href="https://doctor.<?= htmlspecialchars($lab_domain) ?>/"><span>Doctor PDF Report Verifier</span><span class="badge badge-v">doctor.<?= htmlspecialchars($lab_domain) ?></span></a>
            <a class="btn btn-ghost" style="justify-content:space-between;margin:0;" href="https://upload.<?= htmlspecialchars($lab_domain) ?>/"><span>Branch Upload (Mutual TLS)</span><span class="badge badge-info">upload.<?= htmlspecialchars($lab_domain) ?></span></a>
            <a class="btn btn-ghost" style="justify-content:space-between;margin:0;" href="https://revoke-demo.<?= htmlspecialchars($lab_domain) ?>/"><span>Live Revocable HTTPS Site</span><span class="badge badge-info">revoke-demo.<?= htmlspecialchars($lab_domain) ?></span></a>
            <a class="btn btn-ghost" style="justify-content:space-between;margin:0;" href="https://local-demo.test/"><span>Pre-Revoked CRL Browser Demo</span><span class="badge badge-r">local-demo.test</span></a>
          </div>
        </div>
        <div class="card">
          <h2>Trust Anchors, CRLs &amp; Quick Actions</h2>
          <p style="color:var(--muted);margin-top:0;">Download CA certificates or CRLs directly, or jump straight into issuance and revocation.</p>
          <div>
            <a class="btn btn-sm" href="?download=rootca">Root CA (.crt)</a>
            <a class="btn btn-sm btn-ghost" href="?download=dvsubca">DV Sub-CA</a>
            <a class="btn btn-sm btn-ghost" href="?download=ovsubca">OV Sub-CA</a>
            <a class="btn btn-sm btn-ghost" href="?download=evsubca">EV Sub-CA</a>
            <a class="btn btn-sm btn-ghost" href="/crl/dvsubca.crl">DV CRL</a>
            <a class="btn btn-sm btn-ghost" href="/crl/ovsubca.crl">OV CRL</a>
            <a class="btn btn-sm btn-ghost" href="/crl/evsubca.crl">EV CRL</a>
            <a class="btn btn-sm btn-green" href="/instructions.pdf">Install Guide (.pdf)</a>
          </div>
          <hr style="border:0;border-top:1px solid var(--border);margin:14px 0;">
          <button type="button" onclick="switchWorkspace('issue')">Issue New Domain / CSR &rarr;</button>
          <button type="button" class="btn-amber" onclick="openExpiryTestPreset()">Test 5-Min Expiry Cert &rarr;</button>
          <button type="button" class="btn-green" onclick="switchWorkspace('certs')">Manage &amp; Revoke Certs &rarr;</button>
          <button type="button" class="btn-ghost" onclick="switchWorkspace('logs')">PGP &amp; Audit Logs &rarr;</button>
        </div>
      </div>
    </section>

    <!-- TAB 2: ISSUE & DEPLOY -->
    <section id="ws-issue" class="ws-pane <?= $active_tab === 'issue' ? 'active' : '' ?>">
    <?php if (!empty($chain_out)): ?>
      <div class="card" style="border-color:var(--green);">
        <h2>Issued Full Chain Bundle (Leaf + <?= htmlspecialchars($issued_tier) ?>SubCA + RootCA) <span class="badge badge-v">Ready<?php if ($issued_expiry_label !== ''): ?> &bull; Expires <?= htmlspecialchars($issued_expiry_label) ?><?php endif; ?></span></h2>
        <?php if (!empty($deployed_domain)): ?>
          <div class="alert ok">Auto-Deployed BIND9 + Apache HTTPS: <a href="https://<?= htmlspecialchars($deployed_domain, ENT_QUOTES) ?>/index.php" target="_blank" rel="noopener"><strong>https://<?= htmlspecialchars($deployed_domain) ?>/index.php</strong></a></div>
        <?php endif; ?>
        <textarea id="chain_box" class="out" rows="4" readonly><?= htmlspecialchars($chain_out) ?></textarea>
        <textarea id="leaf_box" style="display:none;" readonly><?= htmlspecialchars($leaf_out) ?></textarea>
        <textarea id="subca_box" style="display:none;" readonly><?= htmlspecialchars($subca_out) ?></textarea>
        <textarea id="root_box" style="display:none;" readonly><?= htmlspecialchars($rootca_crt) ?></textarea>
        <div>
          <?php if ($issued_cert_type === 'server_cert' && $issued_domain !== '' && $issued_serial !== ''): ?>
            <button type="button" class="btn-amber btn-sm" onclick="openInstallModal('<?= htmlspecialchars($issued_domain, ENT_QUOTES) ?>','<?= htmlspecialchars($issued_tier, ENT_QUOTES) ?>','<?= htmlspecialchars($issued_serial, ENT_QUOTES) ?>','<?= htmlspecialchars(pki_make_dl_token($issued_tier, $issued_serial), ENT_QUOTES) ?>','chain_box')">Install Cert &amp; Host Site (<?= htmlspecialchars($issued_domain) ?>)</button>
            <a class="btn btn-sm btn-ghost" href="https://<?= htmlspecialchars($issued_domain, ENT_QUOTES) ?>/" target="_blank" rel="noopener">Visit https://<?= htmlspecialchars($issued_domain) ?>/ &rarr;</a>
          <?php endif; ?>
          <button type="button" class="btn-green btn-sm" onclick="dlText('chain_box', '<?= htmlspecialchars($issued_cn) ?>-chain.pem')">Full Chain (.pem)</button>
          <button type="button" id="issued_dl_key_btn" class="btn-sm" style="display:none;" onclick="downloadBrowserPrivKey()">Download Private Key (.key)</button>
          <button type="button" class="btn-sm btn-ghost" onclick="dlText('leaf_box', '<?= htmlspecialchars($issued_cn) ?>.crt')">Leaf Cert (.crt)</button>
          <button type="button" class="btn-sm btn-ghost" onclick="dlText('subca_box', '<?= htmlspecialchars(strtolower($issued_tier)) ?>subca.crt')">Sub-CA (.crt)</button>
          <button type="button" class="btn-sm btn-ghost" onclick="dlText('root_box', 'rootca.crt')">Root CA (.crt)</button>
        </div>
        <script>if (wcState && wcState.privPem) { const b = document.getElementById('issued_dl_key_btn'); if (b) b.style.display = 'inline-flex'; }</script>
        <?php if (!empty($decoded_info)): ?>
          <details class="compact"><summary>Inspect Decoded X.509 Output</summary><pre><?= htmlspecialchars($decoded_info) ?></pre></details>
        <?php endif; ?>
      </div>
    <?php elseif (!empty($decoded_info)): ?>
      <details class="compact" style="margin-bottom:14px;"><summary>Inspect Decoded OpenSSL Output</summary><pre><?= htmlspecialchars($decoded_info) ?></pre></details>
    <?php endif; ?>

    <div class="grid-2">
      <div class="card">
        <h2>Step 1: Key Pair &amp; CSR Builder</h2>
        <div class="tabs">
          <button type="button" class="tab-btn active" data-btn-group="kg" onclick="switchTab('kg','pane-webcrypto',this)">Browser WebCrypto</button>
          <button type="button" class="tab-btn" data-btn-group="kg" onclick="switchTab('kg','pane-cli',this)">Local CLI</button>
          <button type="button" class="tab-btn" data-btn-group="kg" onclick="switchTab('kg','pane-server',this)">Server Workbench</button>
          <button type="button" class="tab-btn" data-btn-group="kg" onclick="switchTab('kg','pane-utils',this)">Key Utilities</button>
        </div>

        <div id="pane-webcrypto" class="tab-pane active" data-tab-group="kg">
          <p style="color:var(--muted);margin-top:0;">Generates RSA/ECDSA keys strictly inside <code>window.crypto.subtle</code> — private keys never leave your browser.</p>
          <div id="wc_status" style="display:none;"></div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
            <div>
              <label>Key Algorithm</label>
              <select id="wc_alg">
                <option value="RSA_2048">RSA 2048-bit</option>
                <option value="RSA_4096">RSA 4096-bit</option>
                <option value="EC_P256">ECC P-256 (ECDSA)</option>
              </select>
            </div>
            <div>
              <label>Common Name / Domain (CN)</label>
              <input type="text" id="wc_cn" value="app.<?= htmlspecialchars($lab_domain) ?>" oninput="syncWebCryptoSan()">
            </div>
          </div>
          <label>Subject Alternative Names (auto-synced with CN)</label>
          <input type="text" id="wc_san" value="app.<?= htmlspecialchars($lab_domain) ?>, www.app.<?= htmlspecialchars($lab_domain) ?>" oninput="wcState.sanTouched=true;">
          <div style="display:grid;grid-template-columns:2fr 1fr 1fr;gap:8px;">
            <div><label>Organization (O)</label><input type="text" id="wc_org" value="Dhrubotara Diagnostics Ltd"></div>
            <div><label>State (ST)</label><input type="text" id="wc_st" value="Dhaka"></div>
            <div><label>Country (C)</label><input type="text" id="wc_c" value="BD" maxlength="2"></div>
          </div>
          <button type="button" onclick="generateBrowserKeyAndCSR()">Generate Keypair &amp; Fill CSR</button>
          <button type="button" id="wc_dl_key_btn" class="btn-green" style="display:none;" onclick="downloadBrowserPrivKey()">Download Private Key (.key)</button>
          <details class="compact">
            <summary>View Generated Key &amp; CSR Preview</summary>
            <label>Local Private Key (Browser Only)</label>
            <textarea id="wc_priv_preview" class="out" rows="3" readonly></textarea>
            <label>Generated CSR</label>
            <textarea id="wc_csr_preview" class="out" rows="3" readonly></textarea>
          </details>
        </div>

        <div id="pane-cli" class="tab-pane" data-tab-group="kg">
          <p style="color:var(--muted);margin-top:0;">Run in terminal, then paste only <code>site.csr</code> in Step 2:</p>
          <pre>openssl req -new -newkey rsa:2048 -nodes -keyout site.key -out site.csr \
  -subj "/C=BD/ST=Dhaka/O=Dhrubotara Diagnostics Ltd/CN=www.<?= htmlspecialchars($lab_domain) ?>" \
  -addext "subjectAltName = DNS:<?= htmlspecialchars($lab_domain) ?>, DNS:*.<?= htmlspecialchars($lab_domain) ?>"</pre>
        </div>

        <div id="pane-server" class="tab-pane" data-tab-group="kg">
          <?php if (!$risk_accepted): ?>
            <div class="danger-box">
              <strong style="color:var(--red);">Security Warning:</strong> Generating keys on a server is discouraged. Use Browser WebCrypto unless testing display-only generation.
              <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>"><button type="submit" name="accept_keygen_risk" class="btn-red btn-sm">Unlock Server Workbench</button></form>
            </div>
          <?php else: ?>
            <form method="post">
              <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                <div><label>Output Mode</label><select name="out_mode"><option value="key_csr">Key + CSR</option><option value="key_only">Key Only</option><option value="key_self">Key + Self-Signed</option></select></div>
                <div><label>Algorithm</label><select name="alg"><option value="RSA2048">RSA 2048</option><option value="RSA4096">RSA 4096</option><option value="ECC">ECC P-256</option></select></div>
              </div>
              <label>Common Name (CN) &amp; SANs</label>
              <input type="text" name="cn" value="*.<?= htmlspecialchars($lab_domain) ?>" required style="margin-bottom:6px;">
              <input type="text" name="san_gen" placeholder="SANs (optional)">
              <input type="hidden" name="org" value="ACME Subscriber"><input type="hidden" name="days" value="365">
              <button type="submit" name="gen_workbench" class="btn-sm">Generate (Display Only)</button>
              <button type="submit" name="reset_keygen_risk" class="btn-sm btn-ghost">Re-Lock</button>
            </form>
          <?php endif; ?>
        </div>

        <div id="pane-utils" class="tab-pane" data-tab-group="kg">
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
            <label>Operation</label>
            <select name="util_action">
              <option value="decode_pub">Decode Public Key</option>
              <option value="derive_pub">Derive Public from Private Key</option>
              <option value="csr_from_key">Create CSR from Private Key</option>
              <option value="self_from_key">Create Self-Signed Cert from Key</option>
            </select>
            <label>Paste PEM Key</label>
            <textarea name="util_pem" rows="3" placeholder="-----BEGIN PUBLIC KEY----- or PRIVATE KEY"></textarea>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
              <div><label>CN</label><input type="text" name="util_cn" value="app.<?= htmlspecialchars($lab_domain) ?>"></div>
              <div><label>Key Passphrase</label><input type="password" name="util_pass" placeholder="Optional"></div>
            </div>
            <input type="hidden" name="util_org" value="ACME Subscriber"><input type="hidden" name="util_days" value="365">
            <button type="submit" name="run_key_util" class="btn-sm">Run Utility</button>
          </form>
          <?php if (!empty($util_out)): ?>
            <label><?= htmlspecialchars($util_label) ?></label>
            <textarea class="out" rows="4" readonly><?= htmlspecialchars($util_out) ?></textarea>
          <?php endif; ?>
        </div>

        <?php if (!empty($gen_key) || !empty($gen_pub) || !empty($gen_self)): ?>
          <details class="compact" open>
            <summary>Generated Server Workbench Artifacts</summary>
            <?php if (!empty($gen_key)): ?>
              <label>Generated Private Key</label>
              <textarea id="priv_key_box" class="out" rows="3" readonly><?= htmlspecialchars($gen_key) ?></textarea>
              <button type="button" class="btn-green btn-sm" onclick="dlText('priv_key_box', '<?= htmlspecialchars($issued_cn) ?>.key')">Download .key</button>
            <?php endif; ?>
            <?php if (!empty($gen_pub)): ?>
              <label>Derived Public Key</label>
              <textarea class="out" rows="3" readonly><?= htmlspecialchars($gen_pub) ?></textarea>
            <?php endif; ?>
            <?php if (!empty($gen_self)): ?>
              <label>Generated Self-Signed Certificate</label>
              <textarea id="self_crt_box" class="out" rows="3" readonly><?= htmlspecialchars($gen_self) ?></textarea>
              <button type="button" class="btn-green btn-sm" onclick="dlText('self_crt_box', '<?= htmlspecialchars($issued_cn) ?>-selfsigned.crt')">Download Self-Signed (.crt)</button>
            <?php endif; ?>
          </details>
        <?php endif; ?>
      </div>

      <div class="card">
        <h2>Step 2: Sign CSR &amp; Auto-Deploy</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
            <div>
              <label>Sub-CA Tier</label>
              <select name="tier">
                <option value="DV">DV Sub-CA (:8888)</option>
                <option value="OV">OV Sub-CA (:8889)</option>
                <option value="EV">EV Sub-CA (:8890)</option>
              </select>
            </div>
            <div>
              <label>EKU Profile (R4)</label>
              <select name="cert_type">
                <option value="server_cert">Server TLS (serverAuth)</option>
                <option value="client_cert">Branch mTLS (clientAuth)</option>
                <option value="doc_sign_cert">Pathologist (codeSigning)</option>
              </select>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
            <div>
              <label>Validity / Expiry Window</label>
              <select id="validity_preset" onchange="applyValidityPreset()">
                <option value="365d">365 Days (Standard 1 Year)</option>
                <option value="5m">5 Minutes (Live Expiry Test)</option>
                <option value="1m">1 Minute (Instant Expiry Test)</option>
                <option value="15m">15 Minutes (Short Test)</option>
                <option value="1h">1 Hour</option>
                <option value="1d">1 Day (Triggers &le;14d Warning)</option>
                <option value="7d">7 Days (Triggers &le;14d Warning)</option>
                <option value="custom">Custom (Minutes / Hours / Days)</option>
              </select>
            </div>
            <div><label>SANs</label><input type="text" id="submit_csr_san" name="san" placeholder="e.g., <?= htmlspecialchars($lab_domain) ?>, *.<?= htmlspecialchars($lab_domain) ?>"></div>
          </div>
          <div id="custom_validity_row" style="display:none;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px;">
            <div><label>Duration Value</label><input type="number" id="validity_val" name="validity_val" value="365" min="1" max="525600"></div>
            <div>
              <label>Unit</label>
              <select id="validity_unit" name="validity_unit">
                <option value="days" selected>Days</option>
                <option value="hours">Hours</option>
                <option value="minutes">Minutes</option>
              </select>
            </div>
          </div>
          <div style="font-size:11.5px;color:var(--muted);margin-top:4px;">Tip: Pick <strong>5 Minutes</strong> or <strong>1 Minute</strong> to test certificate expiration immediately without waiting days.</div>
          <label style="font-weight:normal;margin-top:8px;"><input type="checkbox" name="must_staple" value="1"> Include OCSP Must-Staple (<code>tlsfeature=status_request</code>)</label>
          <label>PEM Certificate Signing Request (CSR)</label>
          <textarea id="submit_csr_pem" name="csr_pem" rows="4" placeholder="Paste CSR or click 'Generate Keypair & Fill CSR'..."><?= htmlspecialchars($gen_csr) ?></textarea>
          <details class="compact">
            <summary>Dual-Approval Guard (R13) &amp; Optional Site Auto-Deploy</summary>
            <label style="font-weight:normal;"><input type="checkbox" name="urgent_override" value="1"> Urgent Override (urgent or &gt;365d needs a one-time code from a second IT officer: <code>pki-approval approve</code>)</label>
            <input type="password" name="dual_pin" placeholder="One-time approval code from 2nd officer (XXXX-XXXX-XXXX)">
            <?php if ($urole === 'admin'): ?>
              <label>Optional Unencrypted Private Key (Auto-Configures BIND9 + Apache HTTPS)</label>
              <textarea name="deploy_key" rows="3" placeholder="-----BEGIN PRIVATE KEY----- (optional)"></textarea>
            <?php endif; ?>
          </details>
          <button type="submit" name="submit_csr" class="btn-green">Sign Certificate<?= $urole === 'admin' ? ' &amp; Deploy' : '' ?></button>
        </form>
      </div>
    </div>
    </section>

    <!-- TAB 3: CERTIFICATES & REVOCATION -->
    <section id="ws-certs" class="ws-pane <?= $active_tab === 'certs' ? 'active' : '' ?>">
    <?php if (isset($_POST['renew_serial']) && !empty($chain_out) && !empty($gen_key)): ?>
      <div class="card" style="border-color:var(--green);">
        <h2>Renewed Certificate &amp; New Private Key Ready <span class="badge badge-v">Serial <?= htmlspecialchars($issued_serial) ?></span></h2>
        <p style="color:var(--muted);margin-top:0;">Renewal generated a new keypair for <code><?= htmlspecialchars($issued_cn) ?></code>. Save your new private key or click <strong>Install Cert &amp; Host Site</strong>.</p>
        <textarea id="renew_chain_box" style="display:none;" readonly><?= htmlspecialchars($chain_out) ?></textarea>
        <textarea id="renew_key_box" style="display:none;" readonly><?= htmlspecialchars($gen_key) ?></textarea>
        <div>
          <button type="button" class="btn-green btn-sm" onclick="dlText('renew_key_box', '<?= htmlspecialchars($issued_cn) ?>.key')">Download New Private Key (.key)</button>
          <button type="button" class="btn-sm" onclick="dlText('renew_chain_box', '<?= htmlspecialchars($issued_cn) ?>-chain.pem')">Download Full Chain (.pem)</button>
          <?php if ($issued_domain !== '' && $issued_serial !== ''): ?>
            <button type="button" class="btn-amber btn-sm" onclick="openInstallModal('<?= htmlspecialchars($issued_domain, ENT_QUOTES) ?>','<?= htmlspecialchars($issued_tier, ENT_QUOTES) ?>','<?= htmlspecialchars($issued_serial, ENT_QUOTES) ?>','<?= htmlspecialchars(pki_make_dl_token($issued_tier, $issued_serial), ENT_QUOTES) ?>','renew_chain_box')">Install Cert &amp; Host Site (<?= htmlspecialchars($issued_domain) ?>)</button>
          <?php endif; ?>
        </div>
        <script>
          (function(){
            const rk = document.getElementById('renew_key_box');
            if (rk && rk.value) {
              wcState.privPem = rk.value;
              wcState.cn = <?= json_encode($issued_cn) ?>;
              try { sessionStorage.setItem('pki_wc_priv', wcState.privPem); sessionStorage.setItem('pki_wc_cn', wcState.cn); } catch(_) {}
            }
          })();
        </script>
      </div>
    <?php endif; ?>
    <div class="card">
      <h2><?= $urole === 'admin' ? 'Issued Certificate Registry (All Sub-CAs)' : 'My Issued Certificates (' . htmlspecialchars($uname) . ')' ?></h2>
      <div class="filter-bar">
        <input type="text" id="cert-q" placeholder="Filter by CN, serial, owner, or domain..." oninput="filterCertTable()">
        <select id="cert-st" onchange="filterCertTable()">
          <option value="ALL">All Status</option>
          <option value="V">Valid Only</option>
          <option value="EXP">Expiring / Expired</option>
          <option value="R">Revoked Only</option>
        </select>
        <select id="cert-tr" onchange="filterCertTable()">
          <option value="ALL">All Tiers</option>
          <option value="DV">DV</option>
          <option value="OV">OV</option>
          <option value="EV">EV</option>
        </select>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>Status</th><th>Serial</th><th>Tier</th><th>Owner</th><th>Expiry (UTC)</th><th>Subject DN</th><th>Site</th><th>Actions</th></tr>
          </thead>
          <tbody id="cert-tbody">
            <?php if (empty($records)): ?>
              <tr><td colspan="8" style="color:var(--muted);">No certificates issued under your account yet.</td></tr>
            <?php else: ?>
              <?php foreach (array_reverse($records) as $r): ?>
                <tr data-status="<?= htmlspecialchars($r['status']) ?>" data-tier="<?= htmlspecialchars($r['tier']) ?>" data-exp="<?= !empty($r['is_exp_soon']) ? '1' : '0' ?>">
                  <td>
                    <?php if ($r['status'] !== 'V'): ?>
                      <span class="badge badge-r">Revoked</span>
                    <?php elseif (!empty($r['is_expired'])): ?>
                      <span class="badge badge-r">Expired</span>
                    <?php elseif (!empty($r['is_exp_soon'])): ?>
                      <span class="badge badge-amber"><?= htmlspecialchars($r['exp_rem']) ?></span>
                    <?php else: ?>
                      <span class="badge badge-v">Valid</span>
                    <?php endif; ?>
                  </td>
                  <td><code><?= htmlspecialchars($r['serial']) ?></code></td>
                  <td><?= htmlspecialchars($r['tier']) ?></td>
                  <td><?= htmlspecialchars($r['owner']) ?></td>
                  <td><?= htmlspecialchars($r['exp_human']) ?><?php if ($r['status'] === 'V' && $r['exp_rem'] !== ''): ?><div style="font-size:11px;color:var(--muted);"><?= htmlspecialchars($r['exp_rem']) ?></div><?php endif; ?></td>
                  <td style="font-size:12px;"><code><?= htmlspecialchars($r['subject']) ?></code></td>
                  <td><?php if (!empty($r['domain']) && $r['status'] === 'V'): ?><a href="https://<?= htmlspecialchars($r['domain'], ENT_QUOTES) ?>/index.php" target="_blank" rel="noopener"><?= htmlspecialchars($r['domain']) ?></a><?php elseif (!empty($r['cn_host']) && $r['status'] === 'V' && $r['cert_type'] === 'server_cert'): ?><a href="https://<?= htmlspecialchars($r['cn_host'], ENT_QUOTES) ?>/" target="_blank" rel="noopener"><?= htmlspecialchars($r['cn_host']) ?></a> <span class="badge badge-info">Client</span><?php elseif (!empty($r['domain'])): ?><span style="color:var(--red);">Disabled</span><?php else: ?><span style="color:var(--muted);">—</span><?php endif; ?></td>
                  <td style="white-space:nowrap;">
                    <?php if ($r['can_dl']): ?>
                      <a class="btn btn-sm btn-ghost" href="?dl_cert=<?= urlencode($r['serial']) ?>&tier=<?= urlencode($r['tier']) ?>&part=leaf">Leaf</a>
                      <a class="btn btn-sm btn-ghost" href="?dl_cert=<?= urlencode($r['serial']) ?>&tier=<?= urlencode($r['tier']) ?>&part=bundle">Bundle</a>
                      <?php if ($r['status'] === 'V' && !empty($r['cn_host']) && $r['cert_type'] === 'server_cert'): ?>
                        <button type="button" class="btn-sm" onclick="openInstallModal('<?= htmlspecialchars($r['cn_host'], ENT_QUOTES) ?>','<?= htmlspecialchars($r['tier'], ENT_QUOTES) ?>','<?= htmlspecialchars($r['serial'], ENT_QUOTES) ?>','<?= htmlspecialchars($r['dl_tok'], ENT_QUOTES) ?>','')">Install / Host</button>
                      <?php endif; ?>
                    <?php endif; ?>
                    <?php if ($r['status'] === 'V'): ?>
                      <form method="post" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
                        <input type="hidden" name="renew_serial" value="<?= htmlspecialchars($r['serial']) ?>">
                        <input type="hidden" name="cert_tier" value="<?= htmlspecialchars($r['tier']) ?>">
                        <button type="submit" class="btn-green btn-sm" onclick="return confirm('Renew <?= htmlspecialchars($r['tier']) ?> certificate <?= htmlspecialchars($r['serial']) ?>?');">Renew</button>
                      </form>
                      <form method="post" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
                        <input type="hidden" name="revoke_serial" value="<?= htmlspecialchars($r['serial']) ?>">
                        <input type="hidden" name="cert_tier" value="<?= htmlspecialchars($r['tier']) ?>">
                        <button type="submit" class="btn-red btn-sm" onclick="return confirm('Revoke <?= htmlspecialchars($r['tier']) ?> certificate <?= htmlspecialchars($r['serial']) ?>?');">Revoke</button>
                      </form>
                    <?php else: ?>
                      <span style="color:var(--muted);font-size:11.5px;">Revoked <?= htmlspecialchars($r['revoked']) ?></span>
                    <?php endif; ?>
                  </td>
                </tr>
              <?php endforeach; ?>
            <?php endif; ?>
          </tbody>
        </table>
      </div>
    </div>
    </section>

    <!-- TAB 4: PGP & SECURITY LOGS -->
    <section id="ws-logs" class="ws-pane <?= $active_tab === 'logs' ? 'active' : '' ?>">
    <div class="grid-2">
      <div class="card">
        <h2>PGP Web-of-Trust Mutual Certification</h2>
        <label>Server PGP Public Key (<?= htmlspecialchars($pgp_email) ?>)</label>
        <textarea id="server_pgp_box" class="out" rows="4" readonly><?= htmlspecialchars($server_pgp_pub) ?></textarea>
        <button type="button" class="btn-sm" onclick="dlText('server_pgp_box', 'server-pgp.asc')">Download Server PGP (.asc)</button>
        <form method="post" style="margin-top:10px;">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">
          <label>Paste Client PGP Public Key (.asc) to Mutually Sign</label>
          <textarea name="client_pgp_asc" rows="4" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
          <label>Server PGP Passphrase (optional)</label>
          <input type="password" name="pgp_pass_in" placeholder="Blank if passwordless demo key">
          <button type="submit" name="sign_client_pgp">Import &amp; Sign Client PGP Key</button>
        </form>
        <?php if (!empty($pgp_out)): ?>
          <label>Server-Signed Client PGP Key</label>
          <textarea id="signed_pgp_box" class="out" rows="4" readonly><?= htmlspecialchars($pgp_out) ?></textarea>
          <button type="button" class="btn-green btn-sm" onclick="dlText('signed_pgp_box', 'client-pgp-signed.asc')">Download Signed (.asc)</button>
          <pre><?= htmlspecialchars($pgp_sigs) ?></pre>
        <?php endif; ?>
      </div>

      <div class="card">
        <h2>Security Telemetry &amp; Append-Only Audit Trail</h2>
        <label>Expiry Warnings (&le; 14 Days Remaining)</label>
        <pre><?= htmlspecialchars($exp_raw ?: 'No certificates expiring within 14 days.') ?></pre>
        <label>Out-of-Policy &amp; AI-Impersonation Alerts</label>
        <pre><?= htmlspecialchars(pki_tail_lines('/var/log/pki-audit/alerts.log', 20) ?: 'No policy alerts recorded yet.') ?></pre>
        <label>Latest Append-Only Issuance Audit Log (Last 20 Lines, <code>chattr +a</code>)</label>
        <pre><?= htmlspecialchars(pki_tail_lines('/var/log/pki-audit/issuance.log', 20) ?: 'Audit log initialized.') ?></pre>
        <?php if (!empty($audit_rows)): ?>
          <label>Recent Portal Audit Trail (SQLite)</label>
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
            <tbody>
              <?php foreach ($audit_rows as $ar): ?>
                <tr><td><?= htmlspecialchars($ar['created_at']) ?></td><td><?= htmlspecialchars($ar['actor']) ?></td><td><code><?= htmlspecialchars($ar['action']) ?></code></td><td><code><?= htmlspecialchars($ar['target_serial']) ?></code></td></tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        <?php endif; ?>
      </div>
    </div>
    </section>

    <!-- INSTALL CERTIFICATE & UNIVERSAL SITE MODAL -->
    <div id="install-modal" class="pki-modal-backdrop" onclick="if(event.target===this) closeInstallModal()">
      <div class="pki-modal">
        <div class="pki-modal-head">
          <div>
            <h2>Install Certificate &amp; Host <code id="im_domain_title">domain.test</code></h2>
            <div id="im_meta" style="font-size:12px;color:var(--muted);margin-top:2px;"></div>
          </div>
          <button type="button" class="btn-ghost btn-sm" onclick="closeInstallModal()">Close &times;</button>
        </div>

        <label for="im_tpl">Choose Universal Website Template (pre-installed on Client VM)</label>
        <select id="im_tpl" onchange="updateInstallPaths()">
          <option value="modern-portal">Modern PKI Portal (index.php — Dark TLS Dashboard)</option>
          <option value="diagnostic-clinic">Diagnostic Clinic Portal (index.php — Healthcare Branch)</option>
          <option value="business-app">Business / SaaS App (index.php — Light Corporate UI)</option>
          <option value="static-html">Static HTML5 Landing (index.html — Pure HTML/CSS)</option>
        </select>

        <div class="path-grid">
          <div class="path-item"><strong>Certificate Chain Location</strong><code id="im_p_cert"></code></div>
          <div class="path-item"><strong>Private Key Location</strong><code id="im_p_key"></code></div>
          <div class="path-item"><strong>Universal Template Root</strong><code id="im_p_root"></code></div>
          <div class="path-item"><strong>Apache2 HTTPS VirtualHost</strong><code id="im_p_vhost"></code></div>
          <div class="path-item" style="grid-column:1/-1;"><strong>Client Split-DNS (dnsmasq)</strong><code id="im_p_dns"></code></div>
        </div>

        <div class="tabs">
          <button type="button" class="tab-btn active" data-btn-group="im" onclick="switchTab('im','im-pane-auto',this)">Automatic Terminal Install</button>
          <button type="button" class="tab-btn" data-btn-group="im" onclick="switchTab('im','im-pane-manual',this)">Manual Step-by-Step Guide</button>
        </div>

        <div id="im-pane-auto" class="tab-pane active" data-tab-group="im">
          <div class="alert info" style="margin-bottom:10px;">Clicking <strong>Auto-Install in Terminal</strong> asks for your approval, saves your WebCrypto private key (if still in browser memory), and opens a terminal window on your Client VM asking <code>Are you sure? [y/N]</code> before installing everything and showing all paths.</div>
          <div>
            <button type="button" class="btn-green" onclick="launchTerminalInstall()">Auto-Install in Terminal (Open Terminal)</button>
            <button type="button" onclick="downloadInstallerScript()">Download Auto-Installer (.sh)</button>
            <a id="im_open_site_link" class="btn btn-ghost" href="#" target="_blank" rel="noopener">Open Website &rarr;</a>
          </div>
        </div>

        <div id="im-pane-manual" class="tab-pane" data-tab-group="im">
          <p style="color:var(--muted);margin-top:0;">Follow these exact commands in your Client VM terminal to install manually:</p>
          <pre id="im_manual_cmds"></pre>
          <button type="button" class="btn-sm" onclick="copyManualCmds()">Copy Manual Commands</button>
        </div>
      </div>
    </div>
  <?php endif; ?>
</main>
</body>
</html>
EOF
}

write_portal_index_php
php -l /var/www/html/index.php
php -l /var/www/doctor/index.php
php -l /var/www/upload/index.php
sudo apache2ctl configtest
sudo systemctl reload apache2
ok "Apache2 HTTPS, OCSP Stapling, local-demo.test & Modernized CA Portal deployed."

# ==============================================================================
# PHASE 7: UFW Firewall (Default-Deny + Hardened SSH) & Suricata Custom Rules
# ==============================================================================
log "Phase 7: Configuring UFW Firewall (Port $SSH_PORT) and Suricata IDS with custom rules..."
sudo apt install -y ufw suricata
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow "$SSH_PORT/tcp"
sudo ufw limit "$SSH_PORT/tcp"
sudo ufw allow 53
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8888/tcp
sudo ufw allow 8889/tcp
sudo ufw allow 8890/tcp
sudo ufw allow 9000/tcp
# Restrict ICMP ping (echo-request) to the isolated Host-Only lab subnet in before.rules (ufw CLI does not accept 'proto icmp')
if [[ -f /etc/ufw/before.rules ]]; then
    sudo python3 - "$LAB_SUBNET" << 'PYEOF'
import sys, re
from pathlib import Path
subnet = sys.argv[1]
p = Path("/etc/ufw/before.rules")
txt = p.read_text()
txt_new = re.sub(
    r'^-A ufw-before-input -p icmp --icmp-type echo-request(?:\s+-s\s+\S+)? -j ACCEPT$',
    f'-A ufw-before-input -p icmp --icmp-type echo-request -s {subnet} -j ACCEPT',
    txt, count=1, flags=re.M
)
if txt_new != txt:
    p.write_text(txt_new)
PYEOF
fi
sudo ufw logging medium
sudo ufw --force enable

sudo suricata-update || true
sudo mkdir -p /etc/suricata/rules
sudo tee /etc/suricata/rules/local.rules > /dev/null << EOF
# Rule 1: SYN Flood to HTTPS port 443 (sid:1000001)
alert tcp any any -> \$HOME_NET 443 (msg:"POSSIBLE SYN FLOOD to HTTPS"; flags:S; threshold: type both, track by_src, count 20, seconds 5; sid:1000001; rev:1;)

# Rule 2: SSH Brute-Force / Scan on hardened port $SSH_PORT (sid:1000002)
alert tcp any any -> \$HOME_NET $SSH_PORT (msg:"POSSIBLE SSH BRUTE FORCE / SCAN ON PORT $SSH_PORT"; threshold: type threshold, track by_src, count 5, seconds 60; sid:1000002; rev:1;)

# Rule 3: ICMP Flood (sid:1000003)
alert icmp any any -> \$HOME_NET any (msg:"POSSIBLE ICMP FLOOD"; threshold: type both, track by_src, count 30, seconds 10; sid:1000003; rev:1;)
EOF

# Bind Suricata to Host-Only interface, set HOME_NET, and include local.rules
sudo python3 - "$SERVER_IP" "${HO_DEV:-eth1}" << 'PYEOF'
import sys, re
from pathlib import Path

server_ip, ho_dev = sys.argv[1], sys.argv[2]
p = Path("/etc/suricata/suricata.yaml")
if p.exists():
    txt = p.read_text()
    txt = re.sub(r'(^\s*HOME_NET:\s*).*$', rf'\1"[{server_ip}/32]"', txt, count=1, flags=re.M)
    if "local.rules" not in txt:
        txt = re.sub(r'(rule-files:\s*\n)', rf'\1  - /etc/suricata/rules/local.rules\n', txt, count=1)
    # Point first af-packet interface to Host-Only NIC if present
    txt = re.sub(r'(af-packet:\s*\n\s*-\s*interface:\s*)\S+', rf'\1{ho_dev}', txt, count=1)
    p.write_text(txt)
PYEOF
sudo suricata -T -c /etc/suricata/suricata.yaml || warn "Suricata config test returned a warning; inspect /etc/suricata/suricata.yaml."
sudo systemctl enable --now suricata || true
sudo systemctl restart suricata || true
ok "UFW Firewall (SSH on $SSH_PORT, port 22 blocked) and Suricata IDS custom rules active."

# ==============================================================================
# CORE EXTENSION: step-ca ACME Server & 5-Minute Short-Lived Certificates
# ==============================================================================
log "Core ACME: Installing step-cli & step-ca from GitHub Releases..."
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
        certutil -A -n "Dhrubotara Lab Root CA" -t "CT,C,C" -i "$HOME/pki/rootca/certs/rootca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "CyberSec ACME CA" -t "CT,C,C" -i "$HOME/.step/certs/root_ca.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
    fi
done
ok "step-ca ACME configured & Root CAs trusted in OS + LibreWolf/Firefox!"

# ==============================================================================
# CORE PKI: CRL, Live OCSP Responders (DV/OV/EV), RSA vs ECC & PGP Mutual Cert
# ==============================================================================
log "Core PKI: Setting up CRLs, OCSP Responders, ECC/RSA keys & PGP..."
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
sudo /usr/local/bin/rebuild_combined_crl.sh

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
ok "Core PKI (CRLs, RSA/ECC keys, PGP export & portal keyring) complete."

# ==============================================================================
# BONUS (RED TEAM vs BLUE TEAM AUTO-DEFENSE) & PERSISTENT SYSTEMD SERVICES
# ==============================================================================
log "Bonus (Red/Blue Auto-Defense) & Persistence: Creating auto_defense.sh & systemd services..."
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

sudo tee /etc/systemd/system/dhrubotara-expiry.service > /dev/null << 'EOF'
[Unit]
Description=Dhrubotara PKI Certificate Expiry Warning Scanner

[Service]
Type=oneshot
ExecStart=/usr/local/bin/check_cert_expiry.sh
EOF

sudo tee /etc/systemd/system/dhrubotara-expiry.timer > /dev/null << 'EOF'
[Unit]
Description=Run Dhrubotara PKI Expiry Scanner Daily

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now step-ca.service cse487-ocsp.service cse487-ocsp-ov.service cse487-ocsp-ev.service cse487-defense.service dhrubotara-expiry.timer
sudo /usr/local/bin/check_cert_expiry.sh || true
sudo /usr/local/bin/pki_audit_log.sh "SETUP_COMPLETE" "domain=$DOMAIN server_ip=$SERVER_IP ssh_port=$SSH_PORT offline_rootca=locked"
sleep 2
sudo systemctl restart apache2
ok "All services (apache2, named, ssh:$SSH_PORT, ufw, suricata, step-ca, ocsp 8888-8890, defense, expiry-timer) running!"

echo ""
echo -e "${GREEN}=================================================================${NC}"
echo -e "${GREEN}   ALL CORE REQUIREMENTS + BONUS CONTROLS DEPLOYED (v9)!          ${NC}"
echo -e "${GREEN}=================================================================${NC}"
echo -e "  Lab Landing Page:  ${CYAN}https://$DOMAIN/home.html${NC}"
echo -e "  CA Admin Portal:   ${CYAN}https://$DOMAIN/index.php${NC}"
echo -e "  Patient Portal:    ${CYAN}https://portal.$DOMAIN/${NC}"
echo -e "  Doctor Verifier:   ${CYAN}https://doctor.$DOMAIN/${NC}"
echo -e "  Branch Upload mTLS:${CYAN}https://upload.$DOMAIN/${NC}"
echo -e "  Revoke-Demo Site:  ${CYAN}https://revoke-demo.$DOMAIN/${NC}"
echo -e "  Pre-Revoked Demo:  ${CYAN}https://local-demo.test${NC}"
echo -e "  Admin Credentials: ${GREEN}$PORTAL_ADMIN_USER / (sudo cat /root/dhrubotara-lab-secrets.txt)${NC}"
echo -e "  Hardened SSH Port: ${GREEN}$SSH_PORT${NC} (Port 22 disabled; PermitRootLogin no)"
echo ""
ss -tulpn | grep -E ":(53|80|443|$SSH_PORT|8888|8889|8890|9000)\b" || true
echo ""
__FRESH_SCRIPT__

cat > "$TMP_DIR/upgrade.sh" <<'__UPGRADE_SCRIPT__'
#!/usr/bin/env bash
# Non-destructive Server UI & Security Control Upgrader (preserves CA keys, certs & database)
set -euo pipefail

if [[ "$EUID" -eq 0 ]]; then
  echo "Run as your normal sudo user, not directly as root." >&2
  exit 1
fi
if [[ ! -f /var/www/html/index.php || ! -d "$HOME/pki" ]]; then
  echo "Could not find /var/www/html/index.php or $HOME/pki. Run Fresh installation instead." >&2
  exit 1
fi
sudo -v

# Extract existing config from /var/www/html/index.php
DOMAIN=$(sed -n 's/^\$lab_domain *= *"\([^"]*\)".*/\1/p' /var/www/html/index.php | head -n1)
SERVER_IP=$(sed -n 's/^\$server_ip *= *"\([^"]*\)".*/\1/p' /var/www/html/index.php | head -n1)
PGP_EMAIL=$(sed -n 's/^\$pgp_email *= *"\([^"]*\)".*/\1/p' /var/www/html/index.php | head -n1)
DOMAIN="${DOMAIN:-dhrubotara.test}"
HOSTONLY_IP=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)
SERVER_IP="${SERVER_IP:-${HOSTONLY_IP:-$(hostname -I | awk '{print $1}')}}"
PGP_EMAIL="${PGP_EMAIL:-admin@$DOMAIN}"

BACKUP="/var/www/html/index.php.backup-$(date +%Y%m%d-%H%M%S)"
sudo cp -a /var/www/html/index.php "$BACKUP"
echo "Backed up portal to $BACKUP"

# Extract existing header lines (lines 1-49) up to $tiers array end, keeping existing admin seed
ADMIN_U_B64=$(sed -n 's/.*base64_decode("\([^"]*\)").*/\1/p' /var/www/html/index.php | sed -n '1p')
ADMIN_P_B64=$(sed -n 's/.*base64_decode("\([^"]*\)").*/\1/p' /var/www/html/index.php | sed -n '2p')
ADMIN_U_B64="${ADMIN_U_B64:-$(printf 'admin' | base64 -w0)}"
ADMIN_P_B64="${ADMIN_P_B64:-$(printf 'admin123' | base64 -w0)}"

# Pull the latest static UI, helper scripts, and portal PHP code from fresh.sh definitions
# Write portal-theme.css, static portals, doctor/index.php, upload/index.php, and new index.php
sudo apt install -y php-mbstring sqlite3 2>/dev/null || true
sudo usermod -s /usr/sbin/nologin www-data 2>/dev/null || true

# Reuse the functions embedded in fresh.sh by sourcing only up to helper installation?
# Cleaner: extract exact CSS + PHP blocks directly via python from fresh.sh in TMP_DIR.
FRESH_PATH="$(dirname "$0")/fresh.sh"
sudo python3 - "$FRESH_PATH" "$HOME" "$DOMAIN" "$SERVER_IP" "$PGP_EMAIL" "$ADMIN_U_B64" "$ADMIN_P_B64" << 'PYEOF'
import sys, re
from pathlib import Path

fresh = Path(sys.argv[1]).read_text()
home, domain, server_ip, pgp_email, u_b64, p_b64 = sys.argv[2:8]

def extract_heredoc(marker_start, marker_end="EOF"):
    m = re.search(re.escape(marker_start) + r".*?\n(.*?)\n" + marker_end + r"\n", fresh, re.S)
    return m.group(1) if m else None

# 1. CSS
css = extract_heredoc("sudo tee /var/www/html/portal-theme.css > /dev/null << 'EOF'")
if css:
    Path("/var/www/html/portal-theme.css").write_text(css + "\n")

# 2. Static pages via bash block
m_func = re.search(r'install_portal_static_pages\(\) \{\nlocal DOM="\$1"\n(.*?)\n\}\n\ninstall_portal_static_pages', fresh, re.S)
if m_func:
    import subprocess
    script = f'DOM="{domain}"\n' + m_func.group(1)
    subprocess.run(["bash", "-c", script], check=True)

# 3. Doctor & Upload PHP
doc = extract_heredoc("sudo tee /var/www/doctor/index.php > /dev/null << EOF")
if doc:
    doc = doc.replace(r"\$", "$").replace("$DOMAIN", domain).replace("$DOM", domain)
    Path("/var/www/doctor/index.php").write_text(doc + "\n")

upl = extract_heredoc("sudo tee /var/www/upload/index.php > /dev/null << EOF")
if upl:
    upl = upl.replace(r"\$", "$").replace("$DOMAIN", domain)
    Path("/var/www/upload/index.php").write_text(upl + "\n")

# 4. Main index.php
head = extract_heredoc("sudo tee /var/www/html/index.php > /dev/null << EOF")
body = extract_heredoc("sudo tee -a /var/www/html/index.php > /dev/null << 'EOF'")
if head and body:
    head = head.replace(r"\$", "$")
    head = (head.replace("$HOME", home)
                .replace("$SERVER_IP", server_ip)
                .replace("$DOMAIN", domain)
                .replace("$PGP_EMAIL", pgp_email)
                .replace("$ADMIN_U_B64", u_b64)
                .replace("$ADMIN_P_B64", p_b64))
    Path("/var/www/html/index.php").write_text(head + "\n" + body + "\n")

# 5. Minute-aware Expiry Scanner
exp_sh = extract_heredoc("sudo tee /usr/local/bin/check_cert_expiry.sh > /dev/null << EOF")
if exp_sh:
    exp_sh = exp_sh.replace(r"\$", "$").replace("$HOME", home)
    Path("/usr/local/bin/check_cert_expiry.sh").write_text(exp_sh + "\n")
    Path("/usr/local/bin/check_cert_expiry.sh").chmod(0o755)
PYEOF

sudo tee /usr/local/bin/rebuild_combined_crl.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat /var/www/html/crl/rootca.crl /var/www/html/crl/dvsubca.crl /var/www/html/crl/ovsubca.crl /var/www/html/crl/evsubca.crl \
  > /etc/ssl/certs/dhrubotara-all-crls.pem 2>/dev/null || true
chmod 644 /etc/ssl/certs/dhrubotara-all-crls.pem 2>/dev/null || true
EOF
sudo chmod 755 /usr/local/bin/rebuild_combined_crl.sh
sudo /usr/local/bin/rebuild_combined_crl.sh

if [[ -f "/etc/apache2/sites-available/upload.${DOMAIN}-ssl.conf" ]]; then
    sudo sed -i 's|SSLCARevocationFile .*|SSLCARevocationFile /etc/ssl/certs/dhrubotara-all-crls.pem|' "/etc/apache2/sites-available/upload.${DOMAIN}-ssl.conf"
fi

sudo tee /usr/local/bin/reload_ocsp.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
TIER="${1:-all}"
case "${TIER,,}" in
    dv)  systemctl restart cse487-ocsp.service 2>/dev/null || true ;;
    ov)  systemctl restart cse487-ocsp-ov.service 2>/dev/null || true ;;
    ev)  systemctl restart cse487-ocsp-ev.service 2>/dev/null || true ;;
    all) systemctl restart cse487-ocsp.service cse487-ocsp-ov.service cse487-ocsp-ev.service 2>/dev/null || true ;;
esac
EOF
sudo chmod 755 /usr/local/bin/reload_ocsp.sh
sudo /usr/local/bin/reload_ocsp.sh all || true

sudo tee /etc/sudoers.d/dhrubotara-pki > /dev/null << 'SUDOERS'
www-data ALL=(root) NOPASSWD: /usr/local/bin/revoke_and_disable_https.sh, /usr/local/bin/pki_audit_log.sh, /usr/local/bin/check_cert_expiry.sh, /usr/local/sbin/pki_deploy_site.sh, /usr/local/bin/rebuild_combined_crl.sh, /usr/local/bin/reload_ocsp.sh, /usr/local/bin/pki-approval
SUDOERS
sudo chmod 440 /etc/sudoers.d/dhrubotara-pki
sudo visudo -cf /etc/sudoers.d/dhrubotara-pki
sudo php -l /var/www/html/index.php
sudo php -l /var/www/doctor/index.php
sudo php -l /var/www/upload/index.php
sudo apache2ctl configtest
sudo systemctl reload apache2 named
echo "Upgrade complete. Existing CA keys, certificates, and SQLite database preserved."
__UPGRADE_SCRIPT__

chmod 700 "$TMP_DIR/fresh.sh" "$TMP_DIR/upgrade.sh"
if [[ "$MODE" == "upgrade" ]]; then
  bash "$TMP_DIR/upgrade.sh" "$@"
else
  bash "$TMP_DIR/fresh.sh" "$@"
fi
