#!/usr/bin/env bash
# ==============================================================================
# CSE487 Client VM Automated Setup & Viva Verification Script (v8)
# Target OS: Peppermint OS, Debian 12/13, Lubuntu, Xubuntu, Mint XFCE, Q4OS,
#            Bodhi, MX (systemd), Ubuntu 22.04/24.04/26.04, Kali
# Guaranteed Internet + PKI Lab Split-DNS:
#   - Keeps NAT Adapter (Adapter 1) default route & upstream DNS untouched
#   - Dynamically detects Host-Only Adapter (Adapter 2) and assigns Client IP
#     with never-default=yes (fixes cloned VM IP conflicts)
#   - Uses local split-DNS (dnsmasq) with dynamic reverse zone & NAT DNS
#   - Supports hardened non-standard Server SSH port (default: 3000)
#   - Installs client PKI tools + Nmap + hping3 + expanded 12-option viva_demo.sh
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
    err "Please run this script as your normal sudo user (e.g., $USER), NOT directly as root."
fi

if ! command -v apt &>/dev/null; then
    err "This script requires a Debian/Peppermint/Ubuntu-based system with 'apt'."
fi

echo -e "${CYAN}=================================================================${NC}"
echo -e "${CYAN}   CSE487 Client VM Setup v8 (Always-On Internet + PKI Client)   ${NC}"
echo -e "${CYAN}=================================================================${NC}"
sudo -v

while true; do sudo -n true; sleep 60; kill -0 "$$" || exit; done </dev/null >/dev/null 2>&1 &
SUDO_KEEPALIVE_PID=$!
trap 'kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true' EXIT

# ==============================================================================
# DYNAMIC DETECTION & INTERACTIVE PROMPTS
# ==============================================================================
NAT_DEV=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)
HO_DEV=$(ip -o link show | awk -F': ' '{print $2}' | grep -E '^(en|eth)' | grep -v "^${NAT_DEV}$" | head -n 1 || true)
DETECTED_HO_IP=""
if [[ -n "$HO_DEV" ]]; then
    DETECTED_HO_IP=$(ip -4 -o addr show dev "$HO_DEV" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
fi

echo ""
read -rp "1. Enter Server primary domain name [default: dhrubotara.test]: " INPUT_DOMAIN
export DOMAIN="${INPUT_DOMAIN:-dhrubotara.test}"

read -rp "2. Enter Server VM Host-Only IP [default: 192.168.56.3]: " INPUT_SERVER_IP
export SERVER_IP="${INPUT_SERVER_IP:-192.168.56.3}"

IFS='.' read -r SO1 SO2 SO3 SO4 <<< "$SERVER_IP"
if [[ -n "$DETECTED_HO_IP" && "$DETECTED_HO_IP" != "$SERVER_IP" ]]; then
    SUGGEST_CLIENT_IP="$DETECTED_HO_IP"
elif [[ "$SO4" == "105" ]]; then
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.106"
elif [[ "$SO4" == "4" ]]; then
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.5"
else
    SUGGEST_CLIENT_IP="${SO1}.${SO2}.${SO3}.4"
fi

read -rp "3. Enter Client VM Host-Only IP [default: ${SUGGEST_CLIENT_IP}]: " INPUT_CLIENT_IP
export CLIENT_IP="${INPUT_CLIENT_IP:-${SUGGEST_CLIENT_IP}}"

if [[ "$CLIENT_IP" == "$SERVER_IP" ]]; then
    err "Client IP ($CLIENT_IP) cannot be the same as Server IP ($SERVER_IP)!"
fi

echo ""
read -rp "4. Server SSH Port (hardened port configured on Server) [default: 3000]: " INPUT_SSH_PORT
export SSH_PORT="${INPUT_SSH_PORT:-3000}"

read -rp "5. Set up passwordless SSH login to Server ($USER@$SERVER_IP:$SSH_PORT)? (y/N) [default: N]: " SETUP_SSH
SETUP_SSH="${SETUP_SSH:-N}"
SERVER_USER="$USER"
if [[ "$SETUP_SSH" =~ ^[Yy]$ ]]; then
    read -rp "   Enter username on Server VM [default: $USER]: " INPUT_SUSER
    SERVER_USER="${INPUT_SUSER:-$USER}"
fi

echo ""
echo "6. Client PGP Key Details (for Mutual Certification):"
read -rp "   Client PGP Real Name [default: Dhrubotara Branch Client]: " PGP_NAME
PGP_NAME="${PGP_NAME:-Dhrubotara Branch Client}"
read -rp "   Client PGP Email Address [default: client@$DOMAIN]: " PGP_EMAIL
PGP_EMAIL="${PGP_EMAIL:-client@$DOMAIN}"

echo ""
read -rp "7. Run automated Bonus demos now (ACME 5-min cert, OCSP, ECC/RSA)? (Y/n) [default: Y]: " RUN_DEMOS
RUN_DEMOS="${RUN_DEMOS:-Y}"

echo ""
ok "Locked Config: DOMAIN=$DOMAIN | SERVER_IP=$SERVER_IP | CLIENT_IP=$CLIENT_IP | SSH_PORT=$SSH_PORT | USER=$USER"

# ==============================================================================
# PHASE 0: Shut Down & Disable Leftover Server Services (Pure Client Mode)
# ==============================================================================
log "Phase 0: Stopping and disabling any leftover Server daemons on this Client VM..."
SERVER_SERVICES=(
    apache2
    named
    bind9
    step-ca
    suricata
    snort
    cse487-ocsp
    cse487-ocsp-ov
    cse487-ocsp-ev
    cse487-defense
    dhrubotara-expiry.timer
    dhrubotara-expiry.service
    cse487-client-revocation.service
    nginx
)

for SVC in "${SERVER_SERVICES[@]}"; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^${SVC}"; then
        sudo systemctl stop "$SVC" 2>/dev/null || true
        sudo systemctl disable "$SVC" 2>/dev/null || true
        echo "  -> Stopped & disabled $SVC"
    fi
done

sudo pkill -f "openssl ocsp" 2>/dev/null || true
sudo pkill -f "auto_defense.sh" 2>/dev/null || true

if [[ -d /etc/apache2/sites-enabled ]]; then
    for SITE_CONF in /etc/apache2/sites-enabled/*.conf; do
        [[ -e "$SITE_CONF" ]] && sudo a2dissite "$(basename "$SITE_CONF")" >/dev/null 2>&1 || true
    done
fi

if command -v ufw &>/dev/null; then
    sudo ufw --force disable 2>/dev/null || true
    echo "  -> Disabled Server UFW rules on Client VM"
fi
ok "Phase 0 complete: Pure Client mode active."

# ==============================================================================
# PHASE 1: Hostname & Dual-Adapter Networking (Always-On NAT + Host-Only Lab)
# ==============================================================================
log "Phase 1: Setting hostname to 'client' and isolating NAT Internet vs Host-Only Lab..."
sudo hostnamectl set-hostname client
if ! grep -q "127.0.1.1.*client" /etc/hosts; then
    sudo sed -i 's/127\.0\.1\.1.*/127.0.1.1 client/' /etc/hosts
    grep -q "127.0.1.1.*client" /etc/hosts || echo "127.0.1.1 client" | sudo tee -a /etc/hosts > /dev/null
fi

echo "  -> Detected NAT (Internet) interface:   ${NAT_DEV:-none}"
echo "  -> Detected Host-Only (Lab) interface:  ${HO_DEV:-none}"

# Capture current upstream NAT DNS before modifying /etc/resolv.conf
UPSTREAM_DNS_LIST=()
if command -v resolvectl &>/dev/null && [[ -n "$NAT_DEV" ]]; then
    while read -r ip; do
        [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && UPSTREAM_DNS_LIST+=("$ip")
    done < <(resolvectl dns "$NAT_DEV" 2>/dev/null | tr ' ' '\n' || true)
fi
if [[ ${#UPSTREAM_DNS_LIST[@]} -eq 0 ]]; then
    while read -r ip; do
        [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$ip" != "127.0.0.1" && "$ip" != "127.0.0.53" ]] && UPSTREAM_DNS_LIST+=("$ip")
    done < <(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null || true)
fi
[[ ${#UPSTREAM_DNS_LIST[@]} -eq 0 ]] && UPSTREAM_DNS_LIST=("10.0.2.3")

if command -v nmcli &>/dev/null; then
    if [[ -n "$NAT_DEV" ]]; then
        NAT_CONN=$(nmcli -t -f NAME,DEVICE connection show --active | awk -F: -v d="$NAT_DEV" '$2==d {print $1; exit}')
        if [[ -n "$NAT_CONN" ]]; then
            sudo nmcli connection modify "$NAT_CONN" ipv4.method auto 2>/dev/null || true
            sudo nmcli connection modify "$NAT_CONN" ipv4.ignore-auto-dns no 2>/dev/null || true
            sudo nmcli connection modify "$NAT_CONN" ipv4.dns "" 2>/dev/null || true
            sudo nmcli connection modify "$NAT_CONN" ipv4.never-default no 2>/dev/null || true
            sudo nmcli connection up "$NAT_CONN" >/dev/null 2>&1 || true
            echo "  -> NAT connection '$NAT_CONN' ($NAT_DEV) locked for Internet access."
        fi
    fi

    if [[ -n "$HO_DEV" ]]; then
        HO_CONN=$(nmcli -t -f NAME,DEVICE connection show | awk -F: -v d="$HO_DEV" '$2==d {print $1; exit}')
        if [[ -z "$HO_CONN" ]]; then
            HO_CONN="HostOnly-Lab"
            sudo nmcli connection add type ethernet ifname "$HO_DEV" con-name "$HO_CONN" >/dev/null 2>&1 || true
        fi
        sudo nmcli connection modify "$HO_CONN" ipv4.addresses "${CLIENT_IP}/24"
        sudo nmcli connection modify "$HO_CONN" ipv4.method manual
        sudo nmcli connection modify "$HO_CONN" ipv4.gateway ""
        sudo nmcli connection modify "$HO_CONN" ipv4.never-default yes
        sudo nmcli connection modify "$HO_CONN" ipv4.ignore-auto-dns yes
        sudo nmcli connection modify "$HO_CONN" ipv4.dns ""
        sudo nmcli connection up "$HO_CONN" >/dev/null 2>&1 || true
        echo "  -> Host-Only connection '$HO_CONN' ($HO_DEV) assigned static IP ${CLIENT_IP}/24 (no default gateway)."
    else
        warn "Second network adapter (Host-Only) not found! Enable Adapter 2 (Host-Only) in VirtualBox settings."
    fi
fi

# Set clean Internet DNS immediately so 'apt update' never stalls or fails
sudo chattr -i /etc/resolv.conf 2>/dev/null || true
sudo rm -f /etc/resolv.conf
{
    for dns_ip in "${UPSTREAM_DNS_LIST[@]}"; do echo "nameserver $dns_ip"; done
    echo "nameserver 8.8.8.8"
    echo "nameserver 1.1.1.1"
} | sudo tee /etc/resolv.conf > /dev/null

if ping -c 2 -W 3 google.com &>/dev/null; then
    ok "Internet connectivity & DNS verified (google.com reachable)!"
else
    warn "google.com did not respond yet; check VirtualBox Adapter 1 (NAT) cable connected."
fi

if [[ "$SETUP_SSH" =~ ^[Yy]$ ]]; then
    mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
    [[ ! -f "$HOME/.ssh/id_ed25519" ]] && ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
    # Record convenient SSH client config for non-standard port
    if ! grep -q "Host ${SERVER_IP}" "$HOME/.ssh/config" 2>/dev/null; then
        cat << EOF >> "$HOME/.ssh/config"
Host ${SERVER_IP} server
    HostName ${SERVER_IP}
    User ${SERVER_USER}
    Port ${SSH_PORT}
EOF
        chmod 600 "$HOME/.ssh/config"
    fi
    ssh-copy-id -p "$SSH_PORT" "${SERVER_USER}@${SERVER_IP}" || warn "Could not copy SSH key automatically; run 'ssh-copy-id -p $SSH_PORT ${SERVER_USER}@${SERVER_IP}' later."
fi
ok "Phase 1 complete."

# ==============================================================================
# PHASE 2: Install Client Tools + Local Split-DNS (dnsmasq)
# ==============================================================================
log "Phase 2: Installing client tools & local split-DNS (dnsmasq)..."
sudo apt update
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
DEBIAN_FRONTEND=noninteractive sudo apt install -y \
    curl wget dnsutils netcat-openbsd apache2-utils libnss3-tools gnupg openssl wireshark dnsmasq \
    apache2 libapache2-mod-php php
# Stop apache2 right after apt postinst so port 80 remains free for step-cli ACME --standalone; Phase 5 starts it on 127.0.0.1:443 only
sudo systemctl stop apache2 2>/dev/null || true
# Install Nmap & hping3 (used for firewall & IDS verification tests)
DEBIAN_FRONTEND=noninteractive sudo apt install -y nmap hping3 2>/dev/null || warn "nmap or hping3 unavailable in apt repo; skipping optional packet tools."
sudo usermod -aG wireshark "$USER" 2>/dev/null || warn "Could not add $USER to wireshark group (capture as root or run dpkg-reconfigure wireshark-common later)."

REV_ZONE="${SO3}.${SO2}.${SO1}.in-addr.arpa"

sudo mkdir -p /etc/dnsmasq.d
{
cat << EOF
listen-address=127.0.0.1
bind-interfaces
no-resolv
# Lab PKI domains -> Server VM BIND9
server=/${DOMAIN}/${SERVER_IP}
server=/local-demo.test/${SERVER_IP}
server=/${REV_ZONE}/${SERVER_IP}
# Everything else (Internet) -> NAT & Public DNS
EOF
for dns_ip in "${UPSTREAM_DNS_LIST[@]}"; do
    echo "server=${dns_ip}"
done
echo "server=8.8.8.8"
echo "server=1.1.1.1"
} | sudo tee /etc/dnsmasq.d/cse487-split-dns.conf > /dev/null

sudo systemctl enable dnsmasq
sudo systemctl restart dnsmasq

sudo mkdir -p /etc/NetworkManager/conf.d
cat << EOF | sudo tee /etc/NetworkManager/conf.d/99-cse487-dns.conf > /dev/null
[main]
dns=none
EOF
sudo systemctl reload NetworkManager 2>/dev/null || true

sudo rm -f /etc/resolv.conf
cat << EOF | sudo tee /etc/resolv.conf > /dev/null
search ${DOMAIN}
nameserver 127.0.0.1
nameserver 8.8.8.8
EOF

sudo apt clean
ok "Phase 2 complete: Split-DNS active (Internet + ${DOMAIN} both resolve simultaneously)."

# ==============================================================================
# PHASE 3: Trust RootCA, Deploy Browser Policies/CRL & Verify TLS + Stapling
# ==============================================================================
log "Phase 3: Downloading CAs & CRL, configuring OS/browser trust & policies.json..."
mkdir -p "$HOME/client-certs"

if ! ping -c 2 -W 2 "$SERVER_IP" &>/dev/null; then
    err "Cannot reach Server VM at $SERVER_IP. Ensure Server VM has $SERVER_IP active on Host-Only adapter."
fi

curl -fsSL "http://${SERVER_IP}/RootCA.pem" -o "$HOME/client-certs/RootCA.pem"
openssl x509 -in "$HOME/client-certs/RootCA.pem" -noout >/dev/null

CHAIN_FILE="$HOME/client-certs/server-tls-chain.pem"
ROOT_FILE="$HOME/client-certs/ACME-Bangladesh-RootCA.crt"
rm -f "$CHAIN_FILE" "$ROOT_FILE" /tmp/client-chain-cert-*.pem

openssl s_client -connect "${SERVER_IP}:443" -servername "www.${DOMAIN}" -showcerts </dev/null 2>/dev/null |
awk '
  /-----BEGIN CERTIFICATE-----/ { n++; in_cert=1 }
  in_cert { print > ("/tmp/client-chain-cert-" n ".pem") }
  /-----END CERTIFICATE-----/ { close("/tmp/client-chain-cert-" n ".pem"); in_cert=0 }
'

LAST_CERT="$(find /tmp -maxdepth 1 -name 'client-chain-cert-*.pem' -printf '%f\n' | sort -V | tail -n 1)"
if [[ -z "$LAST_CERT" ]]; then
    err "Could not obtain the server TLS certificate chain from ${SERVER_IP}:443. Is Apache running on the Server VM?"
fi
cp "/tmp/$LAST_CERT" "$ROOT_FILE"
rm -f /tmp/client-chain-cert-*.pem
openssl x509 -in "$ROOT_FILE" -noout >/dev/null || err "Extracted server root is not a valid X.509 certificate."

ROOT_SUBJ="$(openssl x509 -in "$ROOT_FILE" -noout -subject | sed 's/^subject=//')"
ROOT_ISSR="$(openssl x509 -in "$ROOT_FILE" -noout -issuer  | sed 's/^issuer=//')"
if [[ "$ROOT_SUBJ" != "$ROOT_ISSR" ]]; then
    err "Extracted 'root' is not self-signed (subject=$ROOT_SUBJ, issuer=$ROOT_ISSR). The server chain is incomplete or misconfigured."
fi
echo "  -> Trusting live server root: $ROOT_SUBJ"
openssl x509 -in "$ROOT_FILE" -noout -fingerprint -sha256

curl -fsSL "http://${SERVER_IP}/index.php?download=dvsubca" -o "$HOME/client-certs/dvsubca.crt"
curl -fsSL "http://${SERVER_IP}/index.php?download=ovsubca" -o "$HOME/client-certs/ovsubca.crt" 2>/dev/null || true
curl -fsSL "http://${SERVER_IP}/index.php?download=evsubca" -o "$HOME/client-certs/evsubca.crt" 2>/dev/null || true
curl -fsSL "http://${SERVER_IP}/crl/dvsubca.crl" -o "$HOME/client-certs/revoked_list.crl"

sudo install -m 644 "$HOME/client-certs/RootCA.pem" /usr/local/share/ca-certificates/ProjectRootCA.crt
sudo install -m 644 "$ROOT_FILE" /usr/local/share/ca-certificates/ACME-Bangladesh-RootCA.crt

if curl -fsSL "http://${SERVER_IP}/ACMERootCA.pem" -o "$HOME/client-certs/ACMERootCA.pem" 2>/dev/null &&
   openssl x509 -in "$HOME/client-certs/ACMERootCA.pem" -noout >/dev/null 2>&1; then
    sudo install -m 644 "$HOME/client-certs/ACMERootCA.pem" /usr/local/share/ca-certificates/ACMERootCA.crt
else
    warn "ACMERootCA.pem unavailable/invalid; keeping any existing step-ca trust unchanged."
    rm -f "$HOME/client-certs/ACMERootCA.pem"
fi
sudo update-ca-certificates

if ! openssl s_client -connect "${SERVER_IP}:443" -servername "www.${DOMAIN}" \
        -CAfile /etc/ssl/certs/ca-certificates.crt -verify_return_error </dev/null >/dev/null 2>&1; then
    err "Trust anchor installed but live TLS chain still fails verification."
fi
ok "Live TLS chain validates against installed trust anchor."

POLICY_JSON=$(cat << 'PEOF'
{
  "policies": {
    "Certificates": {
      "Install": [
        "/usr/local/share/ca-certificates/ProjectRootCA.crt",
        "/usr/local/share/ca-certificates/ACME-Bangladesh-RootCA.crt"
      ]
    },
    "Preferences": {
      "security.OCSP.enabled": 1,
      "security.OCSP.require": false
    }
  }
}
PEOF
)

for PDIR in /etc/firefox/policies /etc/librewolf/policies; do
    sudo mkdir -p "$PDIR"
    printf '%s\n' "$POLICY_JSON" | sudo tee "$PDIR/policies.json" > /dev/null
done
for BDIR in /usr/lib/firefox /usr/lib/firefox-esr /usr/share/librewolf; do
    if [[ -d "$BDIR" ]]; then
        sudo mkdir -p "$BDIR/distribution"
        printf '%s\n' "$POLICY_JSON" | sudo tee "$BDIR/distribution/policies.json" > /dev/null
    fi
done

if ! compgen -G "$HOME/.mozilla/firefox/*.default*" >/dev/null 2>&1; then
    for FF_BIN in firefox-esr firefox; do
        if command -v "$FF_BIN" &>/dev/null; then
            timeout 4 "$FF_BIN" --headless >/dev/null 2>&1 || true
            break
        fi
    done
fi
if ! compgen -G "$HOME/.librewolf/*.default*" >/dev/null 2>&1 && command -v librewolf &>/dev/null; then
    timeout 4 librewolf --headless >/dev/null 2>&1 || true
fi

for PROF_DIR in "$HOME"/.mozilla/firefox/*.default* "$HOME"/.librewolf/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -D -n "ACME Project RootCA" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "ACME Project RootCA" -t "CT,C,C" -i "$HOME/client-certs/RootCA.pem" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -D -n "ACME Bangladesh TLS RootCA" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "ACME Bangladesh TLS RootCA" -t "CT,C,C" -i "$HOME/client-certs/ACME-Bangladesh-RootCA.crt" -d "sql:$PROF_DIR" 2>/dev/null || true
        if [[ -s "$HOME/client-certs/ACMERootCA.pem" ]]; then
            certutil -D -n "CyberSec ACME RootCA" -d "sql:$PROF_DIR" 2>/dev/null || true
            certutil -A -n "CyberSec ACME RootCA" -t "CT,C,C" -i "$HOME/client-certs/ACMERootCA.pem" -d "sql:$PROF_DIR" 2>/dev/null || true
        fi
        touch "$PROF_DIR/user.js"
        sed -i '/security\.PKIX\.crl\.testing_/d' "$PROF_DIR/user.js"
        cat << EOF >> "$PROF_DIR/user.js"
user_pref("security.PKIX.crl.testing_enabled", true);
user_pref("security.PKIX.crl.testing_path", "$HOME/client-certs/revoked_list.crl");
EOF
    fi
done

mkdir -p "$HOME/.pki/nssdb"
if [[ ! -f "$HOME/.pki/nssdb/cert9.db" ]]; then
    certutil -N --empty-password -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
fi
certutil -D -n "ACME Project RootCA" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
certutil -A -n "ACME Project RootCA" -t "C,," -i "$HOME/client-certs/RootCA.pem" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
certutil -D -n "ACME Bangladesh TLS RootCA" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
certutil -A -n "ACME Bangladesh TLS RootCA" -t "C,," -i "$HOME/client-certs/ACME-Bangladesh-RootCA.crt" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
if [[ -s "$HOME/client-certs/ACMERootCA.pem" ]]; then
    certutil -D -n "CyberSec ACME RootCA" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
    certutil -A -n "CyberSec ACME RootCA" -t "C,," -i "$HOME/client-certs/ACMERootCA.pem" -d "sql:$HOME/.pki/nssdb" 2>/dev/null || true
fi

echo "  -> Lab DNS Check (www.$DOMAIN):      $(dig +short "www.$DOMAIN")"
echo "  -> Lab DNS Check (portal.$DOMAIN):   $(dig +short "portal.$DOMAIN")"
echo "  -> Lab DNS Check (client.$DOMAIN):   $(dig +short "client.$DOMAIN")"
echo "  -> Lab DNS Check (local-demo.test):  $(dig +short "local-demo.test")"
echo "  -> Internet DNS Check (google.com):  $(dig +short google.com | head -n 1)"

echo "  -> TLS 1.2 Handshake:"
openssl s_client -connect "www.${DOMAIN}:443" -servername "www.${DOMAIN}" -tls1_2 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code" || true
echo "  -> TLS 1.3 Handshake + OCSP Stapling:"
openssl s_client -connect "www.${DOMAIN}:443" -servername "www.${DOMAIN}" -tls1_3 -status < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code|OCSP Response Status|Cert Status" || true
curl -fsSI "https://www.${DOMAIN}" >/dev/null || warn "HTTPS hostname check failed for www.${DOMAIN}."
ok "Phase 3 complete: both PKI roots, browser trust, CRL policy & TLS checks configured."

# ==============================================================================
# PHASE 4: Authorized Firewall Probe & HTTP Load Check
# ==============================================================================
log "Phase 4: Testing blocked ports (22 & 23) & controlled HTTP load..."
nc -zv -w 2 "$SERVER_IP" 23 || echo "  -> Port 23 blocked as expected (logged in Server /var/log/ufw.log)."
if [[ "$SSH_PORT" != "22" ]]; then
    nc -zv -w 2 "$SERVER_IP" 22 || echo "  -> Port 22 closed/blocked as expected (SSH migrated to $SSH_PORT)."
fi
if command -v ab &>/dev/null; then
    ab -n 50 -c 5 "http://${SERVER_IP}/RootCA.pem" | grep -E "Complete requests|Requests per second" || true
fi
ok "Phase 4 complete."

# ==============================================================================
# CORE ACME: Install step-cli, Trust ACMERootCA & Request 5-Min Short-Lived Cert
# ==============================================================================
log "Core ACME: Installing step-cli & testing 5-minute ACME HTTP-01 certificate..."
if ! command -v step &>/dev/null; then
    rm -f /tmp/step-cli_amd64.deb
    CLI_TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/smallstep/cli/releases/latest | awk -F'/' '{print $NF}')
    CLI_PATH=$(curl -fsSL "https://github.com/smallstep/cli/releases/expanded_assets/$CLI_TAG" | grep -oE '/smallstep/cli/releases/download/[^"]+amd64\.deb' | head -n 1)
    curl -fL -o /tmp/step-cli_amd64.deb "https://github.com${CLI_PATH}"
    sudo dpkg -i /tmp/step-cli_amd64.deb
    rm -f /tmp/step-cli_amd64.deb
fi

curl -fsSL "http://${SERVER_IP}/ACMERootCA.pem" -o "$HOME/client-certs/ACMERootCA.pem"
sudo cp "$HOME/client-certs/ACMERootCA.pem" /usr/local/share/ca-certificates/ACMERootCA.crt
sudo chmod 644 /usr/local/share/ca-certificates/ACMERootCA.crt
sudo update-ca-certificates

for PROF_DIR in "$HOME"/.mozilla/firefox/*.default* "$HOME"/.librewolf/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -D -n "CyberSec ACME RootCA" -d "sql:$PROF_DIR" 2>/dev/null || true
        certutil -A -n "CyberSec ACME RootCA" -t "CT,C,C" -i "$HOME/client-certs/ACMERootCA.pem" -d "sql:$PROF_DIR" 2>/dev/null || true
    fi
done

if [[ "$RUN_DEMOS" =~ ^[Yy]$ ]]; then
    rm -f "$HOME/client-certs/acme-${DOMAIN}.crt" "$HOME/client-certs/acme-${DOMAIN}.key"
    sudo step ca certificate "client.${DOMAIN}" \
      "$HOME/client-certs/acme-${DOMAIN}.crt" \
      "$HOME/client-certs/acme-${DOMAIN}.key" \
      --provisioner acme \
      --ca-url "https://${SERVER_IP}:9000" \
      --root "$HOME/client-certs/ACMERootCA.pem" \
      --standalone --force
    sudo chown "$USER":"$USER" "$HOME/client-certs/acme-${DOMAIN}.crt" "$HOME/client-certs/acme-${DOMAIN}.key"
    echo "  -> Short-lived ACME Certificate Validity Window (5 minutes):"
    openssl x509 -in "$HOME/client-certs/acme-${DOMAIN}.crt" -noout -dates
fi
ok "Core ACME complete."

# ==============================================================================
# CORE PKI: OCSP Responder Check, ECC vs RSA Keys & PGP Mutual Certification
# ==============================================================================
log "Core PKI: Generating ECC/RSA keys, testing OCSP (leaf & revoked), and PGP..."
openssl genrsa -out "$HOME/client-certs/rsa-${DOMAIN}.key" 2048
openssl ecparam -name prime256v1 -genkey -noout -out "$HOME/client-certs/ecc-${DOMAIN}.key"

if [[ "$RUN_DEMOS" =~ ^[Yy]$ ]] && [[ -f "$HOME/client-certs/dvsubca.crt" ]]; then
    openssl s_client -connect "${SERVER_IP}:443" -servername "www.${DOMAIN}" < /dev/null 2>/dev/null \
      | openssl x509 -out "$HOME/client-certs/server-leaf.crt" || true
    openssl s_client -connect "${SERVER_IP}:443" -servername "local-demo.test" < /dev/null 2>/dev/null \
      | openssl x509 -out "$HOME/client-certs/local-demo-leaf.crt" || true

    if [[ -s "$HOME/client-certs/server-leaf.crt" ]]; then
        echo "  -> Querying Live OCSP (Port 8888) for valid server-leaf.crt:"
        openssl ocsp -CAfile "$HOME/client-certs/RootCA.pem" \
          -issuer "$HOME/client-certs/dvsubca.crt" \
          -url "http://${SERVER_IP}:8888" \
          -cert "$HOME/client-certs/server-leaf.crt" 2>&1 | grep -E "server-leaf\.crt:|This Update|Next Update" || true
    fi
    if [[ -s "$HOME/client-certs/local-demo-leaf.crt" ]]; then
        echo "  -> Querying Live OCSP (Port 8888) for revoked local-demo-leaf.crt:"
        openssl ocsp -CAfile "$HOME/client-certs/RootCA.pem" \
          -issuer "$HOME/client-certs/dvsubca.crt" \
          -url "http://${SERVER_IP}:8888" \
          -cert "$HOME/client-certs/local-demo-leaf.crt" 2>&1 | grep -E "local-demo-leaf\.crt:|Revocation" || true
    fi
fi

if ! gpg --list-keys "$PGP_EMAIL" &>/dev/null; then
    GPG_BATCH=$(mktemp)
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
    gpg --batch --generate-key "$GPG_BATCH"
    rm -f "$GPG_BATCH"
fi

gpg --export -a "$PGP_EMAIL" > "$HOME/client-certs/client-pgp.asc"
if curl -fsSL "http://${SERVER_IP}/server-pgp.asc" -o "$HOME/client-certs/server-pgp.asc"; then
    gpg --import "$HOME/client-certs/server-pgp.asc"
    SERVER_PGP_UID=$(gpg --with-colons --import-options show-only --import "$HOME/client-certs/server-pgp.asc" | awk -F: '/^uid:/ {print $10; exit}')
    if [[ -n "$SERVER_PGP_UID" ]]; then
        gpg --batch --yes --sign-key "$SERVER_PGP_UID" 2>/dev/null || true
        ok "Imported and signed Server PGP key: $SERVER_PGP_UID"
    fi
fi
ok "Core PKI complete (client-pgp.asc saved in $HOME/client-certs/client-pgp.asc)."

# ==============================================================================
# PREPARE mTLS BRANCH CLIENT TEST CERTS (R6)
# ==============================================================================
log "Preparing mTLS test certificates in $HOME/client-certs/mtls..."
mkdir -p "$HOME/client-certs/mtls"
chmod 700 "$HOME/client-certs/mtls"

openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout "$HOME/client-certs/mtls/rogue-ca.key" \
  -out "$HOME/client-certs/mtls/rogue-ca.crt" \
  -subj "/CN=Rogue Untrusted CA" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$HOME/client-certs/mtls/rogue-client.key" \
  -out "$HOME/client-certs/mtls/rogue-client.csr" \
  -subj "/CN=rogue-branch.$DOMAIN" 2>/dev/null
openssl x509 -req -in "$HOME/client-certs/mtls/rogue-client.csr" \
  -CA "$HOME/client-certs/mtls/rogue-ca.crt" -CAkey "$HOME/client-certs/mtls/rogue-ca.key" \
  -CAcreateserial -out "$HOME/client-certs/mtls/rogue-client.crt" -days 30 2>/dev/null

if [[ "$SETUP_SSH" =~ ^[Yy]$ ]]; then
    scp -P "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=5 "${SERVER_USER}@${SERVER_IP}:~/pki/mtls-samples/*" "$HOME/client-certs/mtls/" 2>/dev/null || true
    scp -P "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=5 "${SERVER_USER}@${SERVER_IP}:~/pki/wildcard-${DOMAIN}.*" "$HOME/client-certs/mtls/" 2>/dev/null || true
fi

# ==============================================================================
# PHASE 5: Client Universal HTML/PHP Templates, Loopback HTTPS & URI Handler
# ==============================================================================
log "Phase 5: Creating universal HTML/PHP site templates, local HTTPS host (127.0.0.1:443) & pki-install:// terminal handler..."

# Ensure any leftover Server Apache vhosts (from cloned VM) are disabled and port 80 stays free for ACME --standalone
for SITE_CONF in /etc/apache2/sites-enabled/*.conf; do
    [[ -e "$SITE_CONF" ]] && sudo a2dissite "$(basename "$SITE_CONF")" >/dev/null 2>&1 || true
done
for CONF_ITEM in tls-hardening ocsp-stapling 000-default; do
    sudo a2disconf "$CONF_ITEM" >/dev/null 2>&1 || true
done

sudo tee /etc/apache2/ports.conf > /dev/null << 'EOF'
# Client VM listens ONLY on loopback 127.0.0.1:443 so port 80 remains free for ACME HTTP-01 (--standalone)
Listen 127.0.0.1:443
EOF

sudo tee /etc/apache2/conf-available/client-servername.conf > /dev/null << 'EOF'
ServerName localhost
EOF

sudo tee /etc/apache2/conf-available/client-ocsp-stapling.conf > /dev/null << 'EOF'
SSLStaplingCache "shmcb:${APACHE_RUN_DIR}/ssl_stapling(32768)"
SSLStaplingResponderTimeout 5
SSLStaplingReturnResponderErrors off
SSLStaplingFakeTryLater off
EOF

sudo a2enmod ssl headers >/dev/null
sudo a2enconf client-servername client-ocsp-stapling >/dev/null

sudo mkdir -p /var/www/client-sites/default /etc/ssl/certs /etc/ssl/private /usr/local/share/pki-templates/{modern-portal,diagnostic-clinic,business-app,static-html}

if [[ ! -f /etc/ssl/certs/client-revoked-snakeoil.pem || ! -f /etc/ssl/private/client-revoked-snakeoil.key ]]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout /etc/ssl/private/client-revoked-snakeoil.key \
        -out /etc/ssl/certs/client-revoked-snakeoil.pem \
        -subj "/CN=revoked.invalid" >/dev/null 2>&1
    sudo chmod 600 /etc/ssl/private/client-revoked-snakeoil.key
    sudo chmod 644 /etc/ssl/certs/client-revoked-snakeoil.pem
fi

if [[ ! -f /etc/ssl/certs/client-loopback-default.crt || ! -f /etc/ssl/private/client-loopback-default.key ]]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout /etc/ssl/private/client-loopback-default.key \
        -out /etc/ssl/certs/client-loopback-default.crt \
        -subj "/CN=localhost" >/dev/null 2>&1
    sudo chmod 600 /etc/ssl/private/client-loopback-default.key
    sudo chmod 644 /etc/ssl/certs/client-loopback-default.crt
fi

cat << 'PHP' | sudo tee /var/www/client-sites/default/index.php > /dev/null
<?php
$sites = [];
foreach (glob('/var/www/client-sites/*', GLOB_ONLYDIR) ?: [] as $dir) {
    $name = basename($dir);
    if ($name !== 'default') $sites[] = $name;
}
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Client Local PKI Sites</title>
<style>
  body{margin:0;padding:32px 18px;background:#0b1120;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif}
  .card{max-width:760px;margin:auto;background:#111827;border:1px solid #263248;border-radius:12px;padding:24px}
  a{color:#38bdf8;text-decoration:none}a:hover{text-decoration:underline}
  code{background:#050811;color:#34d399;padding:2px 7px;border-radius:5px;border:1px solid #1e293b}
</style></head><body><div class="card">
  <h2>Client VM Local HTTPS Host (<code>127.0.0.1:443</code>)</h2>
  <p>Domains installed via <code>pki-client-install</code> or the CA Portal appear below:</p>
  <?php if (empty($sites)): ?>
    <p style="color:#94a3b8;">No custom subscriber domains installed yet. Sign a certificate in the CA Portal and click <strong>Install / Host</strong>.</p>
  <?php else: ?>
    <ul><?php foreach ($sites as $s): ?><li><a href="https://<?= htmlspecialchars($s) ?>/">https://<?= htmlspecialchars($s) ?>/</a></li><?php endforeach; ?></ul>
  <?php endif; ?>
</div></body></html>
PHP

sudo tee /etc/apache2/sites-available/000-client-default-ssl.conf > /dev/null << 'EOF'
<VirtualHost 127.0.0.1:443>
    ServerName localhost
    DocumentRoot /var/www/client-sites/default
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/client-loopback-default.crt
    SSLCertificateKeyFile /etc/ssl/private/client-loopback-default.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    <Directory /var/www/client-sites/default>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
EOF
sudo a2ensite 000-client-default-ssl.conf >/dev/null
sudo apache2ctl configtest
sudo systemctl enable apache2 >/dev/null
sudo systemctl restart apache2

# Template 1: Modern PKI Portal (PHP)
sudo tee /usr/local/share/pki-templates/modern-portal/index.php > /dev/null << 'PHP'
<?php
$host = htmlspecialchars($_SERVER['HTTP_HOST'] ?? '{{DOMAIN}}', ENT_QUOTES, 'UTF-8');
$tlsProto = htmlspecialchars($_SERVER['SSL_PROTOCOL'] ?? 'TLSv1.2/1.3', ENT_QUOTES, 'UTF-8');
$tlsCipher = htmlspecialchars($_SERVER['SSL_CIPHER'] ?? 'Verified AEAD', ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?php echo $host; ?> — Secured by Dhrubotara PKI</title>
  <style>
    :root{--bg:#0b1120;--card:#111827;--card2:#1a2335;--bd:#263248;--txt:#e5e7eb;--mut:#94a3b8;--acc:#38bdf8;--grn:#34d399;}
    *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,sans-serif;line-height:1.55}
    .top{background:var(--card);border-bottom:1px solid var(--bd);padding:12px 20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
    .brand{font-weight:800;font-size:16px;color:#fff}.pill{font-size:11px;padding:3px 9px;border-radius:999px;background:rgba(52,211,153,.15);color:var(--grn);border:1px solid rgba(52,211,153,.35);margin-left:8px}
    .wrap{max-width:920px;margin:28px auto;padding:0 18px}
    .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:24px;margin-bottom:16px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:16px}
    .box{background:var(--card2);border:1px solid var(--bd);border-radius:8px;padding:12px}
    .lbl{font-size:11.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
    .val{font-size:13px;font-weight:600;margin-top:4px;word-break:break-all}
    code{background:#050811;color:var(--acc);padding:2px 6px;border-radius:5px;border:1px solid #1e293b;font-size:12px}
    a.btn{display:inline-block;margin-top:12px;padding:8px 14px;border-radius:6px;background:var(--acc);color:#081221;font-weight:700;text-decoration:none;font-size:13px}
    a.btn:hover{background:#7dd3fc}
  </style>
</head>
<body>
  <header class="top">
    <div class="brand"><?php echo $host; ?><span class="pill">HTTPS Verified &bull; {{TIER}} Sub-CA</span></div>
    <nav><a href="https://{{CA_DOMAIN}}/index.php" style="color:var(--acc);text-decoration:none;font-weight:600;">CA Portal &rarr;</a></nav>
  </header>
  <main class="wrap">
    <div class="card">
      <h1 style="margin:0 0 8px;color:#fff;">Welcome to <?php echo $host; ?></h1>
      <p style="margin:0;color:var(--mut);">This website is hosted on the Client VM (<code>127.0.0.1:443</code>) using a signed X.509 certificate issued by the Dhrubotara Two-Tier PKI and the <code>modern-portal</code> universal template.</p>
      <div class="grid">
        <div class="box"><div class="lbl">TLS Session</div><div class="val"><code><?php echo $tlsProto; ?></code> / <code><?php echo $tlsCipher; ?></code></div></div>
        <div class="box"><div class="lbl">Issuing Sub-CA &amp; Serial</div><div class="val"><code>{{TIER}}</code> &bull; <code>{{SERIAL}}</code></div></div>
        <div class="box"><div class="lbl">Certificate Chain Path</div><div class="val"><code>{{CERT_PATH}}</code></div></div>
        <div class="box"><div class="lbl">Private Key Path</div><div class="val"><code>{{KEY_PATH}}</code></div></div>
        <div class="box"><div class="lbl">Web Root Path</div><div class="val"><code>{{SITE_ROOT}}</code></div></div>
        <div class="box"><div class="lbl">Installed At (UTC)</div><div class="val"><code>{{INSTALLED_AT}}</code></div></div>
      </div>
      <a class="btn" href="https://{{CA_DOMAIN}}/index.php">Return to CA Portal</a>
    </div>
  </main>
</body>
</html>
PHP

# Template 2: Diagnostic Clinic Portal (PHP)
sudo tee /usr/local/share/pki-templates/diagnostic-clinic/index.php > /dev/null << 'PHP'
<?php
$host = htmlspecialchars($_SERVER['HTTP_HOST'] ?? '{{DOMAIN}}', ENT_QUOTES, 'UTF-8');
$tlsProto = htmlspecialchars($_SERVER['SSL_PROTOCOL'] ?? 'TLSv1.3', ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?php echo $host; ?> — Clinical Health Portal</title>
  <style>
    body{margin:0;background:#0b1120;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif;line-height:1.55}
    .bar{background:#0f172a;border-bottom:1px solid #1e293b;padding:14px 22px;display:flex;justify-content:space-between;align-items:center}
    .wrap{max-width:940px;margin:26px auto;padding:0 18px}
    .hero{background:linear-gradient(135deg,#0f172a,#132a3e);border:1px solid #263248;border-radius:12px;padding:24px;margin-bottom:16px}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}
    .card{background:#111827;border:1px solid #263248;border-radius:10px;padding:18px}
    .tag{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:700;background:rgba(52,211,153,.15);color:#34d399;border:1px solid rgba(52,211,153,.35)}
    code{background:#050811;color:#38bdf8;padding:2px 6px;border-radius:4px;font-size:12px}
  </style>
</head>
<body>
  <header class="bar">
    <strong><?php echo $host; ?> &bull; Clinical Diagnostics Branch</strong>
    <span class="tag">Verified <?php echo $tlsProto; ?> ({{TIER}} Sub-CA)</span>
  </header>
  <main class="wrap">
    <section class="hero">
      <h1 style="margin:0 0 8px;color:#fff;">Secure Patient &amp; Diagnostic Node: <?php echo $host; ?></h1>
      <p style="margin:0;color:#94a3b8;">Encrypted communications verified via serial <code>{{SERIAL}}</code>. Universal <code>diagnostic-clinic</code> PHP template deployed at <code>{{SITE_ROOT}}</code>.</p>
    </section>
    <div class="grid">
      <div class="card"><h3 style="margin-top:0;color:#fff;">Patient Records</h3><p style="color:#94a3b8;margin-bottom:0;">Protected by strict TLS 1.2/1.3 transport encryption with verified X.509 certificate chain.</p></div>
      <div class="card"><h3 style="margin-top:0;color:#fff;">Lab Telemetry</h3><p style="color:#94a3b8;margin-bottom:0;">Certificate Path: <code>{{CERT_PATH}}</code><br>Apache VHost: <code>{{VHOST_PATH}}</code></p></div>
      <div class="card"><h3 style="margin-top:0;color:#fff;">CA Governance</h3><p style="color:#94a3b8;margin-bottom:0;">Issued by <code>{{CA_DOMAIN}}</code> on <code>{{INSTALLED_AT}}</code>.</p></div>
    </div>
  </main>
</body>
</html>
PHP

# Template 3: Business / SaaS App (PHP)
sudo tee /usr/local/share/pki-templates/business-app/index.php > /dev/null << 'PHP'
<?php
$host = htmlspecialchars($_SERVER['HTTP_HOST'] ?? '{{DOMAIN}}', ENT_QUOTES, 'UTF-8');
$tlsProto = htmlspecialchars($_SERVER['SSL_PROTOCOL'] ?? 'TLSv1.3', ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?php echo $host; ?> — Secure Web Application</title>
  <style>
    body{margin:0;background:#f8fafc;color:#0f172a;font-family:system-ui,-apple-system,sans-serif;line-height:1.6}
    .nav{background:#ffffff;border-bottom:1px solid #e2e8f0;padding:14px 24px;display:flex;justify-content:space-between;align-items:center}
    .wrap{max-width:900px;margin:32px auto;padding:0 18px}
    .hero{background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;padding:28px;box-shadow:0 6px 20px rgba(15,23,42,.06);margin-bottom:18px}
    .pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#dcfce7;color:#166534}
    .meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:18px}
    .tile{background:#f1f5f9;border-radius:8px;padding:12px;font-size:13px}
    code{background:#e2e8f0;padding:2px 6px;border-radius:4px;font-size:12px}
  </style>
</head>
<body>
  <header class="nav">
    <strong><?php echo $host; ?></strong>
    <span class="pill">HTTPS Trusted (<?php echo $tlsProto; ?>)</span>
  </header>
  <main class="wrap">
    <section class="hero">
      <h1 style="margin:0 0 8px;">Welcome to <?php echo $host; ?></h1>
      <p style="margin:0;color:#475569;">This application is live over HTTPS using a signed certificate (<code>{{TIER}}</code> Sub-CA, Serial <code>{{SERIAL}}</code>) installed on the Client system.</p>
      <div class="meta">
        <div class="tile"><strong>Document Root</strong><br><code>{{SITE_ROOT}}</code></div>
        <div class="tile"><strong>Certificate File</strong><br><code>{{CERT_PATH}}</code></div>
        <div class="tile"><strong>Private Key File</strong><br><code>{{KEY_PATH}}</code></div>
        <div class="tile"><strong>Provisioned (UTC)</strong><br><code>{{INSTALLED_AT}}</code></div>
      </div>
    </section>
  </main>
</body>
</html>
PHP

# Template 4: Pure Static HTML5 (No PHP)
sudo tee /usr/local/share/pki-templates/static-html/index.html > /dev/null << 'HTML'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{{DOMAIN}} — Static HTTPS Site</title>
  <style>
    body{margin:0;padding:36px 18px;background:#0b1120;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif}
    .card{max-width:780px;margin:auto;background:#111827;border:1px solid #263248;border-radius:12px;padding:28px;box-shadow:0 12px 32px rgba(0,0,0,.4)}
    .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:rgba(52,211,153,.15);color:#34d399;border:1px solid rgba(52,211,153,.35)}
    code{background:#050811;color:#38bdf8;padding:2px 6px;border-radius:5px;border:1px solid #1e293b;font-size:12px}
    .grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:16px}
    .box{background:#1a2335;border:1px solid #263248;border-radius:8px;padding:12px;font-size:13px}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">Static HTML5 &bull; TLS Verified ({{TIER}} Sub-CA)</span>
    <h1 style="margin:12px 0 8px;color:#fff;">Welcome to {{DOMAIN}}</h1>
    <p style="color:#94a3b8;">This static <code>index.html</code> website was provisioned automatically from the Client VM universal template library.</p>
    <div class="grid">
      <div class="box"><strong>Certificate Serial</strong><br><code>{{SERIAL}}</code></div>
      <div class="box"><strong>Installed (UTC)</strong><br><code>{{INSTALLED_AT}}</code></div>
      <div class="box"><strong>Certificate Chain</strong><br><code>{{CERT_PATH}}</code></div>
      <div class="box"><strong>Web Root</strong><br><code>{{SITE_ROOT}}/index.html</code></div>
    </div>
  </div>
</body>
</html>
HTML

ln -sfn /usr/local/share/pki-templates "$HOME/client-certs/templates"

# Client-side config defaults so pki-client-install & revocation watcher always know the Lab Domain, Server IP & CA certs
sudo mkdir -p /etc/dhrubotara-client
cat << EOF | sudo tee /etc/dhrubotara-client/config.env > /dev/null
LAB_DOMAIN="$DOMAIN"
SERVER_IP="$SERVER_IP"
CLIENT_IP="$CLIENT_IP"
EOF
sudo cp "$HOME/client-certs/RootCA.pem" /etc/dhrubotara-client/RootCA.pem
[[ -s "$HOME/client-certs/dvsubca.crt" ]] && sudo cp "$HOME/client-certs/dvsubca.crt" /etc/dhrubotara-client/dvsubca.crt
[[ -s "$HOME/client-certs/ovsubca.crt" ]] && sudo cp "$HOME/client-certs/ovsubca.crt" /etc/dhrubotara-client/ovsubca.crt
[[ -s "$HOME/client-certs/evsubca.crt" ]] && sudo cp "$HOME/client-certs/evsubca.crt" /etc/dhrubotara-client/evsubca.crt
sudo chmod 644 /etc/dhrubotara-client/*.pem /etc/dhrubotara-client/*.crt 2>/dev/null || true

# Universal Client Certificate & Website Installer CLI
sudo tee /usr/local/bin/pki-client-install > /dev/null << 'INSTALLER_EOF'
#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

DOMAIN_IN=""
TIER_IN=""
SERIAL_IN=""
CA_URL_IN=""
TOK_IN=""
TPL_IN="modern-portal"
CERT_PATH_IN=""
KEY_PATH_IN=""
AUTO_YES=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN_IN="${2:-}"; shift 2 ;;
        --tier)   TIER_IN="${2:-}"; shift 2 ;;
        --serial) SERIAL_IN="${2:-}"; shift 2 ;;
        --ca)     CA_URL_IN="${2:-}"; shift 2 ;;
        --tok)    TOK_IN="${2:-}"; shift 2 ;;
        --tpl)    TPL_IN="${2:-}"; shift 2 ;;
        --cert)   CERT_PATH_IN="${2:-}"; shift 2 ;;
        --key)    KEY_PATH_IN="${2:-}"; shift 2 ;;
        -y|--yes) AUTO_YES=1; shift ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

LAB_DOMAIN="dhrubotara.test"
SERVER_IP="192.168.56.3"
[[ -f /etc/dhrubotara-client/config.env ]] && source /etc/dhrubotara-client/config.env

echo -e "${CYAN}=================================================================${NC}"
echo -e "${BOLD}${CYAN}   Dhrubotara PKI — Client Certificate & Website Installer       ${NC}"
echo -e "${CYAN}=================================================================${NC}"

if [[ -z "$DOMAIN_IN" ]]; then
    read -rp "Enter domain name (e.g., myshop.test): " DOMAIN_IN
fi
DOMAIN_IN="${DOMAIN_IN,,}"
if [[ ! "$DOMAIN_IN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; then
    echo -e "${RED}[ERROR] Invalid domain name: '$DOMAIN_IN'${NC}" >&2
    exit 2
fi

for RESERVED in "$LAB_DOMAIN" "www.$LAB_DOMAIN" "ca.$LAB_DOMAIN" "portal.$LAB_DOMAIN" "doctor.$LAB_DOMAIN" "upload.$LAB_DOMAIN" "revoke-demo.$LAB_DOMAIN" "client.$LAB_DOMAIN" "e2e-test.$LAB_DOMAIN" "local-demo.test" "www.local-demo.test"; do
    if [[ "$DOMAIN_IN" == "$RESERVED" ]]; then
        echo -e "${RED}[ERROR] '$DOMAIN_IN' is a core Server VM lab domain and cannot be overridden locally.${NC}" >&2
        exit 2
    fi
done

TIER_IN="${TIER_IN^^}"
[[ "$TIER_IN" =~ ^(DV|OV|EV)$ ]] || TIER_IN="DV"
SERIAL_IN="${SERIAL_IN^^}"
[[ -z "$SERIAL_IN" ]] && SERIAL_IN="LOCAL"
[[ "$TPL_IN" =~ ^(modern-portal|diagnostic-clinic|business-app|static-html)$ ]] || TPL_IN="modern-portal"

CERT_DEST="/etc/ssl/certs/client-${DOMAIN_IN}-chain.pem"
KEY_DEST="/etc/ssl/private/client-${DOMAIN_IN}.key"
SITE_ROOT="/var/www/client-sites/${DOMAIN_IN}"
VHOST_PATH="/etc/apache2/sites-available/client-${DOMAIN_IN}-ssl.conf"
DNS_CONF="/etc/dnsmasq.d/client-sites.conf"
BACKUP_DIR="$HOME/client-certs/issued/${DOMAIN_IN}"

echo ""
echo -e "${BOLD}Installation Plan & Target File Locations:${NC}"
echo -e "  Domain URL:         ${CYAN}https://${DOMAIN_IN}/${NC}"
echo -e "  Sub-CA / Serial:    ${CYAN}${TIER_IN} / ${SERIAL_IN}${NC}"
echo -e "  Universal Template: ${CYAN}${TPL_IN}${NC} (from /usr/local/share/pki-templates/${TPL_IN})"
echo -e "  Certificate Chain:  ${YELLOW}${CERT_DEST}${NC}"
echo -e "  Private Key:        ${YELLOW}${KEY_DEST}${NC}"
echo -e "  Website Root:       ${YELLOW}${SITE_ROOT}/${NC}"
echo -e "  Apache2 HTTPS Site: ${YELLOW}${VHOST_PATH}${NC} (bound to 127.0.0.1:443)"
echo -e "  Local Split-DNS:    ${YELLOW}${DNS_CONF}${NC} (address=/${DOMAIN_IN}/127.0.0.1)"
echo -e "  User Backup Copy:   ${YELLOW}${BACKUP_DIR}/${NC}"
echo ""

if [[ "$AUTO_YES" -ne 1 ]]; then
    read -rp "Are you sure you want to install this certificate and provision https://${DOMAIN_IN}? [y/N]: " CONFIRM
    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}Cancelled by user. No files were modified.${NC}"
        exit 0
    fi
fi

# Template choice if interactive
if [[ "$AUTO_YES" -ne 1 ]]; then
    echo ""
    echo "Select Universal Website Template [current: $TPL_IN]:"
    echo "  1) modern-portal      (Dark PKI Portal - index.php)"
    echo "  2) diagnostic-clinic  (Clinical Health Node - index.php)"
    echo "  3) business-app       (Corporate / SaaS Light UI - index.php)"
    echo "  4) static-html        (Pure Static HTML5 - index.html)"
    read -rp "Choice [1-4, Enter to keep $TPL_IN]: " TPL_CH
    case "$TPL_CH" in
        1) TPL_IN="modern-portal" ;;
        2) TPL_IN="diagnostic-clinic" ;;
        3) TPL_IN="business-app" ;;
        4) TPL_IN="static-html" ;;
    esac
fi

TMP_WORK=$(mktemp -d)
trap 'rm -rf "$TMP_WORK"' EXIT
CERT_SRC=""

# 1. Locate or fetch Certificate Chain (.pem)
if [[ -n "$CERT_PATH_IN" && -f "$CERT_PATH_IN" ]]; then
    CERT_SRC="$CERT_PATH_IN"
elif [[ -n "$TOK_IN" ]]; then
    FETCH_HOST="${CA_URL_IN:-https://${LAB_DOMAIN}}"
    FETCH_URL="${FETCH_HOST%/}/index.php?dl_tok=${TOK_IN}&serial=${SERIAL_IN}&tier=${TIER_IN}"
    echo -e "\n${CYAN}[STEP]${NC} Downloading signed certificate bundle (Serial: ${SERIAL_IN}) from CA Portal..."
    if curl -fsSL "$FETCH_URL" -o "$TMP_WORK/fetched-chain.pem" 2>/dev/null || \
       curl -fsSLk "$FETCH_URL" -o "$TMP_WORK/fetched-chain.pem" 2>/dev/null; then
        if openssl x509 -in "$TMP_WORK/fetched-chain.pem" -noout >/dev/null 2>&1; then
            CERT_SRC="$TMP_WORK/fetched-chain.pem"
            echo -e "${GREEN}[OK]${NC} Certificate chain downloaded and verified."
        fi
    fi
fi

if [[ -z "$CERT_SRC" ]]; then
    for CAND in \
        "$HOME/Downloads/${TIER_IN}_${SERIAL_IN}_bundle.pem" \
        "$HOME/Downloads/${DOMAIN_IN}-chain.pem" \
        "$HOME/Downloads/${DOMAIN_IN}.crt" \
        "$HOME/client-certs/${DOMAIN_IN}-chain.pem" \
        "$BACKUP_DIR/${DOMAIN_IN}-chain.pem"; do
        if [[ -s "$CAND" ]] && openssl x509 -in "$CAND" -noout >/dev/null 2>&1; then
            CAND_SER=$(openssl x509 -in "$CAND" -serial -noout 2>/dev/null | sed 's/^serial=//' | tr '[:lower:]' '[:upper:]' || true)
            if [[ "$SERIAL_IN" == "LOCAL" || "$CAND_SER" == "$SERIAL_IN" ]]; then
                CERT_SRC="$CAND"
                break
            fi
        fi
    done
fi

while [[ -z "$CERT_SRC" ]]; do
    read -rp "Enter path to full-chain certificate (.pem/.crt): " USER_CERT
    USER_CERT="${USER_CERT/#\~/$HOME}"
    if [[ -s "$USER_CERT" ]] && openssl x509 -in "$USER_CERT" -noout >/dev/null 2>&1; then
        CERT_SRC="$USER_CERT"
    else
        echo -e "${RED}Invalid or unreadable X.509 certificate file.${NC}"
    fi
done

CERT_PUB_HASH=$(openssl x509 -in "$CERT_SRC" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')
ACTUAL_SERIAL=$(openssl x509 -in "$CERT_SRC" -serial -noout 2>/dev/null | sed 's/^serial=//' | tr '[:lower:]' '[:upper:]')
[[ -n "$ACTUAL_SERIAL" ]] && SERIAL_IN="$ACTUAL_SERIAL"

# 2. Locate & cryptographically match Private Key (.key)
KEY_SRC=""
match_key() {
    local kfile="$1"
    [[ -s "$kfile" ]] || return 1
    local khash
    khash=$(openssl pkey -in "$kfile" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}' || true)
    [[ -n "$khash" && "$khash" == "$CERT_PUB_HASH" ]]
}

if [[ -n "$KEY_PATH_IN" ]] && match_key "$KEY_PATH_IN"; then
    KEY_SRC="$KEY_PATH_IN"
else
    shopt -s nullglob
    for K in "$HOME/Downloads"/*.key "$HOME/client-certs"/*.key "$BACKUP_DIR"/*.key "./"*.key; do
        if match_key "$K"; then
            KEY_SRC="$K"
            echo -e "${GREEN}[OK]${NC} Auto-matched private key (pubkey SHA-256 verified): $KEY_SRC"
            break
        fi
    done
    shopt -u nullglob
fi

while [[ -z "$KEY_SRC" ]]; do
    echo -e "${YELLOW}[INFO]${NC} Private key for ${DOMAIN_IN} was not found automatically in ~/Downloads or ~/client-certs."
    read -rp "Enter path to matching unencrypted private key (.key): " USER_KEY
    USER_KEY="${USER_KEY/#\~/$HOME}"
    if match_key "$USER_KEY"; then
        KEY_SRC="$USER_KEY"
        echo -e "${GREEN}[OK]${NC} Private key matches certificate public key!"
    else
        echo -e "${RED}Key file missing, encrypted, or does not match the certificate's public key.${NC}"
    fi
done

# 3. Install Cert, Key, Universal Template, Apache VHost & dnsmasq
echo -e "\n${CYAN}[STEP]${NC} Installing certificate, private key, template, Apache HTTPS & DNS (sudo)..."
sudo -v
sudo install -d -o root -g root -m 755 "$SITE_ROOT" /etc/ssl/certs /etc/ssl/private
sudo install -m 644 -o root -g root "$CERT_SRC" "$CERT_DEST"
sudo install -m 600 -o root -g root "$KEY_SRC" "$KEY_DEST"

mkdir -p "$BACKUP_DIR"
if [[ "$(readlink -f "$CERT_SRC")" != "$(readlink -f "$BACKUP_DIR/${DOMAIN_IN}-chain.pem")" ]]; then
    cp "$CERT_SRC" "$BACKUP_DIR/${DOMAIN_IN}-chain.pem"
fi
if [[ "$(readlink -f "$KEY_SRC")" != "$(readlink -f "$BACKUP_DIR/${DOMAIN_IN}.key")" ]]; then
    cp "$KEY_SRC" "$BACKUP_DIR/${DOMAIN_IN}.key"
fi
chmod 600 "$BACKUP_DIR/${DOMAIN_IN}.key"

TPL_DIR="/usr/local/share/pki-templates/${TPL_IN}"
sudo cp -r "$TPL_DIR"/. "$SITE_ROOT"/
NOW_UTC=$(date -u '+%Y-%m-%d %H:%M:%S UTC')

sudo python3 - "$SITE_ROOT" "$DOMAIN_IN" "$TIER_IN" "$SERIAL_IN" "$LAB_DOMAIN" "$NOW_UTC" "$CERT_DEST" "$KEY_DEST" "$VHOST_PATH" << 'PYEOF'
import sys
from pathlib import Path

site_root, domain, tier, serial, ca_dom, now_utc, cert_dest, key_dest, vhost_path = sys.argv[1:10]
repls = {
    "{{DOMAIN}}": domain,
    "{{TIER}}": tier,
    "{{SERIAL}}": serial,
    "{{CA_DOMAIN}}": ca_dom,
    "{{INSTALLED_AT}}": now_utc,
    "{{CERT_PATH}}": cert_dest,
    "{{KEY_PATH}}": key_dest,
    "{{SITE_ROOT}}": site_root,
    "{{VHOST_PATH}}": vhost_path,
}
for p in Path(site_root).rglob("*"):
    if p.is_file() and p.suffix in (".php", ".html", ".htm", ".css"):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for k, v in repls.items():
            txt = txt.replace(k, v)
        p.write_text(txt, encoding="utf-8")
PYEOF

sudo chown -R root:www-data "$SITE_ROOT"
sudo chmod 755 "$SITE_ROOT"
sudo find "$SITE_ROOT" -type f -exec chmod 644 {} +

USE_STAPLING="off"
if openssl x509 -in "$CERT_DEST" -text -noout 2>/dev/null | grep -qE "TLS Feature:|status_request"; then
    USE_STAPLING="on"
fi

sudo tee "$VHOST_PATH" > /dev/null << APACHE
<VirtualHost 127.0.0.1:443>
    ServerName ${DOMAIN_IN}
    ServerAlias www.${DOMAIN_IN}
    DocumentRoot ${SITE_ROOT}
    SSLEngine on
    SSLCertificateFile ${CERT_DEST}
    SSLCertificateKeyFile ${KEY_DEST}
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLUseStapling ${USE_STAPLING}
    SSLOptions +StdEnvVars
    Header always set Strict-Transport-Security "max-age=31536000"
    <Directory ${SITE_ROOT}>
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
APACHE

sudo a2ensite "$(basename "$VHOST_PATH")" >/dev/null
sudo apache2ctl configtest
sudo systemctl enable --now apache2 >/dev/null
sudo systemctl reload apache2

# Local split-DNS entry (127.0.0.1) so https://<domain> resolves cleanly in browser
sudo touch "$DNS_CONF"
sudo python3 - "$DNS_CONF" "$DOMAIN_IN" << 'PYEOF'
import sys
from pathlib import Path
conf, dom = Path(sys.argv[1]), sys.argv[2]
lines = [l for l in conf.read_text().splitlines() if l.strip() and f"/{dom}/" not in l and f"/www.{dom}/" not in l]
lines.append(f"address=/{dom}/127.0.0.1")
lines.append(f"address=/www.{dom}/127.0.0.1")
conf.write_text("\n".join(lines) + "\n")
PYEOF
sudo systemctl restart dnsmasq

if [[ "$USE_STAPLING" == "on" ]]; then
    # Warm Apache's SSLStaplingCache so OCSP Must-Staple succeeds on the very first browser visit
    openssl s_client -connect "${DOMAIN_IN}:443" -servername "${DOMAIN_IN}" -status </dev/null >/dev/null 2>&1 || true
    sleep 1
fi

echo -e "\n${CYAN}[STEP]${NC} Verifying DNS & live TLS handshake..."
echo "  -> DNS (${DOMAIN_IN}): $(dig +short "${DOMAIN_IN}" 2>/dev/null | head -n 1 || true)"
openssl s_client -connect "${DOMAIN_IN}:443" -servername "${DOMAIN_IN}" \
    -CAfile /etc/ssl/certs/ca-certificates.crt -verify_return_error </dev/null 2>/dev/null \
    | grep -E "Protocol|Cipher|Verify return code" || true

HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "https://${DOMAIN_IN}/" || echo "000")
echo -e "  -> HTTPS GET https://${DOMAIN_IN}/ -> HTTP ${HTTP_CODE}"

echo ""
echo -e "${GREEN}=================================================================${NC}"
echo -e "${GREEN}   INSTALLATION COMPLETE: https://${DOMAIN_IN}/                  ${NC}"
echo -e "${GREEN}=================================================================${NC}"
echo -e "  Website URL:        ${CYAN}https://${DOMAIN_IN}/${NC}"
echo -e "  Template Used:      ${TPL_IN}"
echo -e "  Document Root:      ${SITE_ROOT}"
echo -e "  Certificate Chain:  ${CERT_DEST}"
echo -e "  Private Key:        ${KEY_DEST}"
echo -e "  Apache2 VHost:      ${VHOST_PATH}"
echo -e "  dnsmasq Mapping:    ${DNS_CONF}"
echo -e "  Backup Copy:        ${BACKUP_DIR}"
echo ""

if [[ "$AUTO_YES" -ne 1 ]]; then
    read -rp "Open https://${DOMAIN_IN}/ in your browser now? [Y/n]: " OPEN_BR
    OPEN_BR="${OPEN_BR:-Y}"
    if [[ "$OPEN_BR" =~ ^[Yy]$ ]]; then
        BROWSER=$(command -v firefox-esr || command -v firefox || command -v librewolf || command -v chromium || command -v xdg-open || true)
        [[ -n "$BROWSER" ]] && nohup "$BROWSER" "https://${DOMAIN_IN}/" >/dev/null 2>&1 &
    fi
fi
INSTALLER_EOF
sudo chmod 755 /usr/local/bin/pki-client-install

# Safe URI handler launcher for pki-install://install?domain=...&tier=...&serial=...&ca=...&tok=...&tpl=...
sudo tee /usr/local/bin/pki-terminal-launcher > /dev/null << 'LAUNCHER_EOF'
#!/usr/bin/env bash
set -euo pipefail

RAW_URI="${1:-}"
PARSED_ENV=$(python3 - "$RAW_URI" << 'PYEOF'
import sys, re, urllib.parse

raw = sys.argv[1] if len(sys.argv) > 1 else ""
u = urllib.parse.urlparse(raw)
if u.scheme != "pki-install":
    sys.exit(2)
q = urllib.parse.parse_qs(u.query, keep_blank_values=False)

def get1(k, pat, default=""):
    v = (q.get(k) or [default])[0].strip()
    if v and not re.fullmatch(pat, v):
        sys.exit(3)
    return v

domain = get1("domain", r"([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}")
tier   = get1("tier", r"(DV|OV|EV|dv|ov|ev)", "DV").upper()
serial = get1("serial", r"[0-9A-Fa-f]{1,64}", "LOCAL").upper()
ca     = get1("ca", r"https?://[a-zA-Z0-9._:-]+", "")
tok    = get1("tok", r"[0-9a-fA-F]{32,128}\.[0-9]{1,12}", "")
tpl    = get1("tpl", r"(modern-portal|diagnostic-clinic|business-app|static-html)", "modern-portal")

if not domain:
    sys.exit(4)

print(f"DOMAIN={domain}")
print(f"TIER={tier}")
print(f"SERIAL={serial}")
print(f"CA={ca}")
print(f"TOK={tok}")
print(f"TPL={tpl}")
PYEOF
)

eval "$PARSED_ENV"

WRAPPER=$(mktemp /tmp/pki-run-XXXXXX.sh)
cat << EOF > "$WRAPPER"
#!/usr/bin/env bash
/usr/local/bin/pki-client-install --domain '$DOMAIN' --tier '$TIER' --serial '$SERIAL' --ca '$CA' --tok '$TOK' --tpl '$TPL' || true
echo ""
read -rp "Press Enter to close this window..." _
rm -f '$WRAPPER'
EOF
chmod 755 "$WRAPPER"

for TERM_BIN in x-terminal-emulator xfce4-terminal lxterminal qterminal mate-terminal gnome-terminal konsole terminator tilix xterm; do
    if command -v "$TERM_BIN" &>/dev/null; then
        case "$TERM_BIN" in
            gnome-terminal|tilix)
                exec "$TERM_BIN" -- "$WRAPPER"
                ;;
            *)
                exec "$TERM_BIN" -e "$WRAPPER"
                ;;
        esac
    fi
done

echo "No graphical terminal emulator found; running in current shell."
exec bash "$WRAPPER"
LAUNCHER_EOF
sudo chmod 755 /usr/local/bin/pki-terminal-launcher

sudo tee /usr/share/applications/pki-client-install.desktop > /dev/null << 'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Dhrubotara PKI Certificate Installer
Comment=Confirm and install signed TLS certificates and universal web templates
Exec=/usr/local/bin/pki-terminal-launcher %u
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/pki-install;
EOF

sudo update-desktop-database /usr/share/applications 2>/dev/null || true
xdg-mime default pki-client-install.desktop x-scheme-handler/pki-install 2>/dev/null || true
mkdir -p "$HOME/.config"
touch "$HOME/.config/mimeapps.list"
python3 - "$HOME/.config/mimeapps.list" << 'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text() if p.exists() else ""
entry = "x-scheme-handler/pki-install=pki-client-install.desktop"
if "[Default Applications]" not in txt:
    txt = txt.rstrip() + ("\n\n" if txt.strip() else "") + "[Default Applications]\n" + entry + "\n"
elif "x-scheme-handler/pki-install=" not in txt:
    txt = txt.replace("[Default Applications]\n", "[Default Applications]\n" + entry + "\n", 1)
p.write_text(txt)
PYEOF

# Live Client Revocation Watcher: mirrors Server-side revoke_and_disable_https.sh for portal-issued Client-hosted domains
sudo tee /usr/local/bin/pki-client-revocation-watch > /dev/null << 'WATCH_EOF'
#!/usr/bin/env bash
set -uo pipefail

CONF="/etc/dhrubotara-client/config.env"
ROOT_CA="/etc/dhrubotara-client/RootCA.pem"
[[ -f "$CONF" ]] && source "$CONF"
[[ -s "$ROOT_CA" ]] || exit 0
SERVER_IP="${SERVER_IP:-192.168.56.3}"

while true; do
    CHANGED=0
    shopt -s nullglob
    for VHOST in /etc/apache2/sites-enabled/client-*-ssl.conf; do
        grep -q "client-revoked-snakeoil.pem" "$VHOST" && continue
        BASE=$(basename "$VHOST" -ssl.conf)
        DOM="${BASE#client-}"
        CERT="/etc/ssl/certs/client-${DOM}-chain.pem"
        [[ -s "$CERT" ]] || continue

        OCSP_URI=$(openssl x509 -in "$CERT" -ocsp_uri -noout 2>/dev/null | head -n 1 || true)
        ISSUER_CA="/etc/dhrubotara-client/dvsubca.crt"
        if [[ "$OCSP_URI" == *":8889"* && -s /etc/dhrubotara-client/ovsubca.crt ]]; then
            ISSUER_CA="/etc/dhrubotara-client/ovsubca.crt"
        elif [[ "$OCSP_URI" == *":8890"* && -s /etc/dhrubotara-client/evsubca.crt ]]; then
            ISSUER_CA="/etc/dhrubotara-client/evsubca.crt"
        fi
        [[ -n "$OCSP_URI" ]] || OCSP_URI="http://${SERVER_IP}:8888"
        [[ -s "$ISSUER_CA" ]] || continue

        OCSP_OUT=$(openssl ocsp -CAfile "$ROOT_CA" -issuer "$ISSUER_CA" -url "$OCSP_URI" -cert "$CERT" -timeout 3 2>&1 || true)
        if echo "$OCSP_OUT" | grep -qE ": revoked"; then
            AVAIL="/etc/apache2/sites-available/client-${DOM}-ssl.conf"
            cat > "$AVAIL" << BEOF
<VirtualHost 127.0.0.1:443>
    ServerName ${DOM}
    ServerAlias www.${DOM}
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/client-revoked-snakeoil.pem
    SSLCertificateKeyFile /etc/ssl/private/client-revoked-snakeoil.key
    SSLUseStapling off
    Header always set Strict-Transport-Security "max-age=31536000"
    <Location />
        Require all denied
    </Location>
</VirtualHost>
BEOF
            CHANGED=1
        fi
    done
    shopt -u nullglob
    if [[ "$CHANGED" -eq 1 ]]; then
        apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2 >/dev/null 2>&1 || true
    fi
    sleep 4
done
WATCH_EOF
sudo chmod 755 /usr/local/bin/pki-client-revocation-watch

sudo tee /etc/systemd/system/cse487-client-revocation.service > /dev/null << 'EOF'
[Unit]
Description=CSE487 Client Local HTTPS Revocation Watcher (OCSP Enforcement)
After=network.target apache2.service dnsmasq.service

[Service]
Type=simple
ExecStart=/usr/local/bin/pki-client-revocation-watch
Restart=always
RestartSec=4

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now cse487-client-revocation.service
ok "Phase 5 complete: Universal templates, local 127.0.0.1:443 HTTPS host, pki-install:// & live revocation watcher ready."

# ==============================================================================
# CREATE VIVA QUICK-DEMO HELPER SCRIPT (~/client-certs/viva_demo.sh)
# ==============================================================================
log "Creating interactive Viva Quick-Demo Helper at $HOME/client-certs/viva_demo.sh..."
cat << EOF > "$HOME/client-certs/viva_demo.sh"
#!/usr/bin/env bash
export DOMAIN="$DOMAIN"
export SERVER_IP="$SERVER_IP"
export CLIENT_IP="$CLIENT_IP"
export SSH_PORT="$SSH_PORT"
export SERVER_USER="$SERVER_USER"

echo "=== Dhrubotara PKI Client Viva Quick-Demo Menu ==="
echo "1)  Verify DNS + TLS 1.2/1.3, HSTS & Downgrade Refusal (TLS 1.0/1.1)"
echo "2)  Request New 5-Minute ACME Certificate (HTTP-01)"
echo "3)  Test Branch mTLS Upload (upload.\$DOMAIN — Valid + 5 Attack Rejections)"
echo "4)  Refresh CRL & Query Live OCSP Responder (Port 8888)"
echo "5)  Verify Signed PDF Lab Reports (Genuine / Tampered / Revoked)"
echo "6)  Launch Browser with SSLKEYLOGFILE (Wireshark HTTPS Decryption)"
echo "7)  Decode RSA vs ECC Key Parameters"
echo "8)  Run Simulated 404 Fuzz Burst (WARNING: triggers Server UFW IP Ban!)"
echo "9)  Open Revoked Demo Site (https://local-demo.test) in Browser"
echo "10) Open an Issued Domain (e.g. newsub.\$DOMAIN) in Browser"
echo "11) Verify SSH Port Migration (22 refused / \$SSH_PORT open) & Run Nmap Audit"
echo "12) Safe Rate-Limited IDS Trigger Test (hping3 SYN/ICMP — no --flood)"
echo "13) Install Signed Cert & Universal Website Locally (pki-client-install)"
read -rp "Choose option [1-13]: " OPT

case "\$OPT" in
  1)
    dig +short "portal.\$DOMAIN"
    echo "--- TLS 1.2 & 1.3 + OCSP Stapling ---"
    openssl s_client -connect "portal.\$DOMAIN:443" -servername "portal.\$DOMAIN" -tls1_2 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"
    openssl s_client -connect "portal.\$DOMAIN:443" -servername "portal.\$DOMAIN" -tls1_3 -status < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code|OCSP Response Status|Cert Status"
    echo "--- HSTS Header ---"
    curl -sI "https://portal.\$DOMAIN" | grep -i strict-transport-security
    echo "--- Downgrade Refusal (TLS 1.0 / TLS 1.1) ---"
    openssl s_client -connect "portal.\$DOMAIN:443" -tls1 < /dev/null 2>&1 | tail -n 3 || true
    openssl s_client -connect "portal.\$DOMAIN:443" -tls1_1 < /dev/null 2>&1 | tail -n 3 || true
    ;;
  2)
    rm -f "\$HOME/client-certs/acme-\$DOMAIN.crt" "\$HOME/client-certs/acme-\$DOMAIN.key"
    sudo step ca certificate "client.\$DOMAIN" "\$HOME/client-certs/acme-\$DOMAIN.crt" "\$HOME/client-certs/acme-\$DOMAIN.key" \
      --provisioner acme --ca-url "https://\$SERVER_IP:9000" --root "\$HOME/client-certs/ACMERootCA.pem" --standalone --force
    sudo chown "\$USER":"\$USER" "\$HOME/client-certs/acme-\$DOMAIN.crt" "\$HOME/client-certs/acme-\$DOMAIN.key"
    openssl x509 -in "\$HOME/client-certs/acme-\$DOMAIN.crt" -noout -dates
    ;;
  3)
    MTLS_DIR="\$HOME/client-certs/mtls"
    echo "--- (a) Missing client cert (expect REFUSED) ---"
    curl -sk -o /dev/null -w "HTTP %{http_code}\n" "https://upload.\$DOMAIN/" || echo "Connection refused at TLS handshake"
    echo "--- (b) Untrusted rogue CA cert (expect REFUSED) ---"
    curl -sk --cert "\$MTLS_DIR/rogue-client.crt" --key "\$MTLS_DIR/rogue-client.key" -o /dev/null -w "HTTP %{http_code}\n" "https://upload.\$DOMAIN/" || echo "Connection refused at TLS handshake"
    if [[ -f "\$MTLS_DIR/branch1-valid.crt" ]]; then
      echo "--- (c) Valid branch client cert (expect 200 ACCEPTED) ---"
      curl -s --cert "\$MTLS_DIR/branch1-valid.crt" --key "\$MTLS_DIR/branch1-valid.key" -X POST -d "sample_id=DEMO-01&payload=synthetic" "https://upload.\$DOMAIN/"
      echo "--- (d) Revoked branch client cert (expect REFUSED) ---"
      curl -sk --cert "\$MTLS_DIR/branch-revoked.crt" --key "\$MTLS_DIR/branch-revoked.key" -o /dev/null -w "HTTP %{http_code}\n" "https://upload.\$DOMAIN/" || echo "Connection refused"
      echo "--- (e) Expired branch client cert (expect REFUSED) ---"
      curl -sk --cert "\$MTLS_DIR/branch-expired.crt" --key "\$MTLS_DIR/branch-expired.key" -o /dev/null -w "HTTP %{http_code}\n" "https://upload.\$DOMAIN/" || echo "Connection refused"
      echo "--- (f) Wrong-type serverAuth cert used as client (expect 403 REFUSED) ---"
      curl -sk --cert "\$MTLS_DIR/wildcard-\$DOMAIN.crt" --key "\$MTLS_DIR/wildcard-\$DOMAIN.key" -w "\nHTTP %{http_code}\n" "https://upload.\$DOMAIN/"
    else
      echo "Note: Run 'scp -P \$SSH_PORT \${SERVER_USER}@\${SERVER_IP}:~/pki/mtls-samples/* ~/client-certs/mtls/' first."
    fi
    ;;
  4)
    curl -fsSL "http://\$SERVER_IP/crl/dvsubca.crl" -o "\$HOME/client-certs/revoked_list.crl"
    openssl crl -in "\$HOME/client-certs/revoked_list.crl" -noout -text | head -n 20
    openssl s_client -connect "\$SERVER_IP:443" -servername "www.\$DOMAIN" < /dev/null 2>/dev/null | openssl x509 -out "\$HOME/client-certs/server-leaf.crt"
    openssl s_client -connect "\$SERVER_IP:443" -servername "local-demo.test" < /dev/null 2>/dev/null | openssl x509 -out "\$HOME/client-certs/local-demo-leaf.crt"
    echo "--- Live OCSP: www.\$DOMAIN (expect good) ---"
    openssl ocsp -CAfile "\$HOME/client-certs/RootCA.pem" -issuer "\$HOME/client-certs/dvsubca.crt" \
      -url "http://\$SERVER_IP:8888" -cert "\$HOME/client-certs/server-leaf.crt"
    echo "--- Live OCSP: local-demo.test (expect revoked) ---"
    openssl ocsp -CAfile "\$HOME/client-certs/RootCA.pem" -issuer "\$HOME/client-certs/dvsubca.crt" \
      -url "http://\$SERVER_IP:8888" -cert "\$HOME/client-certs/local-demo-leaf.crt"
    ;;
  5)
    TMPD=\$(mktemp -d)
    curl -fsSL "https://portal.\$DOMAIN/reports/report-1001.pdf" -o "\$TMPD/r1.pdf"
    curl -fsSL "https://portal.\$DOMAIN/reports/report-1001.pdf.p7s" -o "\$TMPD/r1.p7s"
    curl -fsSL "https://portal.\$DOMAIN/reports/report-1001-tampered.pdf" -o "\$TMPD/r1_bad.pdf"
    cat "\$HOME/client-certs/dvsubca.crt" "\$HOME/client-certs/ovsubca.crt" "\$HOME/client-certs/RootCA.pem" > "\$TMPD/chain.pem"
    echo "--- (a) Genuine report ---"
    openssl cms -verify -binary -in "\$TMPD/r1.p7s" -inform DER -content "\$TMPD/r1.pdf" -CAfile "\$TMPD/chain.pem" -out /dev/null
    echo "--- (b) Tampered report (expect Failure) ---"
    openssl cms -verify -binary -in "\$TMPD/r1.p7s" -inform DER -content "\$TMPD/r1_bad.pdf" -CAfile "\$TMPD/chain.pem" -out /dev/null || echo "Tampered PDF rejected as expected!"
    echo "--- (c) Revoked-signer report (CRL check via Doctor Portal) ---"
    curl -s -X POST -d "sample_case=revoked" "https://doctor.\$DOMAIN/" | grep -oE "FLAGGED[^<]*" || true
    rm -rf "\$TMPD"
    ;;
  6)
    export SSLKEYLOGFILE="\$HOME/client-certs/sslkeys.log"
    echo "SSLKEYLOGFILE=\$SSLKEYLOGFILE"
    BROWSER=\$(command -v firefox-esr || command -v firefox || command -v librewolf)
    "\$BROWSER" "https://portal.\$DOMAIN/" &
    ;;
  7)
    echo "--- ECC P-256 Parameters ---"
    openssl ec -in "\$HOME/client-certs/ecc-\$DOMAIN.key" -text -noout
    echo "--- RSA 2048 Public Key ---"
    openssl rsa -in "\$HOME/client-certs/rsa-\$DOMAIN.key" -pubout | openssl rsa -pubin -text -noout
    ;;
  8)
    echo "Sending 25 rapid 404 probes to \$SERVER_IP (check Server UFW status after)..."
    for i in \$(seq 1 25); do
      curl -sk -o /dev/null -w "%{http_code} " "https://\$SERVER_IP/probe-\$i"
    done
    echo ""
    ;;
  9)
    curl -fsSL "http://\$SERVER_IP/crl/dvsubca.crl" -o "\$HOME/client-certs/revoked_list.crl"
    BROWSER=\$(command -v firefox-esr || command -v firefox || command -v librewolf)
    "\$BROWSER" "https://local-demo.test" &
    ;;
  10)
    read -rp "Enter issued FQDN (e.g. newsub.\$DOMAIN): " ISSUED
    [[ -z "\$ISSUED" ]] && { echo "No FQDN given."; exit 1; }
    getent hosts "\$ISSUED" || { echo "  !! \$ISSUED does not resolve."; exit 1; }
    openssl s_client -connect "\$ISSUED:443" -servername "\$ISSUED" -CAfile /etc/ssl/certs/ca-certificates.crt -verify_return_error < /dev/null 2>/dev/null | \
        grep -E "subject=|issuer=|Verify return code|Verification"
    curl -Is "https://\$ISSUED" | head -n 5
    BROWSER=\$(command -v firefox-esr || command -v firefox || command -v librewolf)
    "\$BROWSER" "https://\$ISSUED" &
    ;;
  11)
    echo "--- SSH Port 22 vs Port \$SSH_PORT ---"
    nc -zv -w 2 "\$SERVER_IP" 22 || echo "Port 22 refused/blocked as expected"
    nc -zv -w 2 "\$SERVER_IP" "\$SSH_PORT"
    if command -v nmap &>/dev/null; then
      echo "--- Nmap TCP Service Scan (-sS -sV) ---"
      sudo nmap -sS -sV -p 22,53,80,443,"\$SSH_PORT",8888,8889,8890,9000 "\$SERVER_IP"
      echo "--- Nmap UDP DNS Scan (-sU -p 53) ---"
      sudo nmap -sU -p 53 "\$SERVER_IP"
    fi
    ;;
  12)
    if command -v hping3 &>/dev/null; then
      echo "--- Safe Rate-Limited Non-Spoofed SYN Burst (100 pkt/s, 1s, no --flood) ---"
      sudo hping3 -S -p 443 --interval u10000 -c 100 "\$SERVER_IP"
      echo "--- Safe Rate-Limited Spoofed SYN Burst (fake source .200, 100 pkt/s, 1s) ---"
      sudo hping3 -S -p 443 --interval u10000 -c 100 -a "${SO1}.${SO2}.${SO3}.200" "\$SERVER_IP"
      echo "Check /var/log/suricata/fast.log on Server VM for SID:1000001 alerts!"
    else
      echo "hping3 not installed. Install with: sudo apt install -y hping3"
    fi
    ;;
  13)
    /usr/local/bin/pki-client-install
    ;;
  *)
    echo "Invalid option."
    ;;
esac
EOF
chmod +x "$HOME/client-certs/viva_demo.sh"

echo ""
echo -e "${GREEN}=================================================================${NC}"
echo -e "${GREEN}   CLIENT VM SETUP v8 COMPLETED (FULL SPEC COMPLIANCE + SPLITDNS) ${NC}"
echo -e "${GREEN}=================================================================${NC}"
echo "  - NAT Interface (${NAT_DEV:-auto}):   Internet + upstream DNS preserved"
echo "  - Host-Only Interface (${HO_DEV:-eth1}): ${CLIENT_IP}/24 (never-default=yes)"
echo "  - Split-DNS (dnsmasq):          *.${DOMAIN} -> ${SERVER_IP} | Internet -> upstream/8.8.8.8"
echo "  - Server Hardened SSH Port:     ${SSH_PORT}"
echo "  - Universal Site Templates:     $HOME/client-certs/templates -> /usr/local/share/pki-templates"
echo "  - Client Cert & Site Installer: /usr/local/bin/pki-client-install (pki-install:// URI active)"
echo "  - Live Viva Demo Helper Menu:   $HOME/client-certs/viva_demo.sh"
echo ""
