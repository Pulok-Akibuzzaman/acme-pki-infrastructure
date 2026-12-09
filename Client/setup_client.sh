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
    curl wget dnsutils netcat-openbsd apache2-utils libnss3-tools gnupg openssl wireshark dnsmasq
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
      "security.OCSP.enabled": 0,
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
read -rp "Choose option [1-12]: " OPT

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
echo "  - Live Viva Demo Helper Menu:   $HOME/client-certs/viva_demo.sh"
echo ""
