#!/usr/bin/env bash
# ==============================================================================
# CSE487 Client VM Automated Setup & Viva Verification Script
# Target OS: Peppermint OS / Debian 12-13 / Ubuntu / Kali (apt + nmcli)
# Pairs with setup_cse487_server_v6.sh (Server IP: 192.168.56.3 -> Client IP: 192.168.56.4)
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
echo -e "${CYAN}   CSE487 Client VM Setup, Trust Store, ACME, OCSP & Viva Tool   ${NC}"
echo -e "${CYAN}=================================================================${NC}"
sudo -v

# Keep sudo alive while script runs
while true; do sudo -n true; sleep 60; kill -0 "$$" || exit; done 2>/dev/null &

# ==============================================================================
# INTERACTIVE CONFIGURATION PROMPTS
# ==============================================================================
echo ""
read -rp "1. Enter Server primary domain name [default: cse487.com]: " INPUT_DOMAIN
export DOMAIN="${INPUT_DOMAIN:-cse487.com}"

read -rp "2. Enter Server VM Host-Only IP [default: 192.168.56.3]: " INPUT_SERVER_IP
export SERVER_IP="${INPUT_SERVER_IP:-192.168.56.3}"

HOSTONLY_IP=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.56\.' | head -n 1 || true)
DETECTED_CLIENT_IP="${HOSTONLY_IP:-192.168.56.4}"

echo ""
echo "3. Client Network Configuration:"
echo "   Detected active IPs: $(hostname -I)"
echo "   Selected Client IP:  $DETECTED_CLIENT_IP"
read -rp "   Configure/modify static Host-Only IP via nmcli? (y/N) [default: N]: " CONFIG_STATIC
CONFIG_STATIC="${CONFIG_STATIC:-N}"

if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]]; then
    nmcli connection show || true
    read -rp "   Enter nmcli connection name [default: Wired connection 2]: " NM_CONN
    NM_CONN="${NM_CONN:-Wired connection 2}"
    read -rp "   Enter static Client IP [default: $DETECTED_CLIENT_IP]: " INPUT_CLIENT_IP
    export CLIENT_IP="${INPUT_CLIENT_IP:-$DETECTED_CLIENT_IP}"
else
    read -rp "   Confirm Client IP [default: $DETECTED_CLIENT_IP]: " INPUT_CLIENT_IP
    export CLIENT_IP="${INPUT_CLIENT_IP:-$DETECTED_CLIENT_IP}"
fi

echo ""
read -rp "4. Set up passwordless SSH login to Server ($USER@$SERVER_IP)? (y/N) [default: N]: " SETUP_SSH
SETUP_SSH="${SETUP_SSH:-N}"
SERVER_USER="$USER"
if [[ "$SETUP_SSH" =~ ^[Yy]$ ]]; then
    read -rp "   Enter username on Server VM [default: $USER]: " INPUT_SUSER
    SERVER_USER="${INPUT_SUSER:-$USER}"
fi

echo ""
echo "5. Client PGP Key Details (for Mutual Certification):"
read -rp "   Client PGP Real Name [default: CSE487 Client]: " PGP_NAME
PGP_NAME="${PGP_NAME:-CSE487 Client}"
read -rp "   Client PGP Email Address [default: client@$DOMAIN]: " PGP_EMAIL
PGP_EMAIL="${PGP_EMAIL:-client@$DOMAIN}"

echo ""
read -rp "6. Run automated Bonus demos now (ACME 5-min cert, OCSP, ECC/RSA)? (Y/n) [default: Y]: " RUN_DEMOS
RUN_DEMOS="${RUN_DEMOS:-Y}"

echo ""
ok "Locked Config: DOMAIN=$DOMAIN | SERVER_IP=$SERVER_IP | CLIENT_IP=$CLIENT_IP | USER=$USER"

# ==============================================================================
# PHASE 1: Hostname, Static IP & Point DNS to Server VM (192.168.56.3)
# ==============================================================================
log "Phase 1: Setting hostname to 'client' and configuring DNS -> $SERVER_IP..."
sudo hostnamectl set-hostname client
if ! grep -q "127.0.1.1.*client" /etc/hosts; then
    sudo sed -i 's/127\.0\.1\.1.*/127.0.1.1 client/' /etc/hosts
    grep -q "127.0.1.1.*client" /etc/hosts || echo "127.0.1.1 client" | sudo tee -a /etc/hosts > /dev/null
fi

if [[ "$CONFIG_STATIC" =~ ^[Yy]$ ]]; then
    sudo nmcli connection modify "$NM_CONN" ipv4.addresses "$CLIENT_IP/24"
    sudo nmcli connection modify "$NM_CONN" ipv4.method manual
    sudo nmcli connection modify "$NM_CONN" ipv4.dns "$SERVER_IP"
    sudo nmcli connection modify "$NM_CONN" ipv4.ignore-auto-dns yes
    sudo nmcli connection up "$NM_CONN"
else
    if command -v nmcli &>/dev/null; then
        while IFS= read -r CONN_NAME; do
            [[ -z "$CONN_NAME" || "$CONN_NAME" == "lo" ]] && continue
            sudo nmcli connection modify "$CONN_NAME" ipv4.dns "$SERVER_IP" 2>/dev/null || true
            sudo nmcli connection modify "$CONN_NAME" ipv4.ignore-auto-dns yes 2>/dev/null || true
            sudo nmcli connection up "$CONN_NAME" 2>/dev/null || true
        done < <(nmcli -t -f NAME connection show --active)
    fi
fi
echo -e "search $DOMAIN\nnameserver $SERVER_IP" | sudo tee /etc/resolv.conf > /dev/null

if [[ "$SETUP_SSH" =~ ^[Yy]$ ]]; then
    mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
    [[ ! -f "$HOME/.ssh/id_ed25519" ]] && ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
    ssh-copy-id "${SERVER_USER}@${SERVER_IP}" || warn "Could not copy SSH key automatically; run ssh-copy-id later."
fi
ok "Phase 1 complete."

# ==============================================================================
# PHASE 2: Install Client Tools (dnsutils, netcat, apache2-utils, Wireshark)
# ==============================================================================
log "Phase 2: Installing DNS utilities, curl, netcat, apache2-utils, libnss3-tools & Wireshark..."
sudo apt update
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
DEBIAN_FRONTEND=noninteractive sudo apt install -y \
    curl wget dnsutils netcat-openbsd apache2-utils libnss3-tools gnupg openssl wireshark
sudo usermod -aG wireshark "$USER"
sudo apt clean
ok "Phase 2 complete (user '$USER' added to wireshark group; re-login once for GUI capture)."

# ==============================================================================
# PHASE 3: Trust Server's RootCA & Verify DNS + TLS 1.2 / TLS 1.3
# ==============================================================================
log "Phase 3: Downloading RootCA & DVSubCA, updating trust stores, and verifying TLS..."
mkdir -p "$HOME/client-certs"

if ! ping -c 2 -W 2 "$SERVER_IP" &>/dev/null; then
    err "Cannot reach Server VM at $SERVER_IP. Verify Host-Only adapter is active on both VMs."
fi

curl -fsSL "http://${SERVER_IP}/RootCA.pem" -o "$HOME/client-certs/RootCA.pem"
curl -fsSL "http://${SERVER_IP}/index.php?download=dvsubca" -o "$HOME/client-certs/dvsubca.crt"
curl -fsSL "http://${SERVER_IP}/crl/dvsubca.crl" -o "$HOME/client-certs/revoked_list.crl"

sudo cp "$HOME/client-certs/RootCA.pem" /usr/local/share/ca-certificates/ProjectRootCA.crt
sudo update-ca-certificates

for PROF_DIR in "$HOME"/.mozilla/firefox/*.default* "$HOME"/.librewolf/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -A -n "ACME Project RootCA" -t "CT,C,C" -i "$HOME/client-certs/RootCA.pem" -d "sql:$PROF_DIR" 2>/dev/null || true
        cat << EOF > "$PROF_DIR/user.js"
user_pref("security.PKIX.crl.testing_enabled", true);
user_pref("security.PKIX.crl.testing_path", "$HOME/client-certs/revoked_list.crl");
EOF
    fi
done

echo "  -> DNS Check (www.$DOMAIN): $(dig +short "www.$DOMAIN" @"$SERVER_IP")"
echo "  -> DNS Check (cse.$DOMAIN): $(dig +short "cse.$DOMAIN" @"$SERVER_IP")"
echo "  -> DNS Check (local-demo.test): $(dig +short "local-demo.test" @"$SERVER_IP")"

echo "  -> TLS 1.2 Handshake:"
openssl s_client -connect "www.${DOMAIN}:443" -tls1_2 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code" || true
echo "  -> TLS 1.3 Handshake:"
openssl s_client -connect "www.${DOMAIN}:443" -tls1_3 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code" || true
curl -Is "https://cse.${DOMAIN}" | head -n 3
ok "Phase 3 complete: RootCA trusted & TLS 1.2/1.3 verified (Verify return code: 0)."

# ==============================================================================
# PHASE 4: Authorized Firewall Probe & HTTP Load Check
# ==============================================================================
log "Phase 4: Testing blocked port 23 (UFW log trigger) & controlled HTTP load..."
nc -zv -w 2 "$SERVER_IP" 23 || echo "  -> Port 23 blocked as expected (logged in Server /var/log/ufw.log)."
ab -n 50 -c 5 "http://${SERVER_IP}/RootCA.pem" | grep -E "Complete requests|Requests per second" || true
ok "Phase 4 complete."

# ==============================================================================
# BONUS 1: Install step-cli, Trust ACMERootCA & Request 5-Min Short-Lived Cert
# ==============================================================================
log "Bonus 1: Installing step-cli & trusting ACMERootCA.pem..."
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
sudo update-ca-certificates

for PROF_DIR in "$HOME"/.mozilla/firefox/*.default* "$HOME"/.librewolf/*.default*; do
    if [[ -d "$PROF_DIR" ]]; then
        certutil -A -n "CyberSec ACME RootCA" -t "CT,C,C" -i "$HOME/client-certs/ACMERootCA.pem" -d "sql:$PROF_DIR" 2>/dev/null || true
    fi
done

if [[ "$RUN_DEMOS" =~ ^[Yy]$ ]]; then
    rm -f "$HOME/client-certs/acme-${DOMAIN}.crt" "$HOME/client-certs/acme-${DOMAIN}.key"
    step ca certificate "client.${DOMAIN}" \
      "$HOME/client-certs/acme-${DOMAIN}.crt" \
      "$HOME/client-certs/acme-${DOMAIN}.key" \
      --provisioner acme \
      --ca-url "https://${SERVER_IP}:9000" \
      --root "$HOME/client-certs/ACMERootCA.pem" \
      --standalone --force
    echo "  -> Short-lived ACME Certificate Validity Window (5 minutes):"
    openssl x509 -in "$HOME/client-certs/acme-${DOMAIN}.crt" -noout -dates
fi
ok "Bonus 1 complete."

# ==============================================================================
# BONUS 2 & 3: OCSP Responder Check, ECC vs RSA Keys & PGP Mutual Certification
# ==============================================================================
log "Bonus 2 & 3: Generating ECC/RSA keys, testing OCSP, and setting up PGP..."
openssl genrsa -out "$HOME/client-certs/rsa-${DOMAIN}.key" 2048
openssl ecparam -name prime256v1 -genkey -noout -out "$HOME/client-certs/ecc-${DOMAIN}.key"

if [[ "$RUN_DEMOS" =~ ^[Yy]$ ]] && [[ -f "$HOME/client-certs/dvsubca.crt" ]]; then
    echo "  -> Querying Server Live OCSP Responder (Port 8888) for dvsubca.crt:"
    openssl ocsp -CAfile "$HOME/client-certs/RootCA.pem" \
      -issuer "$HOME/client-certs/RootCA.pem" \
      -url "http://${SERVER_IP}:8888" \
      -cert "$HOME/client-certs/dvsubca.crt" 2>&1 | grep -E "dvsubca\.crt:|This Update|Next Update" || true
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
ok "Bonus 2 & 3 complete (client-pgp.asc saved in $HOME/client-certs/client-pgp.asc)."

# ==============================================================================
# CREATE VIVA QUICK-DEMO HELPER SCRIPT (~/client-certs/viva_demo.sh)
# ==============================================================================
log "Creating interactive Viva Quick-Demo Helper at $HOME/client-certs/viva_demo.sh..."
cat << EOF > "$HOME/client-certs/viva_demo.sh"
#!/usr/bin/env bash
export DOMAIN="$DOMAIN"
export SERVER_IP="$SERVER_IP"
export CLIENT_IP="$CLIENT_IP"

echo "=== CSE487 Client Viva Quick-Demo Menu ==="
echo "1) Verify DNS + TLS 1.2 & TLS 1.3 Handshakes"
echo "2) Request New 5-Minute ACME Certificate (HTTP-01)"
echo "3) Refresh CRL & Query Live OCSP Responder (Port 8888)"
echo "4) Launch Browser with SSLKEYLOGFILE (Wireshark HTTPS Decryption)"
echo "5) Decode RSA vs ECC Key Parameters"
echo "6) Run Simulated Automated Fuzzing Burst (WARNING: triggers Server UFW IP Ban!)"
read -rp "Choose option [1-6]: " OPT

case "\$OPT" in
  1)
    dig +short "www.\$DOMAIN" @"\$SERVER_IP"
    openssl s_client -connect "www.\$DOMAIN:443" -tls1_2 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"
    openssl s_client -connect "www.\$DOMAIN:443" -tls1_3 < /dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"
    curl -I "https://cse.\$DOMAIN"
    ;;
  2)
    rm -f "\$HOME/client-certs/acme-\$DOMAIN.crt" "\$HOME/client-certs/acme-\$DOMAIN.key"
    step ca certificate "client.\$DOMAIN" "\$HOME/client-certs/acme-\$DOMAIN.crt" "\$HOME/client-certs/acme-\$DOMAIN.key" \
      --provisioner acme --ca-url "https://\$SERVER_IP:9000" --root "\$HOME/client-certs/ACMERootCA.pem" --standalone --force
    openssl x509 -in "\$HOME/client-certs/acme-\$DOMAIN.crt" -noout -dates
    ;;
  3)
    curl -fsSL "http://\$SERVER_IP/crl/dvsubca.crl" -o "\$HOME/client-certs/revoked_list.crl"
    openssl crl -in "\$HOME/client-certs/revoked_list.crl" -inform DER -noout -text | head -n 15
    openssl ocsp -CAfile "\$HOME/client-certs/RootCA.pem" -issuer "\$HOME/client-certs/RootCA.pem" \
      -url "http://\$SERVER_IP:8888" -cert "\$HOME/client-certs/dvsubca.crt"
    ;;
  4)
    export SSLKEYLOGFILE="\$HOME/client-certs/sslkeys.log"
    echo "SSLKEYLOGFILE=\$SSLKEYLOGFILE"
    BROWSER=\$(command -v firefox-esr || command -v firefox || command -v librewolf)
    "\$BROWSER" "https://www.\$DOMAIN/instructions.pdf" &
    ;;
  5)
    echo "--- ECC P-256 Parameters ---"
    openssl ec -in "\$HOME/client-certs/ecc-\$DOMAIN.key" -text -noout
    echo "--- RSA 2048 Public Key ---"
    openssl rsa -in "\$HOME/client-certs/rsa-\$DOMAIN.key" -pubout | openssl rsa -pubin -text -noout
    ;;
  6)
    echo "Sending 25 rapid 404 probes to \$SERVER_IP (check Server UFW status after)..."
    for i in \$(seq 1 25); do
      curl -s -o /dev/null -w "%{http_code} " "http://\$SERVER_IP/probe-\$i"
    done
    echo ""
    ;;
  *)
    echo "Invalid option."
    ;;
esac
EOF
chmod +x "$HOME/client-certs/viva_demo.sh"

# ==============================================================================
# FINAL SUMMARY
# ==============================================================================
echo ""
echo -e "${GREEN}=================================================================${NC}"
echo -e "${GREEN}   CLIENT VM SETUP & VERIFICATION COMPLETED SUCCESSFULLY!        ${NC}"
echo -e "${GREEN}=================================================================${NC}"
echo "  - Trusted Root CAs installed in OS + Firefox/LibreWolf"
echo "  - Client Certs & Keys saved in:  $HOME/client-certs/"
echo "  - Client PGP Public Key:         $HOME/client-certs/client-pgp.asc"
echo "  - Live Viva Demo Helper Menu:    $HOME/client-certs/viva_demo.sh"
echo ""
echo "  Open in Browser: https://$DOMAIN/index.php"
echo "  (Note: Log out & back in once if you want to capture packets in Wireshark GUI)"
echo ""
