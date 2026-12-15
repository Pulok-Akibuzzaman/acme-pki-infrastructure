#!/usr/bin/env bash
# ==============================================================================
# Attacker VM setup — CSE487 Track 2 red team (third VM, host-only 192.168.56.5)
#
# VirtualBox: Adapter 1 NAT (only for this install), Adapter 2 Host-Only.
# After install you may set Adapter 1 to "Not attached" so the attacker can only
# reach the lab network.
#
#   ./setup_attacker.sh                 # installs tools, builds the rogue material
#   tar -xf ~/red-kit.tar -C ~          # kit pushed from the Server VM (make_red_kit.sh)
#   ~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --kit ~/red-kit --interactive
# ==============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOMAIN="${DOMAIN:-dhrubotara.test}"
KIT="${KIT_DIR:-$HOME/red-kit}"
ROGUE="$KIT/rogue"

echo "[STEP] Installing tools"
if command -v apt-get >/dev/null; then
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl curl python3 python3-pip jq >/dev/null
fi
python3 -c "import pyhanko" 2>/dev/null || pip3 install --user --break-system-packages -q "pyhanko>=0.25" \
    || pip3 install --user -q "pyhanko>=0.25"
sudo hostnamectl set-hostname attacker 2>/dev/null || true

echo "[STEP] Installing red-team scripts in ~/redblue"
mkdir -p "$HOME/redblue/attacker"
cp "$HERE/red_team.py" "$HOME/redblue/attacker/"; cp "$HERE/../scenarios.json" "$HOME/redblue/"
[[ -f "$HERE/../purple_report.py" ]] && cp "$HERE/../purple_report.py" "$HOME/redblue/"
chmod +x "$HOME/redblue/attacker/red_team.py"

echo "[STEP] Building rogue material (attacker-made CAs; nothing here is trusted by the lab)"
mkdir -p "$ROGUE"; chmod 700 "$KIT" "$ROGUE"; cd "$ROGUE"
# 1. A look-alike root: same name as the real one, different key
openssl req -x509 -newkey rsa:3072 -nodes -days 60 -keyout lookalike-root.key -out lookalike-root.crt \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Dhrubotara Diagnostics Ltd (Lab PKI)/CN=Dhrubotara Lab Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
leaf() { # name subj ext...
    local n="$1" s="$2"; shift 2
    openssl req -new -newkey rsa:2048 -nodes -keyout "$n.key" -out "$n.csr" -subj "$s" 2>/dev/null
    printf '%s\n' "$@" > "$n.ext"
    openssl x509 -req -in "$n.csr" -CA lookalike-root.crt -CAkey lookalike-root.key -CAcreateserial -days 30 \
        -extfile "$n.ext" -out "$n.crt" 2>/dev/null
    rm -f "$n.csr" "$n.ext"
}
leaf rogue-branch "/O=Dhrubotara Diagnostics Ltd/OU=Branch-99/CN=branch99.$DOMAIN" \
    "keyUsage=critical,digitalSignature" "extendedKeyUsage=clientAuth"
leaf evil-portal "/O=Dhrubotara Diagnostics Ltd/CN=portal.$DOMAIN" \
    "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" "subjectAltName=DNS:portal.$DOMAIN"
leaf lookalike-pathologist "/O=Dhrubotara Diagnostics Ltd/OU=Pathology/CN=Dr. Synthetic Pathologist (PAdES)" \
    "keyUsage=critical,digitalSignature,nonRepudiation" "extendedKeyUsage=1.3.6.1.5.5.7.3.36,emailProtection"
chmod 600 ./*.key
echo "[OK] Attacker ready. Rogue material in $ROGUE"
echo "     Next: on the Server VM run RedBlue/defender/make_red_kit.sh <you>@$(hostname -I | awk '{print $NF}')"
echo "     then: tar -xf ~/red-kit.tar -C ~   (keeps $ROGUE)"
