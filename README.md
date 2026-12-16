# ACME PKI Infrastructure — CSE487 Track 2 (Section 2, Group 7)

A complete **2-VM PKI, TLS/mTLS, Signed PDF, and Red vs. Blue Security Lab** for **Dhrubotara Diagnostics** (Server VM `192.168.56.3` + Client/Attacker VM `192.168.56.4`, plus optional air-gapped Root CA VM).

> **Interactive Command Hub (`website/`, Vercel-ready):** Enter your `.test` domain (e.g. `dhrubotara.test` or `pulok.test`), IPs, and usernames to copy clean **One-Line Commands** and **Manual Step-by-Step Commands** under **Full Guide**, **Server**, **Client**, **Red vs. Blue**, **Attack**, **Defend**, **Custom Domain**, and **Verify & Viva**.

---

## Complete Project Setup & Simulation (Exact Order)

### Step 0 — VirtualBox Network Prep (Both VMs Powered Off)
- On **Server VM** and **Client VM** -> **Settings -> Network**:
  - **Adapter 1:** NAT (for `apt`/`pip` package downloads)
  - **Adapter 2:** Host-Only Adapter (`192.168.56.0/24`)
- After booting both VMs, confirm connectivity: `ip -4 -br addr && ping -c 2 -W 3 google.com`

### Step 1 — Server VM Setup (`192.168.56.3`)
One-line command to install prerequisites, clone the repo, run the base server setup, and apply the Track 2 v10 upgrade (which also installs PAdES + RFC 3161 TSA via `ReportSigning/setup_report_signing.sh`):
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager && git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure 2>/dev/null || (cd ~/acme-pki-infrastructure && git pull) && cd ~/acme-pki-infrastructure && chmod +x Server/setup_server.sh Upgrade/install_track2_upgrade.sh && ./Server/setup_server.sh && bash Upgrade/install_track2_upgrade.sh
```
View generated passphrases/admin credentials and start watching the live Blue-Team journal:
```bash
sudo cat /root/dhrubotara-lab-secrets.txt && sudo rm -f /var/log/dhrubotara-blue/ca_baseline.json && sudo systemctl reset-failed dhrubotara-blue && sudo systemctl restart dhrubotara-blue && sudo journalctl -fu dhrubotara-blue
```

### Step 2 — Optional Offline Root CA Ceremony (`RootCA/root_ceremony.sh`)
Skip in standard 2-VM mode (root key stays locked `chmod 000` on Server). If using a separate air-gapped Root VM (no network adapter):
```bash
# Server VM:
sudo bash ~/acme-pki-infrastructure/RootCA/root_ceremony.sh export-from-server /media/sf_root-transfer
# Air-gapped Root VM:
sudo bash RootCA/root_ceremony.sh import /media/sf_root-transfer/rootca-transfer-*.tar && sudo bash RootCA/root_ceremony.sh gen-crl
# Back on Server VM:
sudo bash ~/acme-pki-infrastructure/RootCA/root_ceremony.sh install-crl /media/sf_root-transfer/rootca.crl
```

### Step 3 — Client VM Setup (`192.168.56.4`)
One-line command to install prerequisites, configure split-DNS + trust anchors + ACME + mTLS + `viva_demo.sh`, and prepare attacker tools (replace `dhrubotara.test` with your `.test` domain):
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager firefox-esr && git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure 2>/dev/null || (cd ~/acme-pki-infrastructure && git pull) && cd ~/acme-pki-infrastructure && chmod +x Client/setup_client.sh RedBlue/attacker/setup_attacker.sh && ./Client/setup_client.sh && cd RedBlue/attacker && DOMAIN=dhrubotara.test ./setup_attacker.sh
```
- Log out and log back in once after setup finishes.

### Step 4 — Verify Controls & Interactive Viva Checks (Client VM)
```bash
dig portal.dhrubotara.test +short && curl -sI https://dhrubotara.test/home.html | head -n 3 && openssl s_client -connect portal.dhrubotara.test:443 -servername portal.dhrubotara.test -tls1_3 -status </dev/null 2>/dev/null | grep -E "Protocol|Verify return code|OCSP Response Status|Cert Status" && ~/client-certs/viva_demo.sh
```

### Step 5 — Run 2-VM Red vs. Blue Simulation & Purple Report
Full guide: [`Guides/2VM_Setup_and_RedBlue_Attack_Guide.md`](./Guides/2VM_Setup_and_RedBlue_Attack_Guide.md)
```bash
# [1. Server VM] Build red-kit.tar for your domain
cd ~/acme-pki-infrastructure/RedBlue/defender && DOMAIN=dhrubotara.test ./make_red_kit.sh

# [2. Client VM] Pull red-kit.tar (SSH port 3000), open SOC, and run 18-scenario campaign
scp -P 3000 <server_user>@192.168.56.3:red-kit.tar ~/ && tar -xf ~/red-kit.tar -C ~ && ~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain dhrubotara.test --kit ~/red-kit --interactive

# [3. Client VM -> Server VM] Upload red results, run RB-18 insider drill & build Purple HTML report
scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/
# (On Server VM:)
cd ~/acme-pki-infrastructure/RedBlue/defender && ./insider_drill.sh && python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html

# [4. Client VM] Cleanup test keys after exercise
shred -u ~/red-kit/*/*.key 2>/dev/null || true && rm -rf ~/red-kit ~/red-kit.tar ~/red-results
```

---

## Core Scripts

| Script | Role | Where |
| --- | --- | --- |
| [`Server/setup_server.sh`](./Server/setup_server.sh) | DNS, Root/DV/OV/EV CAs, Apache TLS/mTLS, portals, OCSP, step-ca, SSH:3000, UFW, Suricata | Server |
| [`Upgrade/install_track2_upgrade.sh`](./Upgrade/install_track2_upgrade.sh) | `pki-approval`, `ssl:info` logs, PAdES + TSA, `blue_team.py`, SOC `/soc/`, `~/redblue` | Server |
| [`ReportSigning/setup_report_signing.sh`](./ReportSigning/setup_report_signing.sh) | Called by upgrade: PAdES PDF signing, TSA (`:8318`), `verify-pdf.php` | Server |
| [`RootCA/root_ceremony.sh`](./RootCA/root_ceremony.sh) | Optional offline Root CA export, import, and root CRL ceremony | Server / Root VM |
| [`Client/setup_client.sh`](./Client/setup_client.sh) | Split-DNS, OS/browser trust, live OCSP, ACME, mTLS, `pki-install://`, `viva_demo.sh` | Client |
| [`RedBlue/attacker/setup_attacker.sh`](./RedBlue/attacker/setup_attacker.sh) | Installs `red_team.py`, `pyhanko`, and rogue CA certs | Client (Attacker) |
| [`RedBlue/defender/make_red_kit.sh`](./RedBlue/defender/make_red_kit.sh) | Builds `~/red-kit.tar` with lab-only test credentials | Server |
| [`RedBlue/defender/insider_drill.sh`](./RedBlue/defender/insider_drill.sh) | `RB-18` out-of-policy cert auto-revocation drill | Server |

---

## Important URLs & Ports (`<domain>` = `dhrubotara.test` or your chosen `.test`)

| Endpoint | Port | Purpose |
| --- | --- | --- |
| `https://<domain>/index.php` | `443` | CA Admin Portal & WebCrypto CSR |
| `https://portal.<domain>/` & `/reports/pades/` | `443` | Patient Portal & PAdES PDFs |
| `https://doctor.<domain>/verify-pdf.php` | `443` | Doctor PDF Verifier & Forged Bulletin |
| `https://upload.<domain>/` | `443` | Mutual TLS Branch Upload |
| `https://<domain>/soc/` | `443` | Live Blue-Team SOC Dashboard |
| `http://192.168.56.3:8888–8890` & `:9000` | `8888–9000` | OCSP Responders & `step-ca` ACME |
| `ssh -p 3000 <user>@192.168.56.3` | `3000` | Hardened SSH (Port 22 closed) |

---

## Report, Credits & AI Disclosure (Group 7)

- **Report & Overleaf Files:** [`Report/`](./Report) ([`Report/main.pdf`](./Report/main.pdf), [`Report/CSE487_Track2_Overleaf.zip`](./Report/CSE487_Track2_Overleaf.zip))
- **Equal Team Credits (20% Each):**
  - **Pulok Akibuzzaman (`2023-3-60-051`)** — Server PKI (`setup_server.sh`), BIND9, Apache TLS/mTLS, SSH:3000, Command Hub website & integration (20%)
  - **Nusrat Rahman Aurna (`2023-3-60-057`)** — Client split-DNS (`setup_client.sh`), OS/browser trust, live OCSP, `step-ca` ACME & `viva_demo.sh` verification (20%)
  - **Tirtho Das (`2023-1-60-052`)** — 2-VM Red vs. Blue exercise (`setup_attacker.sh`, `make_red_kit.sh`, `blue_team.py`, SOC), UFW/Suricata & Purple report (20%)
  - **Faria Tasnim Era (`2023-1-60-080`)** — STRIDE threat model, attack trees, PAdES + RFC 3161 TSA PDF signing/verifier, Legal & Ethical analysis (20%)
  - **Ibna Jiam (`2023-3-60-166`)** — CA Portal 4-tab UI, WebCrypto CSR, Argon2id/lockout, `pki-approval` AI guard, Standards gaps, Adaptation & Report (20%)
- **AI Assistance Disclosure (Form B):** Built and verified with assistance from **Gemini (Google)** and **Claude (Anthropic)**; zero private keys, passphrases, or real personal data were shared with any AI tool.
