# ACME PKI Infrastructure — CSE487 Track 2 (Section 2, Group 7)

A complete **2-VM PKI, TLS/mTLS, Signed PDF, and Red vs. Blue Security Lab** for **Dhrubotara Diagnostics** (Server VM `192.168.56.3` + Client/Attacker VM `192.168.56.4`, plus optional powered-off Root CA VM).

> **Interactive Command Website (`website/`):** Enter your domain (e.g., `dhrubotara.test` or `pulok.test`), IPs, and usernames to copy ready-to-run commands under **Server**, **Client**, **Attack**, **Defend**, **Custom Domain**, and **Verify & Viva**.

---

## Quick Start (Copy & Paste)

### 1. Server VM (`192.168.56.3`)
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager
git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure
cd ~/acme-pki-infrastructure
chmod +x Server/setup_server.sh Upgrade/install_track2_upgrade.sh
./Server/setup_server.sh
bash Upgrade/install_track2_upgrade.sh
```
- View generated passphrases/admin password: `sudo cat /root/dhrubotara-lab-secrets.txt`
- Watch live Blue Team logs: `sudo journalctl -fu dhrubotara-blue`

### 2. Client VM (`192.168.56.4`)
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager
git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure
cd ~/acme-pki-infrastructure
chmod +x Client/setup_client.sh
./Client/setup_client.sh
```
- Log out and log back in once after setup finishes.
- Run interactive client tests: `~/client-certs/viva_demo.sh`

### 3. 2-VM Red vs. Blue Exercise (Full Guide: [`Guides/2VM_Setup_and_RedBlue_Attack_Guide.md`](./Guides/2VM_Setup_and_RedBlue_Attack_Guide.md))
```bash
# [Client VM] Setup attacker tools for your domain (replace dhrubotara.test if using another .test domain)
cd ~/acme-pki-infrastructure/RedBlue/attacker && DOMAIN=dhrubotara.test ./setup_attacker.sh

# [Server VM] Build red kit
cd ~/acme-pki-infrastructure/RedBlue/defender && DOMAIN=dhrubotara.test ./make_red_kit.sh

# [Client VM] Pull red-kit.tar (SSH port 3000) & run 18-scenario campaign
scp -P 3000 <server_user>@192.168.56.3:red-kit.tar ~/ && tar -xf ~/red-kit.tar -C ~
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain dhrubotara.test --kit ~/red-kit --interactive

# [Client VM -> Server VM] Upload results, run RB-18 insider drill & generate purple report
scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/   # on Client
~/redblue/defender/insider_drill.sh                                                # on Server
python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html
```

---

## Core Scripts

| Script | Role | Where |
| --- | --- | --- |
| [`Server/setup_server.sh`](./Server/setup_server.sh) | DNS, Root/DV/OV/EV CAs, Apache TLS/mTLS, portals, OCSP, step-ca, SSH:3000, UFW, Suricata | Server |
| [`Upgrade/install_track2_upgrade.sh`](./Upgrade/install_track2_upgrade.sh) | `pki-approval`, `ssl:info` logs, PAdES + TSA, `blue_team.py`, SOC `/soc/`, `~/redblue` | Server |
| [`ReportSigning/setup_report_signing.sh`](./ReportSigning/setup_report_signing.sh) | Called by upgrade: PAdES PDF signing, TSA (`:8318`), `verify-pdf.php` | Server |
| [`RootCA/root_ceremony.sh`](./RootCA/root_ceremony.sh) | Offline Root CA export, import, and root CRL ceremony | Server / Root VM |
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

- **Report & Overleaf Files:** [`Report/`](./Report) ([`Report/CSE487_Track2_Overleaf.zip`](./Report/CSE487_Track2_Overleaf.zip), [`Report/CSE487_Track2_Final_Report_v10_placeholders.pdf`](./Report/CSE487_Track2_Final_Report_v10_placeholders.pdf))
- **Equal Team Credits (20% Each):**
  - **Pulok Akibuzzaman (`2023-3-60-051`)** — Server PKI (`setup_server.sh`), BIND9, Apache TLS/mTLS, SSH:3000, Command Hub website & integration (20%)
  - **Nusrat Rahman Aurna (`2023-3-60-057`)** — Client split-DNS (`setup_client.sh`), OS/browser trust, live OCSP, `step-ca` ACME & `viva_demo.sh` verification (20%)
  - **Tirtho Das** — 2-VM Red vs. Blue exercise (`setup_attacker.sh`, `make_red_kit.sh`, `blue_team.py`, SOC), UFW/Suricata & Purple report (20%)
  - **Faria Tasnim Era** — STRIDE threat model, attack trees, PAdES + RFC 3161 TSA PDF signing/verifier, Legal & Ethical analysis (20%)
  - **Ibna Jiam** — CA Portal 4-tab UI, WebCrypto CSR, Argon2id/lockout, `pki-approval` AI guard, Standards gaps, Adaptation & Report (20%)
- **AI Assistance Disclosure (Form B):** Built and verified with assistance from **Gemini (Google)** and **Claude (Anthropic)**; zero private keys, passphrases, or real personal data were shared with any AI tool.
