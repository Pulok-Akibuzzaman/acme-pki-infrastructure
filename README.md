# ACME PKI Infrastructure — Dhrubotara Diagnostics (CSE487 Track 2 • Group 7)

> **Interactive Command Hub (Vercel Website):** Use the `website/` app to enter your domain (e.g. `dhrubotara.test` or `pulok.test`), IPs, and usernames — it generates copy-ready **One-Line** and **Manual** commands under **Server**, **Client**, **Attack**, **Defend**, **Custom Domain**, and **Verify & Viva**.
>
> **Forking to your own repo?** Run `bash set-repo.sh <your-github-user>/<your-repo>` once before pushing so every link and one-line installer points to your repository.

---

## Quick Start (Copy-Paste 2-VM Setup)

In the verified **2-VM Lab**, the **Server VM (`192.168.56.3`)** hosts the PKI, DNS, portals, and Blue Team, while the **Client VM (`192.168.56.4`)** acts as both the Client workstation and the Red Team attacker (plus an optional powered-off **Root CA VM** for offline ceremonies).

### 1. Server VM (`192.168.56.3`) — Setup & Upgrade
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager
git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure
cd ~/acme-pki-infrastructure
chmod +x Server/setup_server.sh Upgrade/install_track2_upgrade.sh
./Server/setup_server.sh
bash Upgrade/install_track2_upgrade.sh
```
> Generated passphrases and portal admin credentials are saved once to `/root/dhrubotara-lab-secrets.txt` (`sudo cat /root/dhrubotara-lab-secrets.txt`).

### 2. Client VM (`192.168.56.4`) — Setup
```bash
sudo apt update && sudo apt install -y git curl ca-certificates network-manager
git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git ~/acme-pki-infrastructure
cd ~/acme-pki-infrastructure
chmod +x Client/setup_client.sh
./Client/setup_client.sh
```
> Log out and log back in once after `setup_client.sh` finishes so `wireshark` and `pki-install://` permissions take effect.

### 3. Run the 2-VM Red vs. Blue Exercise (Detailed Guide: [`Guides/2VM_Setup_and_RedBlue_Attack_Guide.md`](./Guides/2VM_Setup_and_RedBlue_Attack_Guide.md))
```bash
# [CLIENT VM] 1. Install attacker tools for your domain (replace dhrubotara.test if using pulok.test etc.)
cd ~/acme-pki-infrastructure/RedBlue/attacker && DOMAIN=dhrubotara.test ./setup_attacker.sh

# [SERVER VM] 2. Build the lab-only red kit & keep blue-team journal open
cd ~/acme-pki-infrastructure/RedBlue/defender && DOMAIN=dhrubotara.test ./make_red_kit.sh
sudo journalctl -fu dhrubotara-blue

# [CLIENT VM] 3. Pull red-kit.tar over Server SSH port 3000 & run 18-scenario campaign
scp -P 3000 <server_user>@192.168.56.3:red-kit.tar ~/ && tar -xf ~/red-kit.tar -C ~
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain dhrubotara.test --kit ~/red-kit --interactive

# [CLIENT VM -> SERVER VM] 4. Run RB-18 insider drill & generate purple-team HTML report
scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/   # on Client
~/redblue/defender/insider_drill.sh                                                # on Server
python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html
```

---

## What Each Script Does (Server • Client • Attack • Defend)

### Server Scripts
| Script | Purpose | One-Line Command (Run on Server VM) |
| --- | --- | --- |
| [`Server/setup_server.sh`](./Server/setup_server.sh) | Base install: BIND9 DNS, Two-Tier OpenSSL PKI (Root + DV/OV/EV Sub-CAs), Apache2 TLS 1.2/1.3 + HSTS + OCSP Stapling, 4-tab WebCrypto CA Portal, clinical portals, `step-ca` ACME (`:9000`), OCSP (`:8888–8890`), SSH (`:3000`), UFW, Suricata | `bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Server/setup_server.sh)` |
| [`Upgrade/install_track2_upgrade.sh`](./Upgrade/install_track2_upgrade.sh) | Track 2 v10 upgrade: `pki-approval` two-person AI guard, `ssl:info` refusal reason logging, PAdES + RFC 3161 TSA (`:8318`), `blue_team.py` + SOC (`/soc/`), and `~/redblue/` tools | `cd ~/acme-pki-infrastructure && bash Upgrade/install_track2_upgrade.sh` |
| [`ReportSigning/setup_report_signing.sh`](./ReportSigning/setup_report_signing.sh) | Standalone installer for PAdES embedded PDF signing (`pyhanko`), localhost RFC 3161 TSA (`:8318`), and `verify-pdf.php` | `cd ~/acme-pki-infrastructure && bash ReportSigning/setup_report_signing.sh` |
| [`RootCA/root_ceremony.sh`](./RootCA/root_ceremony.sh) | Offline Root CA ceremony: exports AES-256 `rootca.key` bundle, shreds key from server, imports on offline VM, generates root CRL, installs CRL back on server | `sudo bash ~/acme-pki-infrastructure/RootCA/root_ceremony.sh status` |
| [`Server/fix_must_staple.sh`](./Server/fix_must_staple.sh) | Re-issues the wildcard server certificate with OCSP Must-Staple (`tlsfeature = status_request`) and reloads Apache | `cd ~/acme-pki-infrastructure && bash Server/fix_must_staple.sh` |
| [`Extensions/acme_autorenew.sh`](./Extensions/acme_autorenew.sh) | Extension X1: enables automated zero-downtime 5-minute ACME certificate renewal (`step ca renew --daemon`) | `cd ~/acme-pki-infrastructure && bash Extensions/acme_autorenew.sh` |
| [`Deploy/deploy_site.sh`](./Deploy/deploy_site.sh) | Creates `~/deploy_site.sh` helper to dynamically deploy a newly issued portal cert into BIND9 + Apache HTTPS | `cd ~/acme-pki-infrastructure && bash Deploy/deploy_site.sh` |

### Client Scripts
| Script | Purpose | One-Line Command (Run on Client VM) |
| --- | --- | --- |
| [`Client/setup_client.sh`](./Client/setup_client.sh) | Pure-client cleanup, NAT+Host-Only isolation, `dnsmasq` split-DNS, OS + Firefox/LibreWolf `policies.json` (live OCSP) + Chrome NSS trust, 5-min ACME, mTLS samples, `pki-install://`, revocation watcher, `viva_demo.sh` | `bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Client/setup_client.sh)` |
| [`Verification/test_cse487_end_to_end.sh`](./Verification/test_cse487_end_to_end.sh) | Automated 10-step E2E audit (DNS, PKI chain, TLS 1.2/1.3, HSTS, downgrade refusal, mTLS 5-attack checks, PDF verify, ACME, OCSP/CRL, SSH `:3000`, Suricata) | `bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Verification/test_cse487_end_to_end.sh)` |

### Attack Scripts (Client VM in 2-VM Setup)
| Script | Purpose | One-Line Command (Run on Client VM) |
| --- | --- | --- |
| [`RedBlue/attacker/setup_attacker.sh`](./RedBlue/attacker/setup_attacker.sh) | Installs `red_team.py`, `scenarios.json`, `pyhanko`, and generates look-alike rogue CA/leaf certs for your domain | `cd ~/acme-pki-infrastructure/RedBlue/attacker && DOMAIN=dhrubotara.test ./setup_attacker.sh` |
| [`RedBlue/attacker/red_team.py`](./RedBlue/attacker/red_team.py) | Runs `RB-08` smoke test or all 18 Section 7 attack scenarios (`--interactive`) against `192.168.56.3` | `~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain dhrubotara.test --kit ~/red-kit --interactive` |
| [`Tests/tls_policy_scan.sh`](./Tests/tls_policy_scan.sh) | Scans all TLS versions & ~90 cipher suites (`RB-04` / `TC-18`); expects `RESULT: PASS` | `ROOT_CA=~/client-certs/RootCA.pem bash ~/acme-pki-infrastructure/Tests/tls_policy_scan.sh portal.dhrubotara.test 192.168.56.3` |
| [`Tests/acme_renewal_probe.sh`](./Tests/acme_renewal_probe.sh) | Probes `acme-demo.<domain>` continuously to confirm zero dropped requests during live ACME renewal | `cd ~/acme-pki-infrastructure && bash Tests/acme_renewal_probe.sh 12` |

### Defend Scripts (Server VM)
| Script | Purpose | One-Line Command (Run on Server VM) |
| --- | --- | --- |
| [`RedBlue/defender/make_red_kit.sh`](./RedBlue/defender/make_red_kit.sh) | Builds `~/red-kit.tar` with public certs, lab-only revoked/expired/wrong-type test creds, and `RULES_OF_ENGAGEMENT.txt` | `cd ~/acme-pki-infrastructure/RedBlue/defender && DOMAIN=dhrubotara.test ./make_red_kit.sh` |
| [`RedBlue/defender/blue_team.py`](./RedBlue/defender/blue_team.py) | `dhrubotara-blue` daemon: parses `mod_ssl` / PAdES / `pki-approval` logs, watches CA `index.txt`, updates SOC `/soc/`, auto-revokes & UFW-contains | `sudo install -m 755 ~/acme-pki-infrastructure/RedBlue/defender/blue_team.py /usr/local/lib/dhrubotara/blue_team.py && sudo systemctl restart dhrubotara-blue` |
| [`RedBlue/defender/insider_drill.sh`](./RedBlue/defender/insider_drill.sh) | `RB-18` drill: signs an out-of-policy 5-year non-`.test` cert directly with `openssl ca` to prove ~1–2s auto-revocation | `cd ~/acme-pki-infrastructure/RedBlue/defender && ./insider_drill.sh` |
| [`RedBlue/purple_report.py`](./RedBlue/purple_report.py) | Correlates Red campaign JSON + Blue detections into an interactive HTML report (`~/exercise_report.html`) | `python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html` |
| [`Approvals/pki_approval.py`](./Approvals/pki_approval.py) | `pki-approval`: two-person approval CLI with directory call-back & single-use codes replacing shared PINs | `sudo pki-approval list` |

---

## Repository Structure & Documentation

```text
acme-pki-infrastructure/
├── README.md
├── set-repo.sh                           # Rewrite GitHub links if forked
├── vercel.json                           # Vercel deployment config (outputDirectory: website)
├── website/                              # Interactive Command Hub (Server, Client, Attack, Defend, Custom Domain, Verify)
├── Server/                               # setup_server.sh, fix_must_staple.sh, Server VM guide PDF
├── Client/                               # setup_client.sh, Client VM guide PDF
├── Upgrade/                              # install_track2_upgrade.sh (v10 upgrade)
├── Approvals/                            # pki_approval.py, change-request.php
├── ReportSigning/                        # PAdES signing, RFC 3161 TSA, verify-pdf.php, how-to-verify.html
├── RootCA/                               # root_ceremony.sh (offline Root CA lifecycle)
├── RedBlue/                              # ATTACK_GUIDE_2VM.txt, README.md, scenarios.json, attacker/, defender/, purple_report.py
├── Extensions/                           # acme_autorenew.sh (X1)
├── Tests/                                # tls_policy_scan.sh, acme_renewal_probe.sh
├── Deploy/                               # deploy_site.sh
├── Verification/                         # test_cse487_end_to_end.sh, E2E Verification Guide PDF
├── Guides/                               # 2VM_Setup_and_RedBlue_Attack_Guide.md
└── Report/                               # Single consolidated Group 7 report folder (LaTeX + PDF + DOCX + Overleaf.zip)
    ├── CSE487_Track2_Final_Report_v10_placeholders.pdf
    ├── CSE487_Track2_Overleaf.zip
    ├── main.tex / preamble.tex / README.md
    ├── parts/ (body.tex, appendices.tex, shotlist.tex)
    ├── figures/ (7 architecture & attack-tree diagrams)
    ├── shots/ (65 screenshot slots S01..S65)
    └── word/ (CSE487_Track2_Final_Report_v10.docx, tex2json.py, render.js)
```

---

## Network Layout & Lab Requirements

| Machine | Hostname | Host-Only IP | Role |
| --- | --- | --- | --- |
| **Server VM** | `server` | `192.168.56.3/24` | BIND9 DNS, Root/Sub-CAs, HTTPS/mTLS portals, PAdES+TSA, `pki-approval`, `step-ca` ACME, OCSP (`8888–8890`), `dhrubotara-blue`, SOC, UFW, Suricata |
| **Client / Attacker VM** | `client` | `192.168.56.4/24` | Split-DNS (`dnsmasq`), browser/OS trust + live OCSP, Wireshark, ACME client, `viva_demo.sh`, `red_team.py` (2-VM attacker) |
| **Root CA VM** *(Optional)* | `rootca` | none (no NIC) | Powered off; offline Root CA storage via `RootCA/root_ceremony.sh` |
| **Host PC** | `host` | `192.168.56.1` | VirtualBox Host-Only gateway (allowlisted for SOC access) |

- **VirtualBox NICs (both VMs):** Adapter 1 = **NAT** (internet/packages), Adapter 2 = **Host-Only Adapter** (isolated lab traffic).
- **Supported OS:** Debian 12/13, Peppermint OS, Lubuntu, Xubuntu, Linux Mint XFCE, Q4OS, Bodhi, MX Linux (`systemd`), Ubuntu 22.04/24.04/26.04, Kali Linux.

---

## Quick Reference: Endpoints & Ports

| Service | Port | URL / Address |
| --- | --- | --- |
| **Lab Home & CA Web Portal** | `443` | `https://dhrubotara.test/home.html` / `https://dhrubotara.test/index.php` |
| **Patient Portal (PAdES & CMS PDFs)** | `443` | `https://portal.dhrubotara.test/` & `/reports/pades/` |
| **Doctor Portal (PDF Verifier & Bulletin)** | `443` | `https://doctor.dhrubotara.test/verify-pdf.php` & `/forged-reports.json` |
| **Branch Upload Service (mTLS)** | `443` | `https://upload.dhrubotara.test/` |
| **Live SOC Dashboard** | `443` | `https://dhrubotara.test/soc/` |
| **Revoke-Removes-HTTPS Demo** | `443` | `https://revoke-demo.dhrubotara.test/` |
| **Pre-Revoked Browser Demo** | `443` | `https://local-demo.test/` |
| **Root CA / ACME Root / CRLs** | `80` | `http://192.168.56.3/RootCA.pem`, `/ACMERootCA.pem`, `/crl/{rootca,dvsubca,ovsubca,evsubca}.crl` |
| **OCSP Responders (DV / OV / EV)** | `8888–8890` | `http://192.168.56.3:8888` (DV), `:8889` (OV), `:8890` (EV) |
| **RFC 3161 TSA** | `8318` | `http://127.0.0.1:8318/` (localhost only) |
| **ACME Directory (`step-ca`)** | `9000` | `https://192.168.56.3:9000/acme/acme/directory` |
| **DNS (BIND9) / Hardened SSH** | `53` / `3000` | `192.168.56.3:53` / `ssh -p 3000 <user>@192.168.56.3` |

---

## Group 7 (CSE487 Fall 2026)

- **Pulok Akibuzzaman**
- **Nusrat Aurna**
- **Tirtho Das**
- **Faria Tasnim Era**
- **Ibna Jiam**
