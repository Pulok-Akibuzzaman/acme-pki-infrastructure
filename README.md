# ACME PKI Infrastructure (Server & Client VMs — CSE487 Fall 2026 Track 2)

> **Using this code in a new repository:** run `bash set-repo.sh <your-github-user>/<your-repo>` once before the first push. It rewrites every GitHub link (README, `website/` one-line installers, report) to your repository, so the installers download this version of the scripts.

> **v10 spec-compliance upgrade (December 2026):** offline Root CA ceremony on a powered-off 4th VM, encrypted root key, two-person approval (`pki-approval`) instead of a shared PIN, signatures **inside** the PDF (PAdES) with RFC 3161 timestamps, `documentSigning` EKU, TLS policy scan, and an **automated Red vs Blue exercise** with a third (attacker) VM, a blue-team detection/response service, a live SOC dashboard and a purple-team report. See [Step 2b](#step-2b-v10-spec-compliance-upgrade-server-vm) and [`RedBlue/README.md`](./RedBlue/README.md).

> **CSE487 Fall 2026 Mini Project — Track 2 (Dhrubotara Diagnostics):** **Server VM (`192.168.56.3`) + Client VM (`192.168.56.4`)**, plus an **Attacker VM (`192.168.56.5`)** for the red-team exercise and a powered-off **Root CA VM**:
> - **Two-Tier OpenSSL PKI:** Offline Root CA (`rootca.key` locked `chmod 000`) + Online DV/OV/EV Issuing Sub-CAs with strict EKU separation (`serverAuth`, `clientAuth`, `codeSigning`/`emailProtection`).
> - **Strict TLS 1.2/1.3 + Strong Ciphers + HSTS + HTTP→HTTPS Redirect** (TLS 1.0/1.1 & weak ciphers refused).
> - **Dummy Portals for `dhrubotara.test` (or any chosen domain):** `portal.<domain>` (Patient Portal + OpenSSL CMS-signed PDFs), `doctor.<domain>` (Doctor Portal + PDF Report Verifier), `upload.<domain>` (Mutual TLS branch upload service rejecting missing/untrusted/expired/revoked/wrong-type certs), `revoke-demo.<domain>` (live HTTPS site where revoking removes its Apache HTTPS VirtualHost), and `local-demo.test` (pre-revoked browser CRL demo).
> - **Core Extensions Integrated:** `step-ca` ACME (`:9000`), OCSP Stapling + Must-Staple, live OCSP responders (`8888`–`8890`), and Append-only SHA-256 hash-chained Issuance Audit Log (`/var/log/pki-audit/issuance.log`, `chattr +a`) + Out-of-Policy alerts + AI-impersonation two-person approval (`pki-approval`, per-officer passwords, directory call-back, single-use codes).
> - **Red Team vs. Blue Team:** 18 automated attack scenarios mapped to the spec's Section 7 test categories (`RedBlue/attacker/red_team.py`), a detection + automated-response service (`RedBlue/defender/blue_team.py`: UFW containment, auto-revocation of out-of-policy certificates, forged-report bulletin), live SOC dashboard, and a purple-team report — plus the original UFW + Suricata + `auto_defense.sh`.

## What Is This Project? (In Simple Words)

This project builds a **miniature, private version of how real-world internet security works** between two VirtualBox virtual machines: a **Server VM** and a **Client VM**.

- **What happens on the Server VM (`192.168.56.3`):**
  - Acts as your own **DNS server** (BIND9) so `dhrubotara.test`, `*.dhrubotara.test` (`portal.`, `doctor.`, `upload.`, `ca.`, `revoke-demo.`), and `local-demo.test` resolve to `192.168.56.3`, while `client.dhrubotara.test` & `e2e-test.dhrubotara.test` point to the Client VM (`192.168.56.4`) for ACME validation.
  - Acts as your **Two-Tier OpenSSL PKI** with an **Offline Root CA** (AES-256 encrypted key, moved to a powered-off Root CA VM by `RootCA/root_ceremony.sh`) and three Online Issuing CAs (**DV**, **OV**, **EV**) with strict EKU separation (`serverAuth`, `clientAuth`, `documentSigning`/`emailProtection`).
  - Hosts **dummy Dhrubotara Diagnostics web portals** + **CA Web Portal** (Apache2 + PHP + SQLite) with strict TLS 1.2/1.3, strong ciphers, **HSTS**, **OCSP Stapling**, HCI remote-key warning gate, Cryptool-style utilities, AI-impersonation two-person approval (`pki-approval`), expiry warnings, and PGP mutual signing:
    - `https://portal.dhrubotara.test` — Synthetic Patient Portal & signed PDF lab reports (PAdES with RFC 3161 timestamps in `/reports/pades/`; legacy CMS `.p7s` samples kept for comparison).
    - `https://doctor.dhrubotara.test` — Referring Doctor Portal & PDF Report Signature Verifier (detects genuine, tampered, and revoked-signer reports).
    - `https://upload.dhrubotara.test` — **Mutual TLS (mTLS)** Branch Upload Service (`SSLVerifyClient require` + CRL + `clientAuth` EKU check).
    - `https://revoke-demo.dhrubotara.test` — Live HTTPS site where revoking its certificate in the CA Portal **removes its Apache HTTPS VirtualHost**.
    - `https://local-demo.test` — Pre-revoked site demonstrating browser CRL blocking (`SEC_ERROR_REVOKED_CERTIFICATE`).
  - Runs an **automated 5-minute ACME server** (`step-ca` on port `9000`), live **OCSP responders** (`8888`–`8890`), **CRLs**, an **append-only SHA-256 Issuance Audit Log** (`/var/log/pki-audit/issuance.log`), and the **1 Bonus (Red Team vs. Blue Team Automated Defense)**: **UFW + Suricata IDS + `auto_defense.sh`**.
- **What happens on the Client VM (`192.168.56.4`):**
  - Automatically cleans up any leftover Server daemons if cloned from the Server VM, keeps VirtualBox NAT internet online, and sets up **`dnsmasq` split-DNS** so both internet websites (`google.com`) and lab domains (`*.dhrubotara.test`) resolve simultaneously.
  - Trusts the Server's private Root CAs in the OS, Chrome/Chromium, and Firefox/LibreWolf (via `certutil` + `policies.json` + `user.js` CRL testing).
  - Tests **TLS 1.2/1.3, HSTS & downgrade refusal**, **mTLS branch uploads** (valid + 5 attack rejections), **OpenSSL PDF report verification**, **Wireshark HTTPS decryption**, **5-minute ACME certificates**, **OCSP/CRL revocation**, **PGP**, and **firewall/auto-ban**.

---

## Project Structure

```text
acme-pki-infrastructure/
├── README.md
├── vercel.json
├── website/
│   ├── index.html
│   ├── server.html
│   ├── client.html
│   ├── custom-domain.html
│   ├── verify.html
│   ├── vercel.json
│   └── assets/
│       ├── app.js
│       └── style.css
├── Server/
│   ├── setup_server.sh
│   └── Server VM Complete Setup & Viva Guide.pdf
├── Client/
│   ├── setup_client.sh
│   └── Client VM Testing & Viva Guide.pdf
├── Verification/
│   ├── test_cse487_end_to_end.sh
│   └── End-to-End System Verification Guide.pdf
├── Guides/
│   └── Custom Domain Certificate & Website Viva Guide.pdf
├── Upgrade/install_track2_upgrade.sh     # v10: one-command spec-compliance upgrade (Server VM)
├── Approvals/                            # pki-approval (two-person rule) + change-request.php intake
├── ReportSigning/                        # PAdES signing, RFC 3161 TSA, verifier, doctor how-to
├── RootCA/root_ceremony.sh               # move the root key to a powered-off VM; root CRL; revoke an issuing CA
├── RedBlue/                              # scenarios.json, attacker/, defender/ (blue team, SOC), purple_report.py
├── Tests/                                # tls_policy_scan.sh, acme_renewal_probe.sh
├── Extensions/acme_autorenew.sh          # X1: ACME renewal without interrupting service
├── Report/final-report/                  # v10 LaTeX report with 65 screenshot slots (see its README)
├── Report/
│   ├── CSE487_Track2_Dhrubotara_PKI_Report.pdf
│   ├── CSE487_Track2_Dhrubotara_PKI_Report.docx
│   ├── CSE487_Track2_Overleaf.zip
│   └── latex/
│       ├── main.tex
│       ├── preamble.tex
│       ├── references.bib
│       ├── README_OVERLEAF.md
│       ├── figures/
│       └── sections/
```

| File | What It Does |
| --- | --- |
| [`Report/latex/`](./Report/latex) & [`Report/CSE487_Track2_Overleaf.zip`](./Report/CSE487_Track2_Overleaf.zip) | Overleaf-ready 16-section LaTeX report modeled after `Demo-Group1_CSE487_Final.pdf` with EWU title page, dark terminal blocks, 5 generated architecture/attack-tree PNG diagrams, Appendices A1–A9, Form B, and live VM screenshot slots (`figures/`). |
| [`Report/CSE487_Track2_Dhrubotara_PKI_Report.pdf`](./Report/CSE487_Track2_Dhrubotara_PKI_Report.pdf) & [`.docx`](./Report/CSE487_Track2_Dhrubotara_PKI_Report.docx) | Complete 16-section CSE487 Track 2 final project report with architecture/attack-tree diagrams, Certificate Policy, 2025–2026 Bangladeshi legal & ACM ethical analysis, Appendices A1–A9, sanitized configs, and Form B. |
| [`vercel.json`](./vercel.json) & [`website/`](./website) | Static Vercel web application providing a multi-page interactive command generator (`Overview`, `Server VM`, `Client VM`, `Custom Domain`, `Verify & Viva`) with system requirements fields, SSH port 3000 support, Nmap/Suricata commands, and one-click copy buttons. |
| [`Server/setup_server.sh`](./Server/setup_server.sh) | One-command setup & non-destructive upgrade script (**v9**) for the **Server VM**: dynamic NIC/IP detection, hardened OpenSSH (`Port 3000`, `PermitRootLogin no`), Offline RootCA + DV/OV/EV Sub-CAs, strict TLS/HSTS, modern UI Dhrubotara portals, Browser WebCrypto CSR builder, Argon2id + 5-attempt lockout, mTLS upload (all-tier CRL), OpenSSL PDF signing/verifier, revoke-removes-HTTPS, ACME, OCSP `8888`–`8890`, append-only audit log, UFW + Suricata custom SYN/SSH/ICMP rules + `auto_defense.sh`. |
| [`Server/Server VM Complete Setup & Viva Guide.pdf`](./Server/Server%20VM%20Complete%20Setup%20&%20Viva%20Guide.pdf) | Step-by-step manual setup handbook and viva Q&A for the **Server VM**. |
| [`Client/setup_client.sh`](./Client/setup_client.sh) | One-command setup script (**v8**) for the **Client VM**: pure-client cleanup, dynamic IP/NAT-DNS `dnsmasq` split-DNS, `policies.json` + `user.js` CRL, SSH `:3000` support, mTLS test certs, Wireshark, Nmap, `hping3`, `step-cli`, and 12-option `viva_demo.sh`. |
| [`Client/Client VM Testing & Viva Guide.pdf`](./Client/Client%20VM%20Testing%20&%20Viva%20Guide.pdf) | Step-by-step testing, Wireshark packet inspection, and viva guide for the **Client VM**. |
| [`Verification/test_cse487_end_to_end.sh`](./Verification/test_cse487_end_to_end.sh) | Automated **10-step End-to-End Audit Script** (**v3**) run from the Client VM against the Server VM (covers DNS, PKI, TLS, SSH `:3000`, Suricata rules, mTLS, PDF signing, ACME, OCSP/CRL, and saves full report logs). |
| [`Verification/End-to-End System Verification Guide.pdf`](./Verification/End-to-End%20System%20Verification%20Guide.pdf) | Simple 6-step beginner checklist to verify everything working together after setup. |
| [`Guides/Custom Domain Certificate & Website Viva Guide.pdf`](./Guides/Custom%20Domain%20Certificate%20&%20Website%20Viva%20Guide.pdf) | Step-by-step live viva guide for creating `index.html`, issuing a cert, configuring DNS & Apache2 HTTPS for any new faculty-given domain. |

---

## Network Layout & VM Requirements

| Machine | Hostname | Host-Only IP | Role |
| --- | --- | --- | --- |
| **Server VM** | `server` | `192.168.56.3/24` | DNS, Root/Sub-CAs, HTTPS Web Portal, `local-demo.test` revoked demo, `step-ca` ACME, OCSP (`8888`–`8890`), Firewall & Auto-Defense |
| **Client VM** | `client` | `192.168.56.4/24` | Split-DNS (`dnsmasq`), Browser/OS trust & `policies.json`, Wireshark decryption, ACME client, OCSP/CRL & probe tests |
| **Attacker VM** | `attacker` | `192.168.56.5/24` | Red team: `red_team.py`, look-alike CA, red kit (lab test credentials) |
| **Root CA VM** | `rootca` | none (no NIC) | Powered off; root key used only in `root_ceremony.sh` ceremonies |
| **Host PC** | `host` | `192.168.56.1` | VirtualBox Host-Only gateway |

- **Supported OS (Debian-Based + Lightweight Distros):** Peppermint OS, Debian 12/13 (Xfce/LXQt/Netinst), Lubuntu, Xubuntu, Linux Mint XFCE, Q4OS, Bodhi Linux, MX Linux (booted with `systemd`), Ubuntu 22.04/24.04, or Kali Linux (`apt` + `systemd` + `nmcli`).
- **Low-Resource Tip (1 GB RAM / 10 GB Disk):** In VirtualBox **Settings → Display**, set **16 MB Video Memory** and uncheck **3D Acceleration**. On the Client VM, keep only one browser tab open while running Wireshark.

---

## Step-by-Step Guide (From Start to Finish)

### Step 1: Prepare Both VirtualBox VMs

1. For **both** Server VM and Client VM, open VirtualBox **Settings → Network** (while powered off):
   - **Adapter 1:** **NAT** (for internet downloads)
   - **Adapter 2:** **Host-Only Adapter** (for Server ↔ Client communication)
2. If you cloned the Client VM from a base/Server VM snapshot, choose **Full Clone** and **Generate new MAC addresses for all network adapters**.
3. Power on **both** VMs and log in as your normal user (with `sudo` access, **not** directly as `root`).

---

### Step 2: Set Up the Server VM

Run [`Server/setup_server.sh`](./Server/setup_server.sh) on the **Server VM** as your normal `sudo` user:

- **Option 1 — Run directly from GitHub** (uses `bash <(...)` so interactive prompts work; run `sudo apt update && sudo apt install -y curl` first if `curl` is missing):
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Server/setup_server.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Server/setup_server.sh -o setup_server.sh && chmod +x setup_server.sh && ./setup_server.sh
  ```
- **Option 3 — Run locally** (if you cloned the repo with `git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git`):
  ```bash
  chmod +x Server/setup_server.sh
  ./Server/setup_server.sh
  ```

**What it asks you (just press Enter to use the defaults):**
1. **Primary domain:** `dhrubotara.test`
2. **Server IP / Client IP:** Auto-detects Host-Only IP (e.g., `192.168.56.3`) and defaults `192.168.56.4` (Client ACME DNS)
3. **Hardened SSH Port:** `3000` (migrates OpenSSH off port `22`, sets `PermitRootLogin no`, disables `ssh.socket`, and updates `ufw` + Suricata rules)
4. **Sub-CA passphrase:** press Enter to generate a random one
4b. **Root CA passphrase:** press Enter to generate a random one (the root key is now AES-256 encrypted)
5. **`step-ca` ACME password:** press Enter to generate a random one
6. **Web Portal Admin login:** `admin` / press Enter for a random password (Argon2id hash, 5-attempt lockout, 15-min reset tokens)

   All generated secrets are written once to `/root/dhrubotara-lab-secrets.txt` (root-only). Read them with `sudo cat /root/dhrubotara-lab-secrets.txt`. No default passwords are published any more (spec Section 14).
7. **Server PGP details:** `Dhrubotara Diagnostics CA` / `admin@dhrubotara.test` (leave passphrase blank for demo)
8. **Client PGP key now?:** `N` (you can sign it later via the Web Portal or `Client/setup_client.sh`)

**When finished, your Server VM automatically runs:**
- **BIND9 DNS** (`53`) resolving `dhrubotara.test`, `*.dhrubotara.test`, and `local-demo.test` to `192.168.56.3`, plus `client.dhrubotara.test` & `e2e-test.dhrubotara.test` to `192.168.56.4`
- **Apache2 HTTPS** (`443`, strict TLS 1.2/1.3 + strong ciphers + **HSTS** + **OCSP Stapling**) & **Modern Dark-Navy Portals**:
  - `https://dhrubotara.test/home.html` (Lab Home) & `https://dhrubotara.test/index.php` (CA & Admin Portal with WebCrypto CSR Builder)
  - `https://portal.dhrubotara.test/` (Patient Portal + OpenSSL CMS-signed PDFs)
  - `https://doctor.dhrubotara.test/` (Doctor Portal + PDF Report Verifier)
  - `https://upload.dhrubotara.test/` (Branch Upload mTLS Service with combined all-tier CRL verification)
  - `https://revoke-demo.dhrubotara.test/` (Live HTTPS site where revoking removes its SSL VirtualHost)
  - `https://local-demo.test/` (Pre-revoked `SEC_ERROR_REVOKED_CERTIFICATE` demo)
- **Offline Root CA (`chmod 000`) + DV / OV / EV Issuing Sub-CAs** in `~/pki` + real `/var/www/html/instructions.pdf`
- **ACME Server (`step-ca`)** (`9000`) issuing 5-minute certificates
- **Live OCSP Responders** (`8888` DV, `8889` OV, `8890` EV) & **CRL files** (`/crl/{dv,ov,ev}subca.crl`)
- **Core Monitoring & Guard:** Append-only SHA-256 Issuance Audit Log (`/var/log/pki-audit/issuance.log`), daily expiry scanner (`dhrubotara-expiry.timer`), and two-person approval for urgent / long-validity issuance
- **OS Hardening & Automated Defense:** Hardened OpenSSH on port **`3000`** (port `22` closed), `www-data` locked to `/usr/sbin/nologin`, **UFW Firewall** (with lab-subnet ICMP rule), **Suricata IDS** with custom Snort-compatible rules (`/etc/suricata/rules/local.rules`: `sid:1000001`–`1000003`), and deduplicated `auto_defense.sh` (all permanently enabled via `systemd`)

---

### Step 2b: v10 Spec-Compliance Upgrade (Server VM)

Clone the repo on the Server VM and run the upgrade once (safe to re-run):

```bash
git clone https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git && cd acme-pki-infrastructure
bash Upgrade/install_track2_upgrade.sh
```

| Adds | Requirement | Try it |
| --- | --- | --- |
| `pki-approval` two-person approval + `change-request.php` intake | R13 | `sudo pki-approval list`; portal "Urgent Override" now needs a code from a second officer |
| Reason-coded TLS/mTLS refusal logging | R6, R12 | `sudo tail /var/log/apache2/error.log` after a refused upload |
| PAdES signing + RFC 3161 TSA (`:8318`, localhost) + `verify-pdf.php` + `how-to-verify.html` | R8 | `https://portal.dhrubotara.test/reports/pades/`, `https://doctor.dhrubotara.test/verify-pdf.php` |
| Blue team service + SOC dashboard | R12, X4 | `journalctl -fu dhrubotara-blue`, `https://dhrubotara.test/soc/` (from the Client VM) |
| Offline root ceremony | R4 | `root_ceremony.sh export-from-server /media/sf_root-transfer` then `root_ceremony.sh status` |
| TLS policy scan | R5 | `bash Tests/tls_policy_scan.sh portal.dhrubotara.test 192.168.56.3` |
| ACME auto-renewal (X1, optional) | X1 | `bash Extensions/acme_autorenew.sh` then `bash Tests/acme_renewal_probe.sh 12` |

**Root CA VM (4th VM, stays off):** create a minimal Debian VM with **no network adapter**. Enable a VirtualBox shared folder only during a ceremony.
On the server: `root_ceremony.sh export-from-server /media/sf_root-transfer` (shreds the key from the server). On the Root VM: `root_ceremony.sh import <bundle>.tar`, then `gen-crl`; bring `rootca.crl` back and run `root_ceremony.sh install-crl rootca.crl` on the server. Power the Root VM off.

---

### Step 3: Set Up the Client VM

Keep the Server VM running. Run [`Client/setup_client.sh`](./Client/setup_client.sh) on the **Client VM** as your normal `sudo` user:

- **Option 1 — Run directly from GitHub:**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Client/setup_client.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Client/setup_client.sh -o setup_client.sh && chmod +x setup_client.sh && ./setup_client.sh
  ```
- **Option 3 — Run locally** (if cloned locally):
  ```bash
  chmod +x Client/setup_client.sh
  ./Client/setup_client.sh
  ```

**What it asks you (press Enter to accept defaults):**
1. **Server domain:** `dhrubotara.test`
2. **Server IP:** `192.168.56.3`
3. **Client IP:** Auto-suggested Host-Only IP (default `192.168.56.4`; configures Host-Only adapter with `never-default=yes` and `dnsmasq` split-DNS)
4. **Server SSH port:** `3000` (used for `~/.ssh/config`, `ssh-copy-id`, and `scp -P`)
5. **Passwordless SSH to Server?:** `y` (recommended — automatically pulls Server mTLS sample certs for `upload.dhrubotara.test` and lets the audit script pull Server logs)
6. **Install optional offensive/recon tools (`nmap`, `hping3`)?:** `Y`
7. **Client PGP details:** `Dhrubotara Branch Client` / `client@dhrubotara.test`
8. **Run automated demos now?:** `Y`

> **Important:** After `setup_client.sh` finishes, **log out and log back in once** on the Client VM so Wireshark non-root packet capture permissions take effect.

---

### Step 4: Verify Everything (Two Easy Ways)

You can verify the whole system using either the **one-command automated audit script** or the **6-step manual checklist**.

#### Option A — Run the Automated End-to-End Audit Script (Recommended)

Run [`Verification/test_cse487_end_to_end.sh`](./Verification/test_cse487_end_to_end.sh) on the **Client VM**:

- **Option 1 — Run directly from GitHub:**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Verification/test_cse487_end_to_end.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/Verification/test_cse487_end_to_end.sh -o test_cse487_end_to_end.sh && chmod +x test_cse487_end_to_end.sh && ./test_cse487_end_to_end.sh
  ```
- **Option 3 — Run locally** (if cloned locally):
  ```bash
  chmod +x Verification/test_cse487_end_to_end.sh
  ./Verification/test_cse487_end_to_end.sh
  ```

It runs **10 automated checks** and saves a clean, timestamped report in `~/client-certs/logs/e2e_audit_<timestamp>.log`:
1. **Network & DNS:** Pings Server and verifies wildcard `dig` resolution (`dhrubotara.test`, `portal.*`, `doctor.*`, `upload.*`, `revoke-demo.*`, `local-demo.test` → Server; `client.*` & `e2e-test.*` → Client) + reverse PTR lookup.
2. **CA Hierarchy:** Downloads RootCA and DV/OV/EV Sub-CAs and verifies all 3 Sub-CA signatures.
3. **TLS 1.2, 1.3 & OCSP Stapling:** Verifies both handshakes return `Verify return code: 0 (ok)`, Apache2 OCSP Stapling succeeds, and the wildcard cert contains `TLS Feature: status_request`.
4. **Web Portal, Endpoints & Real PDF:** Checks HTTP→HTTPS redirect, portal rendering, `/RootCA.pem`, `/ACMERootCA.pem`, `/crl/{dv,ov,ev}subca.crl`, `/server-pgp.asc`, and valid `/instructions.pdf`.
5. **ACME (Port `9000`):** Fetches the ACME directory and issues a 5-minute cert (`e2e-test.dhrubotara.test`) via `sudo step ca certificate --standalone`.
6. **CRL & OCSP (`8888`–`8890`) + Revoked `local-demo.test`:** Parses `dvsubca.crl`, verifies `www.dhrubotara.test` returns `good`, verifies `local-demo.test` returns `revoked`, and checks ports `8888`/`8889`/`8890`.
7. **ECC & PGP:** Generates/decodes an ECC P-256 key and checks the PGP keyring.
8. **Server Hardening & Log Pull (if SSH key is set up):** Verifies port `22` is refused and `SSH_PORT` (`3000`) is open, checks `www-data` nologin shell & Suricata `local.rules`, and collects `systemd` status, `ss` ports, `ufw status`, Apache logs, UFW blocks, and Suricata `fast.log`.
9. **Firewall & Auto-Ban Test:** Verifies port `23` is blocked, and optionally (only if you type `y`) sends 25 `404` probes to verify the Server auto-bans the Client IP.
10. **Track 2 Spec Compliance Tests:** Verifies HSTS header, TLS 1.0/1.1 downgrade refusal, mTLS branch upload rejections (missing/untrusted/revoked/expired/wrong-type) + valid upload, and OpenSSL CMS PDF report verification (genuine/tampered/revoked).

#### Option B — 6-Step Manual Walkthrough (From Client VM)

Follow these 6 steps in order (keep Step 6 for **last**, because it bans your Client IP!):

1. **Test Network & Split-DNS:**
   ```bash
   ping -c 3 192.168.56.3
   dig portal.dhrubotara.test +short
   dig google.com +short
   ```
   *(`portal.dhrubotara.test` prints `192.168.56.3`, while internet domains still resolve via NAT.)*

2. **Test HTTPS, HSTS, OCSP Stapling & Dummy Portals:**
   ```bash
   openssl s_client -connect portal.dhrubotara.test:443 -servername portal.dhrubotara.test -tls1_2 < /dev/null 2>/dev/null | grep "Verify return code"
   openssl s_client -connect portal.dhrubotara.test:443 -servername portal.dhrubotara.test -tls1_3 -status < /dev/null 2>/dev/null | grep -E "Verify return code|OCSP Response Status"
   ```
   Then open Firefox/LibreWolf → `https://dhrubotara.test/home.html` and `https://dhrubotara.test/index.php` (`admin` / password from `/root/dhrubotara-lab-secrets.txt`) → explore the Patient Portal, Doctor PDF Verifier, mTLS Branch Upload, AI-Impersonation Guard, Expiry Monitor, and Append-Only Audit Log.

3. **Test 5-Minute ACME Certificates, mTLS Upload & PDF Verification:**
   Run the Client helper menu (`~/client-certs/viva_demo.sh`):
   - Option **`2`**: Request a 5-minute ACME cert (`step-ca`)
   - Option **`3`**: Test mTLS Branch Upload (`upload.dhrubotara.test`) with valid + 5 rejected cert types
   - Option **`5`**: Verify OpenSSL CMS-signed PDF reports (genuine / tampered / revoked signer)

4. **Test OCSP, Revoke-Removes-HTTPS & Browser CRL (`https://local-demo.test`):**
   - Run `~/client-certs/viva_demo.sh` and choose option **`4`** to verify `www.dhrubotara.test` (`good`) and `local-demo.test` (`revoked`) over OCSP (`:8888`).
   - Run option **`9`** (or visit `https://local-demo.test` in Firefox/LibreWolf) to observe **`SEC_ERROR_REVOKED_CERTIFICATE`**.
   - Revoke `revoke-demo.dhrubotara.test` in the CA Portal to observe Apache disabling its HTTPS VirtualHost (`revoke removes HTTPS`).

5. **Capture & Decrypt HTTPS Traffic in Wireshark:**
   - Open **Wireshark** on the Client VM and double-click the Host-Only interface (e.g., `enp0s8` or `eth1`).
   - Use display filter: `ip.addr == 192.168.56.3`
   - Run `~/client-certs/viva_demo.sh` and choose option **`6`** (launches browser with `SSLKEYLOGFILE=~/client-certs/sslkeys.log`).
   - In Wireshark: **Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename** → select `~/client-certs/sslkeys.log`.

6. **Test Firewall & Automated Intrusion Ban (Run Last):**
   - Probe closed Telnet port `23`: `nc -zv -w 2 192.168.56.3 23` (times out / blocked).
   - Run `~/client-certs/viva_demo.sh` and choose option **`8`** (sends 25 rapid `404` requests).
   - Check on **Server VM**: `sudo ufw status numbered` → you will see `192.168.56.4 DENY IN`.
   - **Restore Client access on Server VM:**
     ```bash
     sudo ufw delete deny from 192.168.56.4
     ```

---

### Step 4b: Automated Red vs Blue Exercise (2-VM Client/Attacker or Dedicated Attacker VM)

- **Recommended 2-VM Organized Guideline (Server `.3` + Client/Attacker `.4`):** [`Guides/2VM_Setup_and_RedBlue_Attack_Guide.md`](./Guides/2VM_Setup_and_RedBlue_Attack_Guide.md) (structured from [`RedBlue/ATTACK_GUIDE_2VM.txt`](./RedBlue/ATTACK_GUIDE_2VM.txt))
- **3-VM / Demo Runbook:** [`RedBlue/README.md`](./RedBlue/README.md)

**2-VM Quick Sequence (Client VM runs both Client & Attacker roles):**
```bash
# 1. Server VM: ensure v10 upgrade + latest blue_team.py
bash Upgrade/install_track2_upgrade.sh
sudo install -m 755 RedBlue/defender/blue_team.py /usr/local/lib/dhrubotara/blue_team.py
sudo systemctl restart dhrubotara-blue

# 2. Client VM: install attacker tools & rogue CA certs for your domain
cd RedBlue/attacker && DOMAIN=dhrubotara.test ./setup_attacker.sh

# 3. Server VM: build red kit for your domain
cd RedBlue/defender && DOMAIN=dhrubotara.test ./make_red_kit.sh

# 4. Client VM: pull kit over Server SSH port 3000 & run 18-scenario campaign
scp -P 3000 <server_user>@192.168.56.3:red-kit.tar ~/ && tar -xf ~/red-kit.tar -C ~
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain dhrubotara.test --kit ~/red-kit --interactive

# 5. Client VM -> push results to Server, then Server VM: insider drill + purple-team report
scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/   # run on Client VM
~/redblue/defender/insider_drill.sh                                                # run on Server VM
python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html
```

---

### Step 5: Hosting a Custom Faculty Domain During Viva

If your examiner gives you a brand-new domain (for example, `custom.test`) during the viva, follow [`Guides/Custom Domain Certificate & Website Viva Guide.pdf`](./Guides/Custom%20Domain%20Certificate%20&%20Website%20Viva%20Guide.pdf):
1. Issue a wildcard + SAN certificate from `https://dhrubotara.test/index.php` and transfer `.key` / `-chain.pem` to the Server VM (`scp -O`).
2. Create `/var/www/<domain>/index.html`, add the BIND9 zone, and enable Apache2 HTTPS (`TLS 1.2/1.3` + `SSLUseStapling on`).
3. Append `server=/<domain>/192.168.56.3` to Client `/etc/dnsmasq.d/cse487-split-dns.conf` and restart `dnsmasq`.
4. Open `https://www.<domain>` in LibreWolf/Firefox to verify the trusted padlock.

---

## Quick Reference: Server Endpoints & Ports

| Service | Port | URL / Address |
| --- | --- | --- |
| **Lab Home & CA Web Portal (HTTPS)** | `443` | `https://dhrubotara.test/home.html` / `https://dhrubotara.test/index.php` |
| **Patient Portal (Signed PDFs)** | `443` | `https://portal.dhrubotara.test/` |
| **Doctor Portal (PDF Verifier)** | `443` | `https://doctor.dhrubotara.test/` |
| **Branch Upload Service (mTLS)** | `443` | `https://upload.dhrubotara.test/` |
| **Revocable HTTPS Demo Site** | `443` | `https://revoke-demo.dhrubotara.test/` |
| **Pre-Revoked Demo Site (HTTPS)** | `443` | `https://local-demo.test` |
| **Install Guide PDF** | `443` | `https://www.dhrubotara.test/instructions.pdf` |
| **Root CA Certificate** | `80` | `http://192.168.56.3/RootCA.pem` |
| **ACME Root CA Certificate** | `80` | `http://192.168.56.3/ACMERootCA.pem` |
| **DV / OV / EV CRLs** | `80` | `http://192.168.56.3/crl/{dv,ov,ev}subca.crl` |
| **Server PGP Public Key** | `80` | `http://192.168.56.3/server-pgp.asc` |
| **OCSP Responders (DV / OV / EV)** | `8888`–`8890` | `http://192.168.56.3:8888` (DV), `:8889` (OV), `:8890` (EV) |
| **ACME Directory** | `9000` | `https://192.168.56.3:9000/acme/acme/directory` |
| **DNS (BIND9)** | `53` | `192.168.56.3` |
| **Hardened OpenSSH** | `3000` | `ssh -p 3000 <user>@192.168.56.3` (Port 22 closed) |

---

## Useful Commands During Demo / Viva

**On Server VM:**
```bash
# Check all running lab services
sudo systemctl status apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-ocsp-ov cse487-ocsp-ev cse487-defense dhrubotara-expiry.timer

# Check open listening ports
ss -tulpn | grep -E ':(53|80|443|3000|8888|8889|8890|9000)\b'

# View Core Append-Only Issuance Audit Log & Expiry Warnings
cat /var/log/pki-audit/issuance.log
cat /var/log/pki-audit/expiry_warnings.log
cat /var/log/dhrubotara-upload.log

# Watch live firewall & Suricata IDS logs + custom local.rules
sudo grep "UFW BLOCK" /var/log/ufw.log | tail -n 20
sudo tail -n 20 /var/log/suricata/fast.log
cat /etc/suricata/rules/local.rules
```

**On Client VM (`~/client-certs/viva_demo.sh` Menu Options):**
- `1` — Verify DNS + TLS 1.2/1.3, HSTS & downgrade refusal (TLS 1.0/1.1)
- `2` — Request a new 5-minute ACME certificate (`HTTP-01`)
- `3` — Test Branch mTLS Upload (`upload.dhrubotara.test` — valid + 5 attack rejections)
- `4` — Refresh CRL & query live OCSP (`www.dhrubotara.test` `good` + `local-demo.test` `revoked`)
- `5` — Verify OpenSSL CMS-signed PDF lab reports (genuine / tampered / revoked signer)
- `6` — Open browser with `SSLKEYLOGFILE` for Wireshark HTTPS decryption
- `7` — Compare ECC P-256 vs. RSA-2048 keys
- `8` — Send 25 `404` probes to trigger Server UFW auto-ban
- `9` — Open `https://local-demo.test` in Firefox/LibreWolf to show `SEC_ERROR_REVOKED_CERTIFICATE`
- `10` — Open an issued domain (e.g., `newsub.dhrubotara.test`) in browser
- `11` — Verify SSH port migration (`22` refused / `3000` open) & run Nmap audit
- `12` — Safe rate-limited IDS trigger test (`hping3` SYN/ICMP — no `--flood`)

---

## Notes & Scope

- **Re-running `Server/setup_server.sh`:** Intentionally resets `~/pki` and `/var/lib/ca-portal/portal.db` (Phase 4) for clean redeployment while keeping matching `~/.step/config/ca.json` (and rebuilding stale `~/.step` configs if `SERVER_IP` or `DOMAIN` changed).
- **Platform Scope (Linux Lab VMs):** Browser CRL enforcement (`policies.json` + `user.js`) targets Firefox / LibreWolf on Debian/Ubuntu Linux (`~/.pki/nssdb` is also updated for Chrome/Chromium). Windows Registry (`chrome_revocation.reg`) and macOS Safari `defaults write` commands from the reference notes are not executed in Linux scripts.
- **Lab-Only Signing Posture:** Sub-CA automated signing uses `*-nopass.key` files and `/var/lib/ca-portal/gnupg` for interactive lab demonstration only. Production would keep issuing-CA keys in a TPM / HSM (extension X2) — see the report's remaining risks.
- **Spec audit and change log:** see the two audit reports delivered with the v10 upgrade (before / after).
