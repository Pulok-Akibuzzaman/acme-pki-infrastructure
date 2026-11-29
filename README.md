# ACME PKI Infrastructure (Server & Client VMs)

> **Branch Notice (`fix/full-spec-compliance`):** This branch includes full specification compliance fixes on top of `main`: split-DNS + pure-client mode (`Client/setup_client.sh`), ACME HTTP-01 DNS records for the Client VM, multi-tier OCSP responders (`8888`–`8890`) + Apache2 OCSP Stapling & Must-Staple, a dedicated pre-revoked `https://local-demo.test` site + Firefox/LibreWolf `policies.json` & `user.js`, upgraded CA Web Portal crypto tools + HCI risk gate + PGP signing + real `/instructions.pdf`, deduplicated `auto_defense.sh`, and an organized folder layout.

## What Is This Project? (In Simple Words)

This project builds a **miniature, private version of how real-world internet security works** between two VirtualBox virtual machines: a **Server VM** and a **Client VM**.

- **What happens on the Server VM (`192.168.56.3`):**
  - Acts as your own **DNS server** (BIND9) so names like `cse487.com`, `www.cse487.com`, and `local-demo.test` work automatically, while `client.cse487.com` / `e2e-test.cse487.com` point to the Client VM (`192.168.56.4`) for ACME validation.
  - Acts as your own **Certificate Authority (CA)** with a Root CA and three Sub-CAs (**DV**, **OV**, **EV**).
  - Hosts a **secure HTTPS website & CA Web Portal** (Apache2 + PHP + SQLite) with TLS 1.2/1.3, **OCSP Stapling**, an HCI remote-key warning gate, Cryptool-style key/CSR/Base64 decoding utilities, post-issuance installation instructions, and PGP mutual signing.
  - Hosts a dedicated **pre-revoked demo site** at `https://local-demo.test` to demonstrate browser certificate revocation blocking (`SEC_ERROR_REVOKED_CERTIFICATE`).
  - Runs an **automated 5-minute ACME server** (`step-ca` on port `9000`) — like a private Let's Encrypt.
  - Runs live **OCSP responders** (`8888` DV, `8889` OV, `8890` EV) & **CRL** lists, and guards the server with **UFW Firewall**, **Suricata IDS**, and a deduplicated **auto-ban script** (`auto_defense.sh`).
- **What happens on the Client VM (`192.168.56.4`):**
  - Automatically cleans up any leftover Server daemons if cloned from the Server VM, keeps VirtualBox NAT internet online, and sets up **`dnsmasq` split-DNS** so both internet websites (`google.com`) and lab domains (`cse487.com`) resolve simultaneously.
  - Trusts the Server's private Root CAs in the OS, Chrome/Chromium, and Firefox/LibreWolf (via `certutil` + `policies.json` + `user.js` CRL testing).
  - Tests **TLS 1.2 / 1.3 & OCSP Stapling**, captures and **decrypts HTTPS traffic in Wireshark**, requests **5-minute ACME certificates**, checks **OCSP/CRL revocation**, exchanges **PGP keys**, and runs **end-to-end security & firewall tests**.

---

## Project Structure

```text
acme-pki-infrastructure/
├── README.md
├── Server/
│   ├── setup_server.sh
│   └── Server VM Complete Setup & Viva Guide.pdf
├── Client/
│   ├── setup_client.sh
│   └── Client VM Testing & Viva Guide.pdf
├── Verification/
│   ├── test_cse487_end_to_end.sh
│   └── End-to-End System Verification Guide.pdf
└── Guides/
    └── Custom Domain Certificate & Website Viva Guide.pdf
```

| File | What It Does |
| --- | --- |
| [`Server/setup_server.sh`](./Server/setup_server.sh) | One-command setup script (v7) for the **Server VM** (DNS, 2-tier PKI, Web Portal, ACME, OCSP `8888`–`8890`, OCSP Stapling, `local-demo.test` revoked site, UFW, Suricata, and auto-defense). |
| [`Server/Server VM Complete Setup & Viva Guide.pdf`](./Server/Server%20VM%20Complete%20Setup%20&%20Viva%20Guide.pdf) | Step-by-step manual setup handbook and viva Q&A for the **Server VM**. |
| [`Client/setup_client.sh`](./Client/setup_client.sh) | One-command setup script (v5) for the **Client VM** (pure-client cleanup, `dnsmasq` split-DNS, `policies.json` + `user.js` CRL, Wireshark, `step-cli`, tests, and 8-option `viva_demo.sh`). |
| [`Client/Client VM Testing & Viva Guide.pdf`](./Client/Client%20VM%20Testing%20&%20Viva%20Guide.pdf) | Step-by-step testing, Wireshark packet inspection, and viva guide for the **Client VM**. |
| [`Verification/test_cse487_end_to_end.sh`](./Verification/test_cse487_end_to_end.sh) | Automated **9-step End-to-End Audit Script** (v2) run from the Client VM against the Server VM (saves full report logs). |
| [`Verification/End-to-End System Verification Guide.pdf`](./Verification/End-to-End%20System%20Verification%20Guide.pdf) | Simple 6-step beginner checklist to verify everything working together after setup. |
| [`Guides/Custom Domain Certificate & Website Viva Guide.pdf`](./Guides/Custom%20Domain%20Certificate%20&%20Website%20Viva%20Guide.pdf) | Step-by-step live viva guide for creating `index.html`, issuing a cert, configuring DNS & Apache2 HTTPS for any new faculty-given domain. |

---

## Network Layout & VM Requirements

| Machine | Hostname | Host-Only IP | Role |
| --- | --- | --- | --- |
| **Server VM** | `server` | `192.168.56.3/24` | DNS, Root/Sub-CAs, HTTPS Web Portal, `local-demo.test` revoked demo, `step-ca` ACME, OCSP (`8888`–`8890`), Firewall & Auto-Defense |
| **Client VM** | `client` | `192.168.56.4/24` | Split-DNS (`dnsmasq`), Browser/OS trust & `policies.json`, Wireshark decryption, ACME client, OCSP/CRL & probe tests |
| **Host PC** | `host` | `192.168.56.1` | VirtualBox Host-Only gateway |

- **Supported OS:** Debian 12/13, Ubuntu 22.04/24.04, Peppermint OS, Linux Mint, or Kali (`apt` + `systemd` + `nmcli`).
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

- **Option 1 — Run directly from GitHub** (`fix/full-spec-compliance` branch; uses `bash <(...)` so interactive prompts work; run `sudo apt update && sudo apt install -y curl` first if `curl` is missing):
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Server/setup_server.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Server/setup_server.sh -o setup_server.sh && chmod +x setup_server.sh && ./setup_server.sh
  ```
- **Option 3 — Run locally** (if you cloned the repo with `git clone -b fix/full-spec-compliance https://github.com/Pulok-Akibuzzaman/acme-pki-infrastructure.git`):
  ```bash
  chmod +x Server/setup_server.sh
  ./Server/setup_server.sh
  ```

**What it asks you (just press Enter to use the defaults):**
1. **Primary domain:** `cse487.com`
2. **Server IP / Client IP:** Auto-detects `192.168.56.3` (Server) and defaults `192.168.56.4` (Client ACME DNS)
3. **Sub-CA passphrase:** `cybersec123`
4. **`step-ca` ACME password:** `cybersec123`
5. **Web Portal Admin login:** `admin` / `admin123`
6. **Server PGP details:** `CSE487 Server` / `admin@cse487.com` (leave passphrase blank for demo)
7. **Client PGP key now?:** `N` (you can sign it later via the Web Portal or `Client/setup_client.sh`)

**When finished, your Server VM automatically runs:**
- **BIND9 DNS** (`53`) resolving `cse487.com`, `*.cse487.com`, and `local-demo.test` to `192.168.56.3`, plus `client.cse487.com` & `e2e-test.cse487.com` to `192.168.56.4`
- **Apache2 HTTPS** (`443`, TLS 1.2 & 1.3 + **OCSP Stapling**) & **Full CA Web Portal** at `https://cse487.com/index.php`
- **Dedicated Revoked Site** at `https://local-demo.test` (using a pre-revoked DVSubCA leaf certificate)
- **Root CA + DV / OV / EV Sub-CAs** in `~/pki` + real `/var/www/html/instructions.pdf`
- **ACME Server (`step-ca`)** (`9000`) issuing 5-minute certificates
- **Live OCSP Responders** (`8888` DV, `8889` OV, `8890` EV) & **CRL files** (`/crl/{dv,ov,ev}subca.crl`)
- **UFW Firewall + Suricata IDS + deduplicated `auto_defense.sh`** (enabled permanently as `systemd` services)

---

### Step 3: Set Up the Client VM

Keep the Server VM running. Run [`Client/setup_client.sh`](./Client/setup_client.sh) on the **Client VM** as your normal `sudo` user:

- **Option 1 — Run directly from GitHub:**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Client/setup_client.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Client/setup_client.sh -o setup_client.sh && chmod +x setup_client.sh && ./setup_client.sh
  ```
- **Option 3 — Run locally** (if cloned locally):
  ```bash
  chmod +x Client/setup_client.sh
  ./Client/setup_client.sh
  ```

**What it asks you (press Enter to accept defaults):**
1. **Server domain:** `cse487.com`
2. **Server IP:** `192.168.56.3`
3. **Client IP:** `192.168.56.4` (configures Host-Only adapter with `never-default=yes` and `dnsmasq` split-DNS)
4. **Passwordless SSH to Server?:** `y` (recommended if you want the audit script in Step 4 to pull Server logs automatically) or `N`
5. **Client PGP details:** `CSE487 Client` / `client@cse487.com`
6. **Run automated bonus demos now?:** `Y`

> **Important:** After `setup_client.sh` finishes, **log out and log back in once** on the Client VM so Wireshark non-root packet capture permissions take effect.

---

### Step 4: Verify Everything (Two Easy Ways)

You can verify the whole system using either the **one-command automated audit script** or the **6-step manual checklist**.

#### Option A — Run the Automated End-to-End Audit Script (Recommended)

Run [`Verification/test_cse487_end_to_end.sh`](./Verification/test_cse487_end_to_end.sh) on the **Client VM**:

- **Option 1 — Run directly from GitHub:**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Verification/test_cse487_end_to_end.sh)
  ```
- **Option 2 — Download from GitHub and run:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/fix/full-spec-compliance/Verification/test_cse487_end_to_end.sh -o test_cse487_end_to_end.sh && chmod +x test_cse487_end_to_end.sh && ./test_cse487_end_to_end.sh
  ```
- **Option 3 — Run locally** (if cloned locally):
  ```bash
  chmod +x Verification/test_cse487_end_to_end.sh
  ./Verification/test_cse487_end_to_end.sh
  ```

It runs **9 automated checks** and saves a clean, timestamped report in `~/client-certs/logs/e2e_audit_<timestamp>.log`:
1. **Network & DNS:** Pings Server and verifies wildcard `dig` resolution (`cse487.com`, `local-demo.test` → Server; `client.*` & `e2e-test.*` → Client) + reverse PTR lookup.
2. **CA Hierarchy:** Downloads RootCA and DV/OV/EV Sub-CAs and verifies all 3 Sub-CA signatures.
3. **TLS 1.2, 1.3 & OCSP Stapling:** Verifies both handshakes return `Verify return code: 0 (ok)`, Apache2 OCSP Stapling succeeds, and the wildcard cert contains `TLS Feature: status_request`.
4. **Web Portal, Endpoints & Real PDF:** Checks HTTP→HTTPS redirect, portal rendering, `/RootCA.pem`, `/ACMERootCA.pem`, `/crl/{dv,ov,ev}subca.crl`, `/server-pgp.asc`, and valid `/instructions.pdf`.
5. **ACME (Port `9000`):** Fetches the ACME directory and issues a 5-minute cert (`e2e-test.cse487.com`) via `sudo step ca certificate --standalone`.
6. **CRL & OCSP (`8888`–`8890`) + Revoked `local-demo.test`:** Parses `dvsubca.crl`, verifies `www.cse487.com` returns `good`, verifies `local-demo.test` returns `revoked`, and checks ports `8888`/`8889`/`8890`.
7. **ECC & PGP:** Generates/decodes an ECC P-256 key and checks the PGP keyring.
8. **Server Log Pull (if SSH key is set up):** Collects `systemd` status, `ss` ports, `ufw status`, Apache logs, UFW blocks, and Suricata `fast.log` from the Server VM.
9. **Firewall & Auto-Ban Test:** Verifies port `23` is blocked, and optionally (only if you type `y`) sends 25 `404` probes to verify the Server auto-bans the Client IP.

#### Option B — 6-Step Manual Walkthrough (From Client VM)

Follow these 6 steps in order (keep Step 6 for **last**, because it bans your Client IP!):

1. **Test Network & Split-DNS:**
   ```bash
   ping -c 3 192.168.56.3
   dig www.cse487.com +short
   dig google.com +short
   ```
   *(`www.cse487.com` prints `192.168.56.3`, while internet domains still resolve via NAT.)*

2. **Test HTTPS, OCSP Stapling & CA Web Portal:**
   ```bash
   openssl s_client -connect www.cse487.com:443 -servername www.cse487.com -tls1_2 < /dev/null 2>/dev/null | grep "Verify return code"
   openssl s_client -connect www.cse487.com:443 -servername www.cse487.com -tls1_3 -status < /dev/null 2>/dev/null | grep -E "Verify return code|OCSP Response Status"
   ```
   Then open Firefox/LibreWolf → `https://www.cse487.com/index.php` → log in (`admin` / `admin123`) → explore the HCI risk gate, keypair/Base64 decoder workbench, DV/OV/EV signing, post-issuance installation guide, and PGP mutual signing.

3. **Test 5-Minute ACME Certificates:**
   Run the Client helper menu and choose option **`2`**:
   ```bash
   ~/client-certs/viva_demo.sh
   ```
   *(Prints `Not Before` and `Not After` timestamps 5 minutes apart.)*

4. **Test OCSP & Browser CRL Revocation (`https://local-demo.test`):**
   - Run `~/client-certs/viva_demo.sh` and choose option **`3`** to verify `www.cse487.com` (`good`) and `local-demo.test` (`revoked`) over OCSP (`:8888`).
   - Run option **`8`** (or visit `https://local-demo.test` in Firefox/LibreWolf) to observe the browser blocking the revoked certificate with **`SEC_ERROR_REVOKED_CERTIFICATE`**.

5. **Capture & Decrypt HTTPS Traffic in Wireshark:**
   - Open **Wireshark** on the Client VM and double-click the Host-Only interface (e.g., `enp0s8` or `eth1`).
   - Use display filter: `ip.addr == 192.168.56.3`
   - Run `~/client-certs/viva_demo.sh` and choose option **`4`** (launches browser with `SSLKEYLOGFILE=~/client-certs/sslkeys.log`).
   - In Wireshark: **Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename** → select `~/client-certs/sslkeys.log`. Encrypted TLS packets now decode into readable HTTP traffic (export `instructions.pdf` via **File → Export Objects → HTTP**).

6. **Test Firewall & Automated Intrusion Ban (Run Last):**
   - Probe closed Telnet port `23`: `nc -zv -w 2 192.168.56.3 23` (times out / blocked).
   - Run `~/client-certs/viva_demo.sh` and choose option **`6`** (sends 25 rapid `404` requests).
   - Check on **Server VM**: `sudo ufw status numbered` → you will see `192.168.56.4 DENY IN`.
   - **Restore Client access on Server VM:**
     ```bash
     sudo ufw delete deny from 192.168.56.4
     ```

---

### Step 5: Hosting a Custom Faculty Domain During Viva

If your examiner gives you a brand-new domain (for example, `custom.com`) during the viva, follow [`Guides/Custom Domain Certificate & Website Viva Guide.pdf`](./Guides/Custom%20Domain%20Certificate%20&%20Website%20Viva%20Guide.pdf):
1. Issue a wildcard + SAN certificate from `https://www.cse487.com/index.php` and transfer `.key` / `-chain.pem` to the Server VM (`scp -O`).
2. Create `/var/www/<domain>/index.html`, add the BIND9 zone, and enable Apache2 HTTPS (`TLS 1.2/1.3` + `SSLUseStapling on`).
3. Append `server=/<domain>/192.168.56.3` to Client `/etc/dnsmasq.d/cse487-split-dns.conf` and restart `dnsmasq`.
4. Open `https://www.<domain>` in LibreWolf/Firefox to verify the trusted padlock.

---

## Quick Reference: Server Endpoints & Ports

| Service | Port | URL / Address |
| --- | --- | --- |
| **CA Web Portal (HTTPS)** | `443` | `https://cse487.com/index.php` (or `https://192.168.56.3/index.php`) |
| **Revoked Demo Site (HTTPS)** | `443` | `https://local-demo.test` |
| **Install Guide PDF** | `443` | `https://www.cse487.com/instructions.pdf` |
| **Root CA Certificate** | `80` | `http://192.168.56.3/RootCA.pem` |
| **ACME Root CA Certificate** | `80` | `http://192.168.56.3/ACMERootCA.pem` |
| **DV / OV / EV CRLs** | `80` | `http://192.168.56.3/crl/{dv,ov,ev}subca.crl` |
| **Server PGP Public Key** | `80` | `http://192.168.56.3/server-pgp.asc` |
| **OCSP Responders (DV / OV / EV)** | `8888`–`8890` | `http://192.168.56.3:8888` (DV), `:8889` (OV), `:8890` (EV) |
| **ACME Directory** | `9000` | `https://192.168.56.3:9000/acme/acme/directory` |
| **DNS (BIND9)** | `53` | `192.168.56.3` |
| **OpenSSH** | `22` | `ssh <user>@192.168.56.3` |

---

## Useful Commands During Demo / Viva

**On Server VM:**
```bash
# Check all running lab services
sudo systemctl status apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-ocsp-ov cse487-ocsp-ev cse487-defense

# Check open listening ports
ss -tulpn | grep -E ':(53|80|443|8888|8889|8890|9000)\b'

# Watch live firewall & Suricata IDS logs
sudo grep "UFW BLOCK" /var/log/ufw.log | tail -n 20
sudo tail -n 20 /var/log/suricata/fast.log
```

**On Client VM (`~/client-certs/viva_demo.sh` Menu Options):**
- `1` — Check DNS + TLS 1.2 / TLS 1.3 & OCSP Stapling
- `2` — Request a new 5-minute ACME certificate (`HTTP-01`)
- `3` — Refresh CRL & query live OCSP (`www.cse487.com` `good` + `local-demo.test` `revoked`)
- `4` — Open browser with `SSLKEYLOGFILE` for Wireshark HTTPS decryption
- `5` — Compare ECC P-256 vs. RSA-2048 keys
- `6` — Send 25 `404` probes to trigger Server UFW auto-ban
- `7` — Swap viva domain live in `dnsmasq` split-DNS
- `8` — Open `https://local-demo.test` in Firefox/LibreWolf to show `SEC_ERROR_REVOKED_CERTIFICATE`

---

## Notes & Scope

- **Re-running `Server/setup_server.sh`:** Intentionally resets `~/pki` and `/var/lib/ca-portal/portal.db` (Phase 4) for clean redeployment while keeping matching `~/.step/config/ca.json` (and rebuilding stale `~/.step` configs if `SERVER_IP` or `DOMAIN` changed).
- **Platform Scope (Linux Lab VMs):** Browser CRL enforcement (`policies.json` + `user.js`) targets Firefox / LibreWolf on Debian/Ubuntu Linux (`~/.pki/nssdb` is also updated for Chrome/Chromium). Windows Registry (`chrome_revocation.reg`) and macOS Safari `defaults write` commands from the reference notes are not executed in Linux scripts.
- **Lab-Only Signing Posture:** Sub-CA automated signing uses `*-nopass.key` files and `/var/lib/ca-portal/gnupg` for interactive lab demonstration only.
