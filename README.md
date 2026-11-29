# ACME PKI Infrastructure (Server & Client VMs)

## What Is This Project? (In Simple Words)

This project builds a **miniature, private version of how real-world internet security works** between two VirtualBox virtual machines: a **Server VM** and a **Client VM**.

- **What happens on the Server VM (`192.168.56.3`):**
  - Acts as your own **DNS server** (BIND9) so names like `cse487.com` and `www.cse487.com` work automatically.
  - Acts as your own **Certificate Authority (CA)** with a Root CA and three Sub-CAs (**DV**, **OV**, **EV**).
  - Hosts a **secure HTTPS website & CA Web Portal** (Apache2 + PHP + SQLite) where you can create keys, sign/renew/revoke certificates, and download CA files.
  - Runs an **automated 5-minute ACME server** (`step-ca` on port `9000`) — like a private Let's Encrypt.
  - Checks certificate status live via **OCSP** (port `8888`) and **CRL** lists, supports **PGP** key signing, and defends itself with **UFW Firewall**, **Suricata IDS**, and an **auto-ban script** (`auto_defense.sh`) that blocks attackers who spam `404`/`403` errors.
- **What happens on the Client VM (`192.168.56.4`):**
  - Uses the Server VM as its DNS server.
  - Trusts the Server's private Root CAs so browsers show a **green padlock** with zero warnings.
  - Tests **TLS 1.2 & TLS 1.3**, captures and **decrypts HTTPS traffic in Wireshark**, requests **5-minute ACME certificates**, checks **OCSP/CRL revocation**, exchanges **PGP keys**, and runs **end-to-end security & firewall tests**.

---

## Files in This Repository

| File | What It Does |
| --- | --- |
| [`setup_server.sh`](./setup_server.sh) | One-command setup script for the **Server VM** (installs DNS, PKI, Web Portal, ACME, OCSP, UFW, Suricata, and auto-defense). |
| [`Server VM Complete Setup & Viva Guide.pdf`](./Server%20VM%20Complete%20Setup%20&%20Viva%20Guide.pdf) | Step-by-step manual setup handbook and viva Q&A for the **Server VM**. |
| [`setup_client.sh`](./setup_client.sh) | One-command setup script for the **Client VM** (installs trust CAs, Wireshark, `step-cli`, tests, and `viva_demo.sh`). |
| [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf) | Step-by-step testing, Wireshark packet inspection, and viva guide for the **Client VM**. |
| [`test_cse487_end_to_end.sh`](./test_cse487_end_to_end.sh) | Automated **9-step End-to-End Audit Script** run from the Client VM against the Server VM (saves full report logs). |
| [`End-to-End System Verification Guide.pdf`](./End-to-End%20System%20Verification%20Guide.pdf) | Simple 6-step beginner checklist to verify everything working together after setup. |

---

## Network Layout & VM Requirements

| Machine | Hostname | Host-Only IP | Role |
| --- | --- | --- | --- |
| **Server VM** | `server` | `192.168.56.3/24` | DNS, Root/Sub-CAs, HTTPS Web Portal, `step-ca` ACME, OCSP, Firewall & Auto-Defense |
| **Client VM** | `client` | `192.168.56.4/24` | Browser & CLI testing, Wireshark decryption, ACME client, OCSP/CRL & probe tests |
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

Run [`setup_server.sh`](./setup_server.sh) directly from GitHub on the **Server VM** (use `bash <(...)` instead of `| bash` so interactive prompts work; if `curl` is missing, run `sudo apt update && sudo apt install -y curl` first):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/setup_server.sh)
```

Or download and run locally:

```bash
curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/setup_server.sh -o setup_server.sh && chmod +x setup_server.sh && ./setup_server.sh
```

**What it asks you (just press Enter to use the defaults):**
1. **Primary domain:** `cse487.com`
2. **Server IP / static network:** Auto-detects `192.168.56.3` (optional `nmcli` static IP setup on `Wired connection 2`)
3. **Sub-CA passphrase:** `cybersec123`
4. **`step-ca` ACME password:** `cybersec123`
5. **Web Portal Admin login:** `admin` / `admin123`
6. **Server PGP details:** `CSE487 Server` / `admin@cse487.com` (leave passphrase blank for demo)
7. **Client PGP key now?:** `N` (you can skip this during initial setup)

**When finished, your Server VM automatically runs:**
- **BIND9 DNS** (`53`) resolving `cse487.com`, `*.cse487.com`, and `local-demo.test` to `192.168.56.3`
- **Apache2 HTTPS** (`443`, TLS 1.2 & 1.3) + **CA Web Portal** at `https://cse487.com/index.php`
- **Root CA + DV / OV / EV Sub-CAs** in `~/pki`
- **ACME Server (`step-ca`)** (`9000`) issuing 5-minute certificates
- **OCSP Responder** (`8888`) & **CRL files** (`/crl/dvsubca.crl`, etc.)
- **UFW Firewall + Suricata IDS + `auto_defense.sh`** (enabled permanently as `systemd` services)

---

### Step 3: Set Up the Client VM

Keep the Server VM running. Run [`setup_client.sh`](./setup_client.sh) directly from GitHub on the **Client VM**:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/setup_client.sh)
```

Or download and run locally:

```bash
curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/setup_client.sh -o setup_client.sh && chmod +x setup_client.sh && ./setup_client.sh
```

**What it asks you (press Enter to accept defaults):**
1. **Server domain:** `cse487.com`
2. **Server IP:** `192.168.56.3`
3. **Client IP / static network:** Auto-detects `192.168.56.4` (points Client DNS to `192.168.56.3`)
4. **Passwordless SSH to Server?:** `y` (recommended if you want the audit script in Step 4 to pull Server logs automatically) or `N`
5. **Client PGP details:** `CSE487 Client` / `client@cse487.com`
6. **Run automated bonus demos now?:** `Y`

> **Important:** After `setup_client.sh` finishes, **log out and log back in once** on the Client VM so Wireshark non-root packet capture permissions take effect.

---

### Step 4: Verify Everything (Two Easy Ways)

You can verify the whole system using either the **one-command automated audit script** or the **6-step manual checklist**.

#### Option A — Run the Automated End-to-End Audit Script (Recommended)

Run [`test_cse487_end_to_end.sh`](./test_cse487_end_to_end.sh) directly from GitHub on the **Client VM**:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/test_cse487_end_to_end.sh)
```

Or download and run locally:

```bash
curl -fsSL https://raw.githubusercontent.com/Pulok-Akibuzzaman/acme-pki-infrastructure/main/test_cse487_end_to_end.sh -o test_cse487_end_to_end.sh && chmod +x test_cse487_end_to_end.sh && ./test_cse487_end_to_end.sh
```

It runs **9 automated checks** and saves a clean, timestamped report in `~/client-certs/logs/e2e_audit_<timestamp>.log`:
1. **Network & DNS:** Pings Server and verifies wildcard `dig` resolution + reverse PTR lookup.
2. **CA Hierarchy:** Downloads RootCA and DV/OV/EV Sub-CAs and verifies signatures.
3. **TLS 1.2 & 1.3:** Verifies both handshakes return `Verify return code: 0 (ok)`.
4. **Web Portal & Endpoints:** Checks HTTP→HTTPS redirect and `/RootCA.pem`, `/ACMERootCA.pem`, `/crl/dvsubca.crl`, `/server-pgp.asc`, `/instructions.pdf`.
5. **ACME (Port `9000`):** Fetches the ACME directory and tests issuing a 5-minute cert (`e2e-test.cse487.com`).
6. **CRL & OCSP (Port `8888`):** Parses `dvsubca.crl` and queries the live OCSP responder.
7. **ECC & PGP:** Generates/decodes an ECC P-256 key and checks the PGP keyring.
8. **Server Log Pull (if SSH key is set up):** Collects `systemd` service status, `ss` ports, `ufw status`, Apache logs, UFW blocks, and Suricata `fast.log` from the Server VM.
9. **Firewall & Auto-Ban Test:** Verifies port `23` is blocked, and optionally (only if you type `y`) sends 25 `404` probes to verify the Server auto-bans the Client IP.

#### Option B — 6-Step Manual Walkthrough (From Client VM)

Follow these 6 steps in order (keep Step 6 for **last**, because it bans your Client IP!):

1. **Test Network & DNS:**
   ```bash
   ping -c 3 192.168.56.3
   dig www.cse487.com +short
   dig anything.cse487.com +short
   ```
   *(Both `dig` commands should print `192.168.56.3`.)*

2. **Test HTTPS & CA Web Portal:**
   ```bash
   openssl s_client -connect www.cse487.com:443 -tls1_2 < /dev/null 2>/dev/null | grep "Verify return code"
   openssl s_client -connect www.cse487.com:443 -tls1_3 < /dev/null 2>/dev/null | grep "Verify return code"
   ```
   Then open Firefox/LibreWolf → `https://www.cse487.com/index.php` → log in (`admin` / `admin123`) → generate/sign/renew a certificate. You should see a valid HTTPS padlock with no warnings.

3. **Test 5-Minute ACME Certificates:**
   Run the Client helper menu and choose option **`2`**:
   ```bash
   ~/client-certs/viva_demo.sh
   ```
   *(Prints `Not Before` and `Not After` timestamps 5 minutes apart.)*

4. **Test OCSP & CRL Revocation:**
   Run `~/client-certs/viva_demo.sh` and choose option **`3`** to refresh the CRL and query OCSP on port `8888`.

5. **Capture & Decrypt HTTPS Traffic in Wireshark:**
   - Open **Wireshark** on the Client VM and double-click the Host-Only interface (e.g., `enp0s8` or `eth1`).
   - Use display filter: `ip.addr == 192.168.56.3`
   - Run `~/client-certs/viva_demo.sh` and choose option **`4`** (launches browser with `SSLKEYLOGFILE=~/client-certs/sslkeys.log`).
   - In Wireshark: **Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename** → select `~/client-certs/sslkeys.log`. Encrypted TLS packets now decode into readable HTTP traffic (you can export `instructions.pdf` via **File → Export Objects → HTTP**).

6. **Test Firewall & Automated Intrusion Ban (Run Last):**
   - Probe closed Telnet port `23`: `nc -zv -w 2 192.168.56.3 23` (times out / blocked).
   - Run `~/client-certs/viva_demo.sh` and choose option **`6`** (sends 25 rapid `404` requests).
   - Check on **Server VM**: `sudo ufw status numbered` → you will see `192.168.56.4 DENY IN`.
   - **Restore Client access on Server VM:**
     ```bash
     sudo ufw delete deny from 192.168.56.4
     ```

---

## Quick Reference: Server Endpoints & Ports

| Service | Port | URL / Address |
| --- | --- | --- |
| **CA Web Portal (HTTPS)** | `443` | `https://cse487.com/index.php` (or `https://192.168.56.3/index.php`) |
| **Root CA Certificate** | `80` | `http://192.168.56.3/RootCA.pem` |
| **ACME Root CA Certificate** | `80` | `http://192.168.56.3/ACMERootCA.pem` |
| **DV CRL** | `80` | `http://192.168.56.3/crl/dvsubca.crl` |
| **Server PGP Public Key** | `80` | `http://192.168.56.3/server-pgp.asc` |
| **OCSP Responder** | `8888` | `http://192.168.56.3:8888` |
| **ACME Directory** | `9000` | `https://192.168.56.3:9000/acme/acme/directory` |
| **DNS (BIND9)** | `53` | `192.168.56.3` |
| **OpenSSH** | `22` | `ssh <user>@192.168.56.3` |

---

## Useful Commands During Demo / Viva

**On Server VM:**
```bash
# Check all running lab services
sudo systemctl status apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-defense

# Check open listening ports
ss -tulpn | grep -E ':(53|80|443|8888|9000)\b'

# Watch live firewall & Suricata IDS logs
sudo grep "UFW BLOCK" /var/log/ufw.log | tail -n 20
sudo tail -n 20 /var/log/suricata/fast.log
```

**On Client VM (`~/client-certs/viva_demo.sh` Menu Options):**
- `1` — Check DNS + TLS 1.2 & TLS 1.3 handshakes
- `2` — Request a new 5-minute ACME certificate
- `3` — Refresh CRL & query live OCSP responder (`:8888`)
- `4` — Open browser with `SSLKEYLOGFILE` for Wireshark HTTPS decryption
- `5` — Compare ECC P-256 vs. RSA-2048 keys
- `6` — Send 25 `404` probes to trigger Server UFW auto-ban

---

## Known Issues & Things to Watch Out For

1. **ACME HTTP-01 Challenge (`--standalone` on Port 80 & Wildcard DNS):**
   - In [`setup_server.sh`](./setup_server.sh), BIND9 sets a wildcard record (`* IN A $SERVER_IP`) in `/etc/bind/db.cse487.com` with no separate `A` record for `client`. Because of this, `client.cse487.com` or `e2e-test.cse487.com` resolves to the **Server VM** (`192.168.56.3`) instead of the **Client VM** (`192.168.56.4`), so `step-ca` on the Server connects to its own Apache2 server during HTTP-01 validation instead of the Client's `--standalone` listener.
   - Also, [`setup_client.sh`](./setup_client.sh), `viva_demo.sh`, and [`test_cse487_end_to_end.sh`](./test_cse487_end_to_end.sh) run `step ca certificate ... --standalone` without `sudo` (unlike [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf)), which normally needs `sudo` or `CAP_NET_BIND_SERVICE` to bind port `80` on Linux.
2. **OCSP Responder Scope & Query Target:**
   - On the Server, `cse487-ocsp.service` only checks `~/pki/dvsubca/index.txt` (`dvsubca.crt`), even though `ovsubca` and `evsubca` configs also advertise `http://$SERVER_IP:8888`.
   - [`setup_client.sh`](./setup_client.sh), `viva_demo.sh`, and [`test_cse487_end_to_end.sh`](./test_cse487_end_to_end.sh) query port `8888` with `-issuer RootCA.pem -cert dvsubca.crt`, whereas the Server's OCSP responder only tracks **leaf certificates** signed by `dvsubca` (use `server-leaf.crt` with `-issuer dvsubca.crt`, as shown in [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf)).
3. **`local-demo.test` in Verification Guide:**
   - [`End-to-End System Verification Guide.pdf`](./End-to-End%20System%20Verification%20Guide.pdf) Step 4 describes `https://local-demo.test` as serving a pre-revoked certificate, but in [`setup_server.sh`](./setup_server.sh) `local-demo.test` is a `ServerAlias` using the valid `wildcard-cse487.com-chain.pem` certificate. To test browser revocation (`SEC_ERROR_REVOKED_CERTIFICATE`), issue/revoke a test cert in the portal, refresh `revoked_list.crl` on the Client, or visit a site served with a revoked leaf cert.
4. **Repeated UFW Rules in `auto_defense.sh`:**
   - `cse487-defense.service` runs `~/auto_defense.sh` every 2 seconds without checking if the attacker IP is already blocked. Once an IP exceeds `20` `404`/`403` errors in `/var/log/apache2/access.log`, it keeps inserting duplicate `DENY` rules until logs rotate or are cleared.
5. **Re-running `setup_server.sh` Resets `~/pki` & Portal DB:**
   - Re-running [`setup_server.sh`](./setup_server.sh) deletes `~/pki` and `/var/lib/ca-portal/portal.db` (Phase 4), while keeping `~/.step/config/ca.json` if it already exists.
6. **File Naming & Browser `user.js`:**
   - Some PDF/script comments mention `setup_cse487_server_v6.sh` or `setup_cse487_client.sh`; in this repository they are named [`setup_server.sh`](./setup_server.sh) and [`setup_client.sh`](./setup_client.sh).
   - [`setup_client.sh`](./setup_client.sh) overwrites `$PROF_DIR/user.js` in Firefox/LibreWolf profiles with CRL testing preferences, and [`setup_server.sh`](./setup_server.sh) uses lab-only OpenSSL CLI calls (`*-nopass.key`) and a minimal placeholder `/var/www/html/instructions.pdf`.
