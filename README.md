# ACME PKI Infrastructure (Server & Client VMs)

## In Simple Words: What Is Happening & What We Are Achieving

This project builds a **miniature, private version of how real-world internet security (HTTPS, digital certificates, and network defense) works**, running safely between two VirtualBox machines (**Server VM** and **Client VM**):

- **What is happening:**
  1. **The Server VM acts as our own Certificate Authority (CA), DNS server, and Secure Web Server.** Instead of relying on public companies like Let's Encrypt or DigiCert, we build our own Root CA and three Sub-CAs (DV, OV, EV), host an HTTPS website and a web portal where users can generate keys and get certificates signed/renewed/revoked, run an automated 5-minute ACME certificate server (`step-ca`), check certificate status live (OCSP/CRL), and guard the server with a firewall, intrusion detection (Suricata), and an automated IP-blocking defense script.
  2. **The Client VM acts as a user and security tester.** It resolves domains using the Server's DNS, installs our private Root CAs so browsers show a trusted green padlock without security warnings, inspects TLS 1.2/1.3 handshakes and decrypts HTTPS traffic in Wireshark, requests short-lived ACME certificates automatically, exchanges PGP keys with the server, and tests whether the Server's firewall and automated defense successfully block unauthorized probes.
- **What we achieve:**
  - A working, reproducible **two-VM security lab** demonstrating end-to-end trust (Root CA → Sub-CA → Wildcard/Leaf Certificates), **TLS 1.2/1.3 encryption**, **automated certificate lifecycle** (manual portal + 5-minute ACME), **certificate revocation** (CRL & live OCSP), **Web-of-Trust PGP signing**, and **active cyber defense** (UFW + Suricata + automated 404/403 probe blocking).

---

Complete Server and Client VM infrastructure, automation scripts, and lab guides for the **CSE487 PKI & Network Security Lab**. The repository provides an end-to-end two-tier X.509 Public Key Infrastructure (PKI), multi-tier Certificate Authority (CA) Web Portal, BIND9 DNS, Apache2 TLS 1.2/1.3 HTTPS server, `step-ca` ACME server, live OCSP responder, CRL distribution, PGP mutual certification, UFW + Suricata IDS defense, and Client VM verification & Wireshark inspection tools.

---

## Repository Contents

| File | Description |
| --- | --- |
| [`setup_server.sh`](./setup_server.sh) | Interactive Server VM automated deployment script (v6) covering Phases 1–7, Bonus Tasks 1–3, and persistent `systemd` services. |
| [`Server VM Complete Setup & Viva Guide.pdf`](./Server%20VM%20Complete%20Setup%20&%20Viva%20Guide.pdf) | 15-page Server VM terminal handbook and viva reference for manual setup and verification on Debian / Peppermint OS. |
| [`setup_client.sh`](./setup_client.sh) | Interactive Client VM setup, OS/browser trust-store importer, TLS/ACME/OCSP/PGP test runner, and `viva_demo.sh` generator. |
| [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf) | 5-page Client VM testing, Wireshark inspection, HTTPS decryption, and viva demonstration handbook. |

---

## Architecture & Network Plan

Designed for a two-VM VirtualBox lab plus host gateway:

| Role | Hostname | Default Host-Only IP | Core Responsibilities |
| --- | --- | --- | --- |
| **Server VM** | `server` | `192.168.56.3/24` | Apache2 HTTPS (TLS 1.2/1.3), Multi-Tier CA Web Portal (PHP + SQLite), BIND9 DNS, OpenSSH, RootCA + DV/OV/EV Sub-CAs, CRL & OCSP Responder (`8888`), `step-ca` ACME Server (`9000`), PGP key export/signing, UFW, Suricata IDS, and `auto_defense.sh`. |
| **Client VM** | `client` | `192.168.56.4/24` | Trust store setup (OS + Firefox/LibreWolf), DNS & TLS 1.2/1.3 verification, Wireshark capture & HTTPS decryption, ACME 5-minute cert client, CRL/OCSP checks, PGP mutual signing, and firewall/IDS probe testing. |
| **Host PC** | `host` | `192.168.56.1` | VirtualBox Host-Only gateway (internal DHCP at `192.168.56.2`). |

### VirtualBox VM Recommendations (Low-Resource Setup)

- **RAM / Disk:** Tuned for **1 GB RAM / 10 GB Storage** per VM
- **Display:** Set **16 MB Video Memory** and disable **3D Acceleration** to reserve RAM for Apache2, BIND9, Suricata, `step-ca`, and Wireshark
- **Client 1 GB RAM Tip:** Keep only one browser tab open and close idle terminals when running Firefox/LibreWolf and Wireshark simultaneously
- **Network Adapters (configured while powered off):**
  - **Adapter 1:** NAT (internet access for `apt` packages and GitHub Releases)
  - **Adapter 2:** Host-Only Adapter (VM-to-VM lab network)
- **Client VM Cloning:** If cloning the Client VM from a Server/base VM snapshot, use **Full Clone** and **Generate new MAC addresses for all network adapters**
- **Supported OS:** Debian 12/13, Ubuntu 22.04/24.04, Kali, Linux Mint, or Peppermint OS (`apt` + `systemd` + `nmcli`)

---

## Part 1: Server VM Setup (`setup_server.sh`)

Deploy the Server VM first. Run [`setup_server.sh`](./setup_server.sh) as your **normal `sudo` user** (do **not** run directly as `root`):

```bash
chmod +x setup_server.sh
./setup_server.sh
```

### Server Interactive Prompts

Press Enter at any prompt to accept the default:

1. **Primary Domain:** `cse487.com`
2. **Network Configuration:** Auto-detects `192.168.56.x` (fallback `192.168.56.3`); optionally configures a static IP on `Wired connection 2` via `nmcli` (`ipv4.method manual`, DNS `127.0.0.1`).
3. **Sub-CA Private Key Passphrase:** min 4 chars (default: `cybersec123`)
4. **`step-ca` ACME Server Password:** min 4 chars (default: `cybersec123`)
5. **CA Web Portal Admin Credentials:** username (default: `admin`) & password (default: `admin123`)
6. **Server PGP Key Details:** Real Name (`CSE487 Server`), Email (`admin@<DOMAIN>`), optional passphrase
7. **Client PGP Public Key (Optional):** Path to `client-pgp.asc` if already copied to the Server VM for immediate import and signing

### Server Components Deployed

#### Phases 1–3: Base OS, Networking, Apache2, BIND9 DNS & OpenSSH
- Sets hostname to `server`, maps `127.0.1.1 server` in `/etc/hosts`, runs `apt update && apt upgrade -y`, and optionally sets static IP via `nmcli`.
- Installs `apache2`, `curl`, `bind9`, `bind9-utils`, `bind9-doc`, `bind9-dnsutils`, `openssh-server`, and `libnss3-tools`.
- Configures BIND9 (`/etc/bind/named.conf.options` & `/etc/bind/named.conf.local`):
  - Upstream forwarders `8.8.8.8` and `1.1.1.1` with `recursion yes` and `dnssec-validation no`.
  - Forward master zones for `$DOMAIN` (including wildcard `* IN A $SERVER_IP`) and `local-demo.test`.
  - Reverse `in-addr.arpa` PTR zone mapping `$SERVER_IP` to `server.$DOMAIN`.
- Points the Server VM's own DNS resolver (`nmcli` + `/etc/resolv.conf`) to `127.0.0.1`.

#### Phases 4–5: Two-Tier PKI Hierarchy & Wildcard Certificate (`~/pki`)
- **Root CA:** RSA 4096-bit, SHA-256, 10-year validity (`3650` days), `CN=ACME RootCA`, `O=ACME CA Bangladesh`.
- **Sub-CAs (`dvsubca`, `ovsubca`, `evsubca`):** RSA 4096-bit (encrypted key + `-nopass.key` for automated signing), `basicConstraints = critical, CA:TRUE, pathlen:0`, `keyUsage = critical, digitalSignature, cRLSign, keyCertSign`, 10-year validity.
- **OpenSSL Database:** `unique_subject = no` in `index.txt.attr` (prevents `TXT_DB error 2` on duplicate CNs/renewals), `copy_extensions = copy` for SANs, serial/CRL numbers starting at `1000`.
- **AIA/CDP Extensions:** Embeds `crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl` and `authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888`.
- **Wildcard SSL Cert:** RSA 2048-bit key signed by DVSubCA with SANs for `$DOMAIN`, `*.$DOMAIN`, `local-demo.test`, `*.local-demo.test`, `$SERVER_IP`, and `127.0.0.1`, bundled into `wildcard-$DOMAIN-chain.pem` (`Leaf + DVSubCA + RootCA`).

#### Phase 6: Apache2 TLS 1.2/1.3 & Multi-Tier CA Web Portal
- **HTTPS (`$DOMAIN-ssl.conf`, port `443`):** Enforces `SSLProtocol -all +TLSv1.2 +TLSv1.3`.
- **HTTP (`000-default.conf`, port `80`):** Redirects web traffic (`302`) to HTTPS while keeping `/RootCA.pem`, `/ACMERootCA.pem`, `/server-pgp.asc`, `/crl/*`, and `?download=*` accessible over plain HTTP.
- **CA Portal (`/var/www/html/index.php` + `/var/lib/ca-portal/portal.db`):**
  - Public downloads for Root CA, DV/OV/EV Sub-CAs, DV CRL, and stub `instructions.pdf`.
  - Subscriber registration/login and seeded Admin login (`users` and `user_certs` SQLite tables).
  - **Step 1:** Generate RSA-2048 or ECC (`prime256v1` / P-256) Key Pair & CSR (optional AES-256 encryption), view OpenSSL-decoded parameters, and download `.key` / `.csr`.
  - **Step 2:** Sign CSR under **DV**, **OV**, or **EV** Sub-CA with custom comma-separated SANs and download `-chain.pem`.
  - **Step 3:** Certificate inventory with ownership-enforced one-click **Renew** and **Revoke** (regenerates CRL).

#### Phase 7: UFW Firewall & Suricata IDS
- Default-deny incoming, default-allow outgoing, `medium` logging, allowing `22/tcp` (with `ufw limit 22/tcp`), `53`, `80/tcp`, `443/tcp`, `8888/tcp`, and `9000/tcp`.
- Runs `suricata-update` and enables `suricata`.

#### Bonus 1–3 & Persistent `systemd` Services
- **Bonus 1 (`step-ca` ACME Server):** Installs latest `step-cli` & `step-ca` `.deb` packages from GitHub Releases, initializes **CyberSec ACME CA** on `:9000` with 5-minute certificate claims (`min: 1m`, `max: 5m`, `default: 5m`), publishes `/var/www/html/ACMERootCA.pem`, and imports both Root CAs into Server OS & LibreWolf/Firefox NSS trust stores.
- **Bonus 2 (CRL, OCSP, ECC vs. RSA, PGP):** Runs a test revocation (`revoke-test.$DOMAIN`), generates `~/rsa.key` & `~/ecc.key`, creates Server PGP key, and exports `/var/www/html/server-pgp.asc` (and optionally signs `client-pgp.asc`).
- **Bonus 3 (`auto_defense.sh` & `systemd`):** Creates `~/auto_defense.sh` (detects any IP with `> 20` HTTP `404`/`403` hits in `/var/log/apache2/access.log` and blocks it via `sudo ufw insert 1 deny from "$ATTACKER_IP"`). Enables three persistent services:
  - `step-ca.service` — ACME server (`:9000`)
  - `cse487-ocsp.service` — OpenSSL OCSP responder (`:8888`)
  - `cse487-defense.service` — Runs `~/auto_defense.sh` every 2 seconds as `root`

---

## Part 2: Client VM Setup & Testing (`setup_client.sh`)

Once the Server VM is running, run [`setup_client.sh`](./setup_client.sh) on the Client VM as your **normal `sudo` user** (do **not** run directly as `root`):

```bash
chmod +x setup_client.sh
./setup_client.sh
```

### Client Interactive Prompts

1. **Server Primary Domain:** `cse487.com`
2. **Server VM Host-Only IP:** `192.168.56.3`
3. **Client Network Configuration:** Auto-detects `192.168.56.x` (fallback `192.168.56.4`); optionally configures static IP on `Wired connection 2` via `nmcli` with DNS pointed to `$SERVER_IP`.
4. **Passwordless SSH Setup (Optional):** Generates `~/.ssh/id_ed25519` and runs `ssh-copy-id` to `<SERVER_USER>@<SERVER_IP>`.
5. **Client PGP Key Details:** Real Name (`CSE487 Client`) and Email (`client@<DOMAIN>`).
6. **Automated Bonus Demos:** Option to run ACME 5-min cert request, OCSP check, and ECC/RSA generation immediately (`Y/n`, default `Y`).

### Client Components & Tasks Executed

#### Phase 1: Hostname, DNS & SSH
- Sets hostname to `client` and updates `/etc/hosts` (`127.0.1.1 client`) to avoid mDNS/NetBIOS collisions when cloned.
- Points DNS (`nmcli` + `/etc/resolv.conf`) to `$SERVER_IP` so all queries resolve via the Server's BIND9 service.

#### Phase 2: Tooling Installation
- Installs `curl`, `wget`, `dnsutils`, `netcat-openbsd`, `apache2-utils`, `libnss3-tools`, `gnupg`, `openssl`, and `wireshark` (enables non-root capture via `wireshark-common/install-setuid` and adds `$USER` to the `wireshark` group — requires one re-login for Wireshark GUI capture).

#### Phase 3: Trust Stores & DNS / TLS Verification
- Downloads `RootCA.pem`, `dvsubca.crt`, and `dvsubca.crl` (`revoked_list.crl`) into `~/client-certs/`.
- Installs `RootCA.pem` into Debian OS trust (`/usr/local/share/ca-certificates/ProjectRootCA.crt` + `update-ca-certificates`) and Firefox/LibreWolf NSS profiles (`certutil`), and enables local CRL testing in `user.js`.
- Verifies wildcard DNS (`www.$DOMAIN`, `cse.$DOMAIN`, `local-demo.test`) and TLS 1.2 / TLS 1.3 handshakes (`Verify return code: 0 (ok)`).

#### Phase 4: Firewall Probe & HTTP Load Test
- Probes closed port `23` (`nc -zv -w 2 "$SERVER_IP" 23`) to generate a `UFW BLOCK` entry on the Server VM.
- Runs ApacheBench HTTP load against the Server (`ab -n 50 -c 5 http://${SERVER_IP}/RootCA.pem` in script; `ab -n 100 -c 10 http://$SERVER_IP/` in the guide).

#### Bonus 1–3 & Interactive Viva Demo Helper (`~/client-certs/viva_demo.sh`)
- Installs `step-cli` from GitHub Releases, trusts `ACMERootCA.pem` in OS + browser NSS stores, and requests a 5-minute ACME certificate (`client.$DOMAIN`) via `--standalone` HTTP-01.
- Generates `~/client-certs/rsa-${DOMAIN}.key` and `~/client-certs/ecc-${DOMAIN}.key`, queries the Server OCSP responder (`:8888`), generates Client PGP key (`~/client-certs/client-pgp.asc`), and imports & signs `server-pgp.asc`.
- Creates an interactive menu script at `~/client-certs/viva_demo.sh` with 6 demo actions:
  1. Verify DNS + TLS 1.2 & TLS 1.3 handshakes
  2. Request a new 5-minute ACME certificate (`HTTP-01`)
  3. Refresh CRL & query live OCSP responder (`:8888`)
  4. Launch Firefox/LibreWolf with `SSLKEYLOGFILE=~/client-certs/sslkeys.log` for Wireshark HTTPS decryption
  5. Decode ECC P-256 vs. RSA-2048 key parameters
  6. Send 25 rapid `404` probes to trigger the Server's automated UFW IP ban

---

## Server Endpoints & Ports

| Service | Protocol / Port | Endpoint / URL |
| --- | --- | --- |
| **CA Web Portal (HTTPS)** | TCP `443` | `https://<DOMAIN>/index.php` or `https://<SERVER_IP>/index.php` |
| **Root CA Download** | TCP `80` | `http://<SERVER_IP>/RootCA.pem` |
| **ACME Root CA Download** | TCP `80` | `http://<SERVER_IP>/ACMERootCA.pem` |
| **DV Sub-CA CRL** | TCP `80` | `http://<SERVER_IP>/crl/dvsubca.crl` |
| **Server PGP Public Key** | TCP `80` | `http://<SERVER_IP>/server-pgp.asc` |
| **OCSP Responder** | TCP `8888` | `http://<SERVER_IP>:8888` |
| **ACME Directory (RFC 8555)** | TCP `9000` | `https://<SERVER_IP>:9000/acme/acme/directory` |
| **DNS Server (BIND9)** | TCP/UDP `53` | `@<SERVER_IP>` |
| **SSH Server** | TCP `22` | `ssh <USER>@<SERVER_IP>` |

---

## Verification & Wireshark Workflows

### Server VM Checks

```bash
# DNS resolution (forward & reverse)
dig +short cse487.com @127.0.0.1
dig -x 192.168.56.3 @127.0.0.1

# Active listening ports (53, 80, 443, 8888, 9000)
ss -tulpn | grep -E ':(53|80|443|8888|9000)\b'

# Persistent systemd services
sudo systemctl status apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-defense

# Query ACME directory
curl -sk "https://127.0.0.1:9000/acme/acme/directory" | head -n 5

# Defense & IDS logs
sudo ufw status numbered
sudo grep "UFW BLOCK" /var/log/ufw.log | tail -n 20
sudo tail -n 20 /var/log/suricata/fast.log
```

### Client VM Wireshark & OCSP Checks

- **Client ↔ Server Isolation:** `ip.addr == 192.168.56.3 && ip.addr == 192.168.56.4`
- **Normal HTTP / HTTPS Traffic:** `(http || tls) && ip.addr == 192.168.56.3`
- **Blocked Probes / High-Rate Traffic:** `(tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.addr == 192.168.56.3) || tcp.flags.reset == 1`
- **HTTPS Decryption in Wireshark:** Launch browser with `SSLKEYLOGFILE=~/client-certs/sslkeys.log` (option `4` in `viva_demo.sh`), configure Wireshark via **Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename**, then export HTTP objects (**File → Export Objects → HTTP**) to reconstruct `instructions.pdf`.
- **Live OCSP Check for Server Leaf Cert (from Client VM):**
  ```bash
  openssl s_client -connect "$SERVER_IP:443" -servername "www.$DOMAIN" < /dev/null 2>/dev/null \
    | openssl x509 -out ~/client-certs/server-leaf.crt
  openssl ocsp -CAfile ~/client-certs/RootCA.pem \
    -issuer ~/client-certs/dvsubca.crt \
    -url "http://$SERVER_IP:8888" \
    -cert ~/client-certs/server-leaf.crt
  ```

---

## Known Issues & Caveats

The following behaviors and limitations exist in the current scripts and guides:

1. **ACME HTTP-01 Challenge (`client.$DOMAIN` DNS & Port 80 Privileges):**
   - In [`setup_server.sh`](./setup_server.sh), `/etc/bind/db.$DOMAIN` defines `* IN A $SERVER_IP` with no dedicated `A` record for `client`. Consequently, `client.$DOMAIN` resolves to `$SERVER_IP` (`192.168.56.3`) instead of `$CLIENT_IP` (`192.168.56.4`), causing `step-ca` HTTP-01 validation from the Server to connect to Apache2 on the Server rather than the Client's `--standalone` listener.
   - Additionally, [`setup_client.sh`](./setup_client.sh) runs `step ca certificate ... --standalone` without `sudo` (unlike [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf)), which requires `sudo` or `CAP_NET_BIND_SERVICE` to bind port `80`.
2. **OCSP Responder Scope & Client Query Target:**
   - On the Server, `cse487-ocsp.service` only indexes `~/pki/dvsubca/index.txt` (`dvsubca.crt`), even though `ovsubca/openssl.cnf` and `evsubca/openssl.cnf` also advertise `authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888`.
   - In [`setup_client.sh`](./setup_client.sh) (and `viva_demo.sh` option `3`), the OCSP check passes `-issuer RootCA.pem -cert dvsubca.crt` to port `8888`, whereas the Server's OCSP responder only tracks leaf certificates issued by `dvsubca` (use `server-leaf.crt` with `-issuer dvsubca.crt` as shown in the Client PDF guide).
3. **Repeated UFW Rule Insertion in `auto_defense.sh`:**
   - `cse487-defense.service` executes `~/auto_defense.sh` every 2 seconds without checking if `$ATTACKER_IP` is already blocked in UFW. Once an IP exceeds 20 `404`/`403` entries in `/var/log/apache2/access.log`, `ufw insert 1 deny from "$ATTACKER_IP"` repeats on every cycle until the log is rotated/cleared (and `head -n 1` processes only the first matching IP).
   - Running option `6` in `viva_demo.sh` intentionally triggers this ban against the Client VM; delete the resulting UFW rule on the Server VM (`sudo ufw status numbered` / `sudo ufw delete <num>`) afterwards to restore Client access.
4. **Destructive PKI & Portal DB Reset on Server Re-run:**
   - Re-running [`setup_server.sh`](./setup_server.sh) removes `~/pki` and `/var/lib/ca-portal/portal.db` (Phase 4) while skipping `step ca init` if `~/.step/config/ca.json` already exists (Bonus 1).
5. **Client `user.js` Overwrite & Script Filename References:**
   - [`setup_client.sh`](./setup_client.sh) overwrites `$PROF_DIR/user.js` inside Firefox/LibreWolf profiles with CRL testing preferences.
   - Internal comments/instructions in [`setup_client.sh`](./setup_client.sh) and [`Client VM Testing & Viva Guide.pdf`](./Client%20VM%20Testing%20&%20Viva%20Guide.pdf) reference `setup_cse487_server_v6.sh` and `setup_cse487_client.sh`, which correspond to [`setup_server.sh`](./setup_server.sh) and [`setup_client.sh`](./setup_client.sh) in this repository.
6. **Web Portal UI & Lab-Only Security Posture:**
   - The portal header links only to `/crl/dvsubca.crl` (OV/EV CRLs are generated at `/crl/ovsubca.crl` and `/crl/evsubca.crl`), `/var/www/html/instructions.pdf` is a minimal placeholder (`%PDF-1.4 Sample Project File`), and the PHP portal invokes OpenSSL CLI commands directly using `*-nopass.key` files — intended strictly for isolated lab demonstrations.
