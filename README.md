# ACME PKI Infrastructure (Server Side)

> **Status:** Server VM infrastructure and automated deployment are implemented. Client VM scripts and documentation will be added in a future update.

This repository contains the Server VM setup for the **CSE487 PKI & Network Security Lab**, providing a complete two-tier X.509 Public Key Infrastructure (PKI), multi-tier Certificate Authority (CA) Web Portal, BIND9 DNS, Apache2 TLS 1.2/1.3 HTTPS server, `step-ca` ACME server, live OCSP responder, CRL distribution, PGP key exchange, UFW firewall, Suricata IDS, and an automated log-triage defense daemon.

---

## Repository Contents

| File | Description |
| --- | --- |
| [`setup_server.sh`](./setup_server.sh) | Interactive, persistent Server VM deployment script (v6) covering Phases 1–7 and Bonus Tasks 1–3, plus `systemd` services. |
| [`Server VM Complete Setup & Viva Guide.pdf`](./Server%20VM%20Complete%20Setup%20&%20Viva%20Guide.pdf) | 15-page step-by-step terminal handbook and viva reference for manual setup and verification on Debian / Peppermint OS. |

---

## Architecture & Network Plan

Designed for a two-VM VirtualBox lab (plus host gateway):

| Role | Hostname | Default Host-Only IP | Core Responsibilities |
| --- | --- | --- | --- |
| **Server VM** *(this repo)* | `server` | `192.168.56.3/24` | Apache2 HTTPS (TLS 1.2/1.3), Multi-Tier CA Web Portal (PHP + SQLite), BIND9 DNS, OpenSSH, RootCA + DV/OV/EV Sub-CAs, CRL & OCSP Responder (`8888`), `step-ca` ACME Server (`9000`), PGP key export/signing, UFW, Suricata IDS, and `auto_defense.sh`. |
| **Client VM** *(coming later)* | `client` | `192.168.56.4/24` | Browser & Wireshark TLS inspection, ACME short-lived certificate client, CRL/OCSP verification, PGP mutual signing, and probe testing. |
| **Host PC** | `host` | `192.168.56.1` | VirtualBox Host-Only gateway (internal DHCP at `192.168.56.2`). |

### VirtualBox VM Recommendations (Low-Resource Setup)

- **RAM / Disk:** Works on **1 GB RAM / 10 GB Storage**
- **Display:** Set **16 MB Video Memory** and disable **3D Acceleration** to preserve RAM for Apache2, BIND9, Suricata, and `step-ca`
- **Network Adapters (configured while powered off):**
  - **Adapter 1:** NAT (internet access for packages and GitHub downloads)
  - **Adapter 2:** Host-Only Adapter (VM-to-VM lab network)
- **Supported OS:** Debian 12/13, Ubuntu 22.04/24.04, Kali, Linux Mint, or Peppermint OS (`apt` + `systemd`)

---

## Quick Start (Automated Server Deployment)

Run [`setup_server.sh`](./setup_server.sh) as your **normal `sudo` user** (do **not** execute directly as `root`):

```bash
chmod +x setup_server.sh
./setup_server.sh
```

### Interactive Configuration Prompts

The script prompts for the following settings (pressing Enter accepts the defaults):

1. **Primary Domain:** `cse487.com`
2. **Network Configuration:**
   - Auto-detects `192.168.56.x` Host-Only IP (or falls back to the first active IP / `192.168.56.3`).
   - Optionally configures a static IP on `Wired connection 2` via `nmcli` (`ipv4.method manual`, DNS `127.0.0.1`).
3. **Sub-CA Private Key Passphrase:** min 4 chars (default: `cybersec123`)
4. **`step-ca` ACME Server Password:** min 4 chars (default: `cybersec123`)
5. **CA Web Portal Admin Credentials:** username (default: `admin`) & password (default: `admin123`)
6. **Server PGP Key Details:** Real Name (`CSE487 Server`), Email (`admin@<DOMAIN>`), optional passphrase
7. **Client PGP Public Key (Optional):** Path to `client-pgp.asc` (e.g., `~/client-pgp.asc`) if already copied to the Server VM for immediate import and signing

---

## Implemented Server Components

### Part A — Core Infrastructure & Two-Tier PKI (Phases 1–7)

#### Phase 1 & 2: Hostname, Updates & Network
- Sets hostname to `server` (`hostnamectl`) and adds `127.0.1.1 server` to `/etc/hosts`.
- Runs `apt update && apt upgrade -y`.
- Optionally applies static IPv4 (`192.168.56.3/24`) and local DNS (`127.0.0.1`) via `nmcli`.

#### Phase 3: Apache2, BIND9 DNS & OpenSSH
- Installs `apache2`, `curl`, `bind9`, `bind9-utils`, `bind9-doc`, `bind9-dnsutils`, `openssh-server`, and `libnss3-tools`.
- Configures BIND9 (`/etc/bind/named.conf.options` & `/etc/bind/named.conf.local`):
  - Upstream forwarders `8.8.8.8` and `1.1.1.1` with `recursion yes` and `dnssec-validation no` so both lab and internet domains resolve.
  - Authoritative forward master zones for `$DOMAIN` (including wildcard `*`) and `local-demo.test` pointing to `$SERVER_IP`.
  - Reverse `in-addr.arpa` PTR zone mapping `$SERVER_IP` back to `server.$DOMAIN`.
- Sets the Server VM's own resolver (`/etc/resolv.conf` and active `nmcli` connections) to `127.0.0.1`.

#### Phase 4: Two-Tier PKI Hierarchy (`~/pki`)
- Builds a Root CA and three Sub-CAs in `~/pki/{rootca,dvsubca,ovsubca,evsubca}`:
  - **Root CA:** RSA 4096-bit, SHA-256, 10-year validity (`3650` days), `CN=ACME RootCA`, `O=ACME CA Bangladesh`.
  - **Sub-CAs (`DV`, `OV`, `EV`):** RSA 4096-bit (encrypted key + `-nopass.key` for automated signing), `basicConstraints = critical, CA:TRUE, pathlen:0`, `keyUsage = critical, digitalSignature, cRLSign, keyCertSign`, 10-year validity.
  - **Database Settings:** `unique_subject = no` in `index.txt.attr` (prevents `TXT_DB error 2` on renewals/duplicate CNs), `copy_extensions = copy` to preserve CSR SANs, serial/CRL numbers starting at `1000`.
  - **Revocation Extensions:** Embeds `crlDistributionPoints = URI:http://$SERVER_IP/crl/${TIER}subca.crl` and `authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888`.

#### Phase 5: Wildcard SSL Certificate & Chain Bundle
- Generates an RSA 2048-bit wildcard key and CSR for `*.$DOMAIN` with SANs covering `$DOMAIN`, `*.$DOMAIN`, `local-demo.test`, `*.local-demo.test`, `$SERVER_IP`, and `127.0.0.1`.
- Signs the leaf certificate using **DVSubCA** and builds `wildcard-$DOMAIN-chain.pem` (`Leaf + DVSubCA + RootCA`).

#### Phase 6: Apache2 TLS 1.2/1.3 & Multi-Tier CA Web Portal
- Configures Apache2 HTTPS (`$DOMAIN-ssl.conf`, port `443`) enforcing `SSLProtocol -all +TLSv1.2 +TLSv1.3`.
- Configures HTTP (`000-default.conf`, port `80`) to redirect web traffic (`302`) to HTTPS while keeping `/RootCA.pem`, `/ACMERootCA.pem`, `/server-pgp.asc`, `/crl/*`, and `?download=*` accessible over HTTP.
- Deploys `/var/www/html/index.php` backed by SQLite (`/var/lib/ca-portal/portal.db` with `users` and `user_certs` tables):
  - **Public Trust Downloads:** Root CA, DV/OV/EV Sub-CAs, DV CRL, and stub `instructions.pdf`.
  - **Auth & RBAC:** User registration/login and seeded Admin account (Admin views all certificates; subscribers view and manage only their own).
  - **Step 1 (Key & CSR Generator):** Generates RSA-2048 or ECC (`prime256v1` / P-256) keys with optional AES-256 encryption, displays OpenSSL-decoded parameters, and provides one-click `.key` and `.csr` downloads.
  - **Step 2 (Multi-Tier Signing):** Signs pasted or generated CSRs under **DV**, **OV**, or **EV** Sub-CA with custom comma-separated SANs (auto-populates from CSR CN if left blank) and provides a one-click `-chain.pem` download.
  - **Step 3 (Lifecycle Management):** Certificate inventory table with one-click **Renew** (generates new key/CSR/cert under the same tier and SANs, revokes the old cert, updates CRL) and **Revoke** (revokes cert and regenerates the tier's CRL).

#### Phase 7: UFW Firewall & Suricata IDS
- Configures UFW with default-deny incoming, default-allow outgoing, `medium` logging, and opens:
  - `22/tcp` (OpenSSH, with `ufw limit 22/tcp` brute-force protection)
  - `53` (BIND9 DNS)
  - `80/tcp` (Apache2 HTTP)
  - `443/tcp` (Apache2 HTTPS)
  - `8888/tcp` (OpenSSL OCSP Responder)
  - `9000/tcp` (`step-ca` ACME Server)
- Runs `suricata-update` and enables the `suricata` service.

---

### Part B — Bonus Features & Persistence (Bonus 1–3)

#### Bonus 1: `step-ca` ACME Server & Trust Store Integration
- Downloads the latest `step-cli` and `step-ca` `amd64.deb` packages directly from GitHub Releases (bypassing Smallstep repo TLS and GitHub API rate-limit issues).
- Initializes **CyberSec ACME CA** listening on `:9000` (`~/.step/config/ca.json`) with an ACME provisioner configured for short-lived certificates:
  - `minTLSCertDuration`: `1m`
  - `maxTLSCertDuration`: `5m`
  - `defaultTLSCertDuration`: `5m`
- Publishes the ACME root cert at `/var/www/html/ACMERootCA.pem`.
- Installs both `RootCA.pem` and `ACMERootCA.pem` into the Server OS trust store (`/usr/local/share/ca-certificates/` + `update-ca-certificates`) and LibreWolf/Firefox NSS profiles (`certutil`).

#### Bonus 2: CRL, Live OCSP Responder, RSA vs. ECC & PGP Web of Trust
- Runs a test revocation (`revoke-test.$DOMAIN`) and generates `/var/www/html/crl/dvsubca.crl`.
- Generates `~/rsa.key` (RSA 2048-bit) and `~/ecc.key` (ECC `prime256v1`) for key-size comparison.
- Generates a 2048-bit Server PGP key pair in GnuPG, exports the ASCII-armored public key to `~/server-pgp.asc` and `/var/www/html/server-pgp.asc`, and optionally imports/signs `client-pgp.asc`.

#### Bonus 3: Automated Log-Triage Defense & `systemd` Services
- Creates `~/auto_defense.sh`, which inspects `/var/log/apache2/access.log` for any source IP generating **more than 20 HTTP `404` or `403` errors** and blocks it immediately via `sudo ufw insert 1 deny from "$ATTACKER_IP"`.
- Registers and starts three persistent `systemd` units:
  - `step-ca.service` — Smallstep ACME server (`:9000`)
  - `cse487-ocsp.service` — OpenSSL OCSP responder (`:8888`)
  - `cse487-defense.service` — Runs `~/auto_defense.sh` in a 2-second loop as `root`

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

## Verification & Monitoring Commands

```bash
# Check DNS resolution (forward & reverse)
dig +short cse487.com @127.0.0.1
dig -x 192.168.56.3 @127.0.0.1

# Check active listening ports (53, 80, 443, 8888, 9000)
ss -tulpn | grep -E ':(53|80|443|8888|9000)\b'

# Check systemd service statuses
sudo systemctl status apache2 named ssh ufw suricata step-ca cse487-ocsp cse487-defense

# Query ACME directory
curl -sk "https://127.0.0.1:9000/acme/acme/directory" | head -n 5

# Query OCSP status for the test-revoked certificate
openssl ocsp -CAfile ~/pki/rootca/certs/rootca.crt \
  -issuer ~/pki/dvsubca/certs/dvsubca.crt \
  -cert ~/test-revoke.crt \
  -url http://127.0.0.1:8888

# Live defense & IDS logs
sudo ufw status numbered
sudo grep "UFW BLOCK" /var/log/ufw.log | tail -n 20
sudo tail -n 20 /var/log/suricata/fast.log
```

---

## Known Issues & Caveats (Server Side)

The following behaviors and limitations exist in the current [`setup_server.sh`](./setup_server.sh) implementation:

1. **OCSP Responder Only Serves DVSubCA:** `cse487-ocsp.service` starts `openssl ocsp` using `~/pki/dvsubca/index.txt` and `dvsubca.crt`. Although `ovsubca/openssl.cnf` and `evsubca/openssl.cnf` also include `authorityInfoAccess = OCSP;URI:http://$SERVER_IP:8888`, querying port `8888` for OV or EV certificates will not resolve against `ovsubca` or `evsubca` indexes.
2. **Repeated UFW Rule Insertion in `auto_defense.sh`:** `cse487-defense.service` runs `~/auto_defense.sh` every 2 seconds without checking whether `$ATTACKER_IP` already has a `DENY` rule in UFW. Once an IP accumulates `> 20` `404`/`403` entries in `/var/log/apache2/access.log`, `ufw insert 1 deny from "$ATTACKER_IP"` will keep re-inserting rules on subsequent iterations until the log is cleared/rotated (and `head -n 1` processes only the first matching IP).
3. **Destructive PKI & Portal DB Reset on Re-run:** Re-running `setup_server.sh` deletes `~/pki` and `/var/lib/ca-portal/portal.db` (Phase 4) while keeping any existing `~/.step/config/ca.json` if already present (Bonus 1).
4. **Web Portal UI Links vs. Multi-Tier CRLs:** The portal header button links only to `/crl/dvsubca.crl` (OV/EV CRLs are generated at `/crl/ovsubca.crl` and `/crl/evsubca.crl` when certs are revoked, without top-bar buttons), and `/var/www/html/instructions.pdf` is a minimal placeholder file (`%PDF-1.4 Sample Project File`).
5. **Lab-Only Security Posture:** The PHP portal invokes OpenSSL CLI commands directly for key/CSR generation and signing, and stores `*-nopass.key` files for automated Sub-CA signing. Intended strictly for isolated lab demonstrations.
