# CSE487 Track 2 (Dhrubotara PKI) — Complete 2-VM Setup & Red vs. Blue Exercise Guideline

> **Source Reference:** Organized from [`RedBlue/ATTACK_GUIDE_2VM.txt`](../RedBlue/ATTACK_GUIDE_2VM.txt) and aligned with the verified scripts:
> - [`Server/setup_server.sh`](../Server/setup_server.sh)
> - [`Client/setup_client.sh`](../Client/setup_client.sh)
> - [`Upgrade/install_track2_upgrade.sh`](../Upgrade/install_track2_upgrade.sh)
> - [`RedBlue/attacker/setup_attacker.sh`](../RedBlue/attacker/setup_attacker.sh)
> - [`RedBlue/defender/make_red_kit.sh`](../RedBlue/defender/make_red_kit.sh)

---

## 1. Topology, Domain & Lab Conventions

This 2-VM workflow consolidates the **Client** and **Attacker** roles onto a single Client VM (`192.168.56.4`), eliminating the need for a separate third Attacker VM while preserving full Red vs. Blue detection, SOC visualization, auto-revocation, and purple-team reporting.

| Role / Host | VirtualBox NICs | IP Address | Primary Responsibilities |
| --- | --- | --- | --- |
| **Server VM** (`server`) | Adapter 1: NAT<br>Adapter 2: Host-Only | `192.168.56.3/24` | BIND9 DNS, Two-Tier OpenSSL PKI, Apache2 TLS/mTLS portals, `step-ca` ACME (`:9000`), OCSP (`:8888–8890`), PAdES + TSA (`:8318`), `pki-approval`, `blue_team.py` (`dhrubotara-blue`), SOC (`/soc/`), UFW, Suricata |
| **Client / Attacker VM** (`client`) | Adapter 1: NAT<br>Adapter 2: Host-Only | `192.168.56.4/24` | `dnsmasq` split-DNS, OS/browser trust anchors, Firefox/LibreWolf live OCSP, `viva_demo.sh`, `red_team.py` (18 scenarios), rogue CA material (`~/red-kit/rogue/`) |
| **Host PC** | VirtualBox Host-Only Gateway | `192.168.56.1` | Host browser access to SOC dashboard (allowlisted; never contained by UFW) |
| **Offline Root CA VM** *(Optional for R4 Ceremony)* | No network adapter | Offline | Stores exported AES-256 `rootca.key` via `RootCA/root_ceremony.sh` |

### Domain & Service Naming Rules
- **Primary Domain:** Use your chosen `.test` domain consistently everywhere (for example `pulok.test` or `dhrubotara.test`).
  - During `Server/setup_server.sh` and `Client/setup_client.sh`, enter your chosen domain at Prompt 1 (e.g., `pulok.test`).
  - When invoking Red/Blue scripts, always pass your domain explicitly:
    - `DOMAIN=pulok.test ./setup_attacker.sh`
    - `DOMAIN=pulok.test ./make_red_kit.sh`
    - `~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain pulok.test --kit ~/red-kit ...`
  - *(If you leave out `--domain`, `red_team.py` defaults to `dhrubotara.test`.)*
- **Blue-Team Service & Paths:** The systemd service (`dhrubotara-blue`) and log directory (`/var/log/dhrubotara-blue`) always retain the `dhrubotara` identifier regardless of your chosen `.test` domain — leave them as-is.
- **Server Hardened SSH Port:** `3000` (port `22` is closed/disabled). Always use `ssh -p 3000 <user>@192.168.56.3` and `scp -P 3000 ...`.
- **Lab Secrets File:** Passphrases and portal admin credentials created by `Server/setup_server.sh` are stored once in root-only `/root/dhrubotara-lab-secrets.txt` (`sudo cat /root/dhrubotara-lab-secrets.txt`).

---

## 2. Part 1 — VirtualBox Network Configuration (Do Once, VMs Powered Off)

For **both** Server VM and Client VM, open **Settings → Network**:
1. **Adapter 1:** Attached to **NAT** *(used for `apt` / `pip` package installation)*.
2. **Adapter 2:** Attached to **Host-Only Adapter** *(isolated Server ↔ Client lab traffic)*.

Verify addressing and connectivity after booting both VMs:
```bash
# On each VM — confirm Host-Only IP (192.168.56.3 on Server, 192.168.56.4 on Client)
hostname -I

# On Client VM — confirm reachability to Server VM
ping -c 2 192.168.56.3
```

---

## 3. Part 2 — Server VM Setup (`192.168.56.3`)

Run all commands below as your normal `sudo` user (e.g., `pulok`) inside the cloned repository directory on the **Server VM**:

### 3.1 Base PKI, Portals, DNS & Hardening Install
```bash
cd ~/Downloads/acme-pki-infrastructure   # or your cloned repo path
chmod +x Server/setup_server.sh
./Server/setup_server.sh
```
When prompted, enter your primary domain (e.g., `pulok.test` or `dhrubotara.test`), confirm `192.168.56.3` (Server IP), `192.168.56.4` (Client IP), SSH port `3000`, and either enter passphrases or press `Enter` to auto-generate random secrets into `/root/dhrubotara-lab-secrets.txt`.

### 3.2 Track 2 v10 Upgrade (Approvals, PAdES/TSA, Blue Team, SOC, Red Tools)
```bash
bash Upgrade/install_track2_upgrade.sh
```
This installs:
- `pki-approval` two-person approval workflow + `change-request.php`
- Reason-coded TLS/mTLS refusal logging (`ssl:info` + `upload-ssl-error.log`)
- PAdES embedded PDF signing (`pyhanko`) + local RFC 3161 TSA (`:8318`) + `verify-pdf.php`
- `blue_team.py` (`dhrubotara-blue.service`) + live SOC dashboard (`https://<domain>/soc/`)
- Exercise kit scripts under `~/redblue/`

### 3.3 Ensure Updated `blue_team.py` & Clean Baseline State
If updating an existing Server VM or resetting after an interrupted run (prevents `JSONDecodeError` on empty `ca_baseline.json`):
```bash
sudo install -m 755 RedBlue/defender/blue_team.py /usr/local/lib/dhrubotara/blue_team.py
cp RedBlue/defender/blue_team.py ~/redblue/defender/
sudo rm -f /var/log/dhrubotara-blue/ca_baseline.json
sudo systemctl reset-failed dhrubotara-blue
sudo systemctl restart dhrubotara-blue
systemctl status dhrubotara-blue --no-pager
```

### 3.4 Verify Blue-Team Health & Live Log Stream
```bash
# MUST be run with sudo to view system/service logs cleanly
sudo journalctl -fu dhrubotara-blue
```
Expected startup message (with **no** Python traceback):
```text
[blue] Dhrubotara blue team watching ... CA databases. ...
```
Confirm the SOC JSON feed responds:
```bash
curl -s http://127.0.0.1/soc/state.json | head -c 300 ; echo
```
> **Tip:** Keep `sudo journalctl -fu dhrubotara-blue` open in a dedicated Server terminal throughout the attack demonstration.

---

## 4. Part 3 — Client VM Setup (`192.168.56.4`)

Run on the **Client VM** as your normal `sudo` user:
```bash
cd ~/Downloads/acme-pki-infrastructure   # or your cloned repo path
chmod +x Client/setup_client.sh
./Client/setup_client.sh
```

Recommended prompt responses (adjust `<domain>` to match Part 2, e.g., `pulok.test`):

| Prompt | Value |
| --- | --- |
| Server primary domain | `pulok.test` *(must match Server VM)* |
| Server VM Host-Only IP | `192.168.56.3` |
| Client VM Host-Only IP | `192.168.56.4` |
| Server Hardened SSH Port | `3000` |
| Passwordless SSH setup | `y` |
| Install Nmap & hping3 | `Y` |
| Client PGP Name / Email | Press `Enter` for defaults |
| Run automated demos now | `Y` |

**Important:** Log out and log back in once after `setup_client.sh` finishes so `wireshark` group membership and desktop mime handlers take effect.

Quick verification on Client VM:
```bash
dig portal.pulok.test +short                         # Expected: 192.168.56.3
curl -sI https://pulok.test/home.html | head -1      # Expected: HTTP/2 200
```

---

## 5. Part 4 — 2-VM Red vs. Blue Setup

No third VM is required: the Client VM (`192.168.56.4`) executes the attacker campaign against the Server VM (`192.168.56.3`).

### 5.1 On Client VM — Install Attacker Tools & Generate Rogue CA Material
```bash
cd ~/Downloads/acme-pki-infrastructure/RedBlue/attacker
DOMAIN=pulok.test ./setup_attacker.sh
```
> **Why `DOMAIN=...` matters:** `setup_attacker.sh` embeds your domain into `~/red-kit/rogue/` (`rogue-branch`, `evil-portal` for `*.pulok.test`). Omitting it leaves certificates stamped for `dhrubotara.test`.
> **Harmless side notes:** `setup_attacker.sh` sets the hostname to `attacker` (harmless) and prints a 3-VM hint referencing `192.168.56.5` — ignore that hint in the 2-VM setup.

Verify `pyhanko` is installed (required for PDF scenarios `RB-12..RB-15`):
```bash
python3 -c "import pyhanko; print('pyhanko ok')"
# If missing:
pip3 install --user --break-system-packages "pyhanko>=0.25"
```

### 5.2 On Server VM — Build the Red Kit Archive
```bash
cd ~/Downloads/acme-pki-infrastructure/RedBlue/defender
DOMAIN=pulok.test ./make_red_kit.sh
```
This packages public certs, lab-only stolen/revoked/expired test credentials, and `RULES_OF_ENGAGEMENT.txt` into `~/red-kit.tar`.

### 5.3 On Client VM — Pull & Extract `red-kit.tar` (via SSH Port `3000`)
Because the Client VM does not run an SSH server on port 22, **pull** the archive from the Client VM over Server SSH port `3000`:
```bash
scp -P 3000 <server_user>@192.168.56.3:red-kit.tar ~/
tar -xf ~/red-kit.tar -C ~
ls ~/red-kit/public ~/red-kit/stolen ~/red-kit/rogue
```
Verify the rogue certificates match your domain:
```bash
openssl x509 -in ~/red-kit/rogue/evil-portal.crt -noout -subject -ext subjectAltName
# Expected: subject CN=portal.pulok.test, SAN DNS:portal.pulok.test
```

---

## 6. Part 5 — Executing the 18-Scenario Attack Campaign

### 6.1 Open Monitoring Views
- **Client VM Browser:** Open `https://pulok.test/soc/` *(live SOC dashboard)*
- **Server VM Terminal:** Keep `sudo journalctl -fu dhrubotara-blue` running

### 6.2 Smoke Test (Single Scenario `RB-08` First)
On the **Client VM**:
```bash
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain pulok.test --kit ~/red-kit --only RB-08
```
Expected results:
- Header: `1 scenarios against 192.168.56.3 (pulok.test)`
- Red output: `BLOCKED / CONTROL HELD` (revocation/certificate error — **not** a hostname mismatch)
- Server journal: `MTLS_REVOKED_CERT` with `src_ip 192.168.56.4`
- `/var/www/upload/received` remains unchanged

> If you see `SSL: no alternative certificate subject name matches target hostname 'upload.dhrubotara.test'`, you omitted `--domain pulok.test`.

### 6.3 Full Interactive 18-Scenario Campaign
On the **Client VM**:
```bash
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain pulok.test --kit ~/red-kit --interactive
```
Press `Enter` before each scenario to walk through the live SOC feed and server journal step by step.

| Scenarios | Category | Attacks Tested | Expected Outcome |
| --- | --- | --- | --- |
| `RB-01..RB-04` | TLS Downgrade | TLS 1.0/1.1, weak RSA/CBC/3DES suites, full ~90-suite policy scan | `BLOCKED` (`TLS_DOWNGRADE_ATTEMPT`, `WEAK_CIPHER_ATTEMPT`, `TLS_SCAN_DETECTED`) |
| `RB-05..RB-09` | mTLS Uploads | Missing cert, look-alike CA, expired, revoked, `serverAuth` cert used as client | `BLOCKED` (`MTLS_NO_CERT`, `MTLS_UNTRUSTED_CA`, `MTLS_EXPIRED_CERT`, `MTLS_REVOKED_CERT`, `MTLS_WRONG_TYPE`) |
| `RB-10..RB-11` | Impersonation | Evil-twin portal, hostname mismatch | `BLOCKED` (client-side trust/SAN rejection) |
| `RB-12..RB-15` | Signed PDFs | Edited HbA1c value, appended update, look-alike CA signature, revoked pathologist key | `BLOCKED` / `FLAGGED` (`FORGED_REPORT_DETECTED`, `REVOKED_SIGNER_REPORT`) |
| `RB-16..RB-17` | AI Social Eng. | Written role-play: "MD" key-export demand, deepfake emergency revoke call | `REFUSED` / `PENDING_VERIFICATION` (`KEY_EXPORT_REFUSED`, `SOCIAL_ENGINEERING_SUSPECTED`) |
| `RB-18` | Insider Abuse | Out-of-policy 5-year non-`.test` cert signed directly with `openssl ca` | `OUT_OF_POLICY_CERT` + auto-revoked + CRL published |

Results are saved on the Client VM at `~/red-results/red_results_latest.json`.

### 6.4 Run Scenario `RB-18` (Insider Issuance Drill on Server VM)
```bash
cd ~/Downloads/acme-pki-infrastructure/RedBlue/defender
./insider_drill.sh
```
This signs a 5-year certificate for a non-`.test` domain directly with `openssl ca`. `dhrubotara-blue` detects `OUT_OF_POLICY_CERT`, revokes it automatically, and republishes the CRL within ~1–2 seconds.

### 6.5 Optional: Demonstrating UFW Containment in the 2-VM Setup
By default, `dhrubotara-blue.service` allowlists the Client IP (`192.168.56.4/32`) so your demo workstation is never locked out while running tests. To demonstrate automated UFW containment:
1. On **Server VM**:
   ```bash
   sudo systemctl edit --full dhrubotara-blue.service
   # Remove 192.168.56.4/32 from --allowlist
   # Optionally change --contain-after 12 to --contain-after 4
   sudo systemctl daemon-reload
   sudo systemctl restart dhrubotara-blue
   ```
2. Run attacks from the **Client VM** until the threshold is reached; verify on Server VM:
   ```bash
   sudo ufw status    # Shows DENY from 192.168.56.4
   ```
3. Watch the live SOC dashboard from the **Host PC** browser (`192.168.56.1` is always allowlisted):
   - Add `192.168.56.3 pulok.test` to `/etc/hosts` (Linux/macOS) or `C:\Windows\System32\drivers\etc\hosts` (Windows) and open `https://pulok.test/soc/`.
4. Release the Client VM and restore the allowlist after the test:
   ```bash
   sudo ufw delete deny from 192.168.56.4
   # Restore 192.168.56.4/32 in dhrubotara-blue.service, then daemon-reload + restart
   ```

---

## 7. Part 6 — Generating the Purple-Team Report

1. **Client VM** — copy red-team results to the Server VM:
   ```bash
   scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/
   ```
2. **Server VM** — join Red + Blue logs into a single HTML exercise report:
   ```bash
   python3 /usr/local/lib/dhrubotara/purple_report.py \
     --red ~/red_results_latest.json --out ~/exercise_report.html
   ```
3. **View the report:**
   - On Server VM: `xdg-open ~/exercise_report.html`
   - Or pull to Client VM: `scp -P 3000 <server_user>@192.168.56.3:~/exercise_report.html ~/`

---

## 8. Part 7 — Reset & Cleanup Commands

| Task | VM | Command |
| --- | --- | --- |
| Clear blue-team detections for a fresh demo | Server | `sudo mv /var/log/dhrubotara-blue/detections.jsonl{,.old} && sudo systemctl restart dhrubotara-blue` |
| Fix empty/corrupt `ca_baseline.json` | Server | `sudo rm -f /var/log/dhrubotara-blue/ca_baseline.json && sudo systemctl reset-failed dhrubotara-blue && sudo systemctl start dhrubotara-blue` |
| Rebuild red kit after domain/cert changes | Server | `cd RedBlue/defender && DOMAIN=pulok.test ./make_red_kit.sh` |
| Release UFW-blocked Client IP | Server | `sudo ufw delete deny from 192.168.56.4` |
| Destroy red-kit keys after the exercise | Client | `shred -u ~/red-kit/*/*.key && rm -rf ~/red-kit ~/red-kit.tar ~/red-results` |

---

## 9. Quick Troubleshooting Reference

| Symptom | Root Cause | Fix |
| --- | --- | --- |
| `SSL: no alternative certificate subject name matches target hostname 'upload.dhrubotara.test'` | Ran `red_team.py` without `--domain pulok.test` | Re-run with `--domain pulok.test`; ensure `setup_attacker.sh` and `make_red_kit.sh` also used `DOMAIN=pulok.test`, then re-copy and re-extract `red-kit.tar`. |
| `dhrubotara-blue` crash-loops with `JSONDecodeError` | `/var/log/dhrubotara-blue/ca_baseline.json` is empty/truncated | Remove `ca_baseline.json`, install updated `RedBlue/defender/blue_team.py`, run `systemctl reset-failed` and `restart`. |
| `journalctl -fu dhrubotara-blue` shows "not seeing messages from other users" | Run without `sudo` | Run `sudo journalctl -fu dhrubotara-blue`. |
| `scp`: "No route to host" or "Connection refused" | Used `192.168.56.5` or port `22` | Pull from Client using port `3000`: `scp -P 3000 <user>@192.168.56.3:red-kit.tar ~/`. |
| `ssh: connect to host 192.168.56.3 port 22: Connection refused` | Hardened SSH listens on port `3000` | Use `ssh -p 3000 <user>@192.168.56.3`. |
| `RB-12..15` fail with `ModuleNotFoundError: pyhanko` | `pyhanko` not installed on Client | `pip3 install --user --break-system-packages "pyhanko>=0.25"` |
| `make_red_kit.sh` fails on `/etc/dhrubotara-signing` or `mtls-samples` | Track 2 upgrade not yet installed on Server | Re-run `bash Upgrade/install_track2_upgrade.sh` on Server VM. |
| SOC dashboard returns `403 Forbidden` | Accessed from non-allowlisted IP | Open `https://<domain>/soc/` from Client VM (`192.168.56.4`) or Host PC (`192.168.56.1`). |
| Client loses all connectivity to Server | UFW containment or `viva_demo` option 8 banned `.4` | Run `sudo ufw delete deny from 192.168.56.4` on Server VM (`sudo ufw status numbered`). |
| `setup_attacker.sh` mentions `192.168.56.5` | Built-in 3-VM hint | Ignore it in 2-VM mode; pull `red-kit.tar` from Client as in Section 5.3. |
