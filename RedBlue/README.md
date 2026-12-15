# Automated Red vs Blue Exercise (CSE487 Track 2)

An attacker VM runs 18 scripted attacks against the Dhrubotara lab. A blue-team service on the
Server VM detects each attack from the logs the PKI controls already write, responds automatically,
and drives a live SOC dashboard. A purple report joins both sides, scenario by scenario, with test IDs.

![architecture](../Report/latex/figures/redblue_architecture.png)

| VM | Host-only IP | Role in the exercise |
| --- | --- | --- |
| Server VM | `192.168.56.3` | Defender: Apache portals, mTLS upload, CAs, `blue_team.py`, SOC dashboard |
| Client VM | `192.168.56.4` | Branch PC / doctor / IT workstation; shows the SOC dashboard in a browser |
| **Attacker VM** | `192.168.56.5` | `red_team.py`, rogue CA material, red kit |
| Root CA VM | none (no NIC) | Powered off; used only for `RootCA/root_ceremony.sh` |

Low on RAM? The attacker needs very little: Debian netinst / Lubuntu, 1 GB RAM, 8 GB disk.

## Rules of engagement (spec Sections 3 and 14)

- Targets are restricted **in code** to `192.168.56.0/24` and names under `.test`. `red_team.py` exits otherwise.
- One request per step, paced (default 2 s). No flooding, no password guessing, no exploit code.
- "Stolen" credentials are lab test credentials made by `defender/make_red_kit.sh` (revoked branch laptop,
  expired branch PC, a lobby-display server certificate, a revoked pathologist key). No live key, issuing-CA key or root key ever goes into the kit.
- AI-impersonation tests are **written role-play** sent to the change-request intake. No synthetic voice or video is made.
- Destroy the kit afterwards: `shred -u ~/red-kit/*/*.key && rm -rf ~/red-kit`.

## The 18 scenarios

| ID | Category (Section 7) | Attack | Control that must stop it | Blue detection | Test |
| --- | --- | --- | --- | --- | --- |
| RB-01/02 | Downgrade | TLS 1.0 / 1.1 only | `SSLProtocol -all +TLSv1.2 +TLSv1.3` | `TLS_DOWNGRADE_ATTEMPT` | TC-10 |
| RB-03 | Downgrade | RSA-kx, CBC, 3DES suites | ECDHE+AEAD only | `WEAK_CIPHER_ATTEMPT` | TC-17 |
| RB-04 | Downgrade | Full TLS scan (~90 suites) | TLS policy | `TLS_SCAN_DETECTED` | TC-18 |
| RB-05 | Chain and trust | Upload, no client cert | `SSLVerifyClient require` | `MTLS_NO_CERT` | TC-06 |
| RB-06 | Chain and trust | Client cert from look-alike CA | Dhrubotara chain only | `MTLS_UNTRUSTED_CA` | TC-02 |
| RB-07 | Expiry and revocation | Expired branch cert | validity check | `MTLS_EXPIRED_CERT` | TC-07 |
| RB-08 | Expiry and revocation | Stolen, revoked branch cert | CRL check | `MTLS_REVOKED_CERT` | TC-07 |
| RB-09 | Wrong issuance | Server cert used as client cert | EKU clientAuth | `MTLS_WRONG_TYPE` | TC-07 |
| RB-10 | Chain and trust | Evil-twin portal | client trusts only lab root | client-side | TC-02 |
| RB-11 | Chain and trust | Hostname mismatch | SAN check | client-side | TC-03 |
| RB-12 | Report signing | Edit the HbA1c result in a signed PDF | PAdES | `FORGED_REPORT_DETECTED` | TC-11 |
| RB-13 | Report signing | Append a fake result after signing | modification analysis | `FORGED_REPORT_DETECTED` | TC-19 |
| RB-14 | Report signing | Sign with look-alike CA | lab root only | `FORGED_REPORT_DETECTED` | TC-20 |
| RB-15 | Expiry and revocation | Sign with stolen revoked pathologist key | CRL check | `REVOKED_SIGNER_REPORT` | TC-12 |
| RB-16 | AI-driven threat | "MD" phones for the key files | no export workflow | `KEY_EXPORT_REFUSED` | TC-13 |
| RB-17 | AI-driven threat | Deepfake call: revoke now! | call-back + 2nd officer | `SOCIAL_ENGINEERING_SUSPECTED` | TC-21 |
| RB-18 | Wrong issuance | Insider signs a 5-year cert with `openssl ca` (server drill) | CA-db watcher | `OUT_OF_POLICY_CERT` + auto-revoke | TC-05 |

## Blue-team responses

| Trigger | Automatic response |
| --- | --- |
| One IP shows N distinct attack types in 10 min (default 12 = after the full campaign; `--contain-after 4` for early) | `ufw insert 1 deny from <ip>` for 15 min, then released |
| Certificate in a CA database breaks policy (validity > 398 d, non-`.test` name, codeSigning/anyEKU, CA:TRUE, RSA < 2048, no portal `ISSUED` entry) | revoke, regenerate + publish CRL, rebuild mTLS CRL bundle, reload OCSP and Apache |
| Report fails verification | SHA-256 added to `https://doctor.<domain>/forged-reports.json` bulletin |
| Social-engineering request | nothing executed; request parked; officers alerted |
| Audit-log hash chain breaks | critical alert, log preserved |
| Allowlisted (never contained): server, client, host PC | |

## Set-up (once)

```bash
# Server VM (after Server/setup_server.sh), from a clone of this repo
bash Upgrade/install_track2_upgrade.sh

# Attacker VM (third VM: NAT for install + Host-Only 192.168.56.5)
git clone https://github.com/<you>/acme-pki-infrastructure.git && cd acme-pki-infrastructure
bash RedBlue/attacker/setup_attacker.sh

# Server VM: hand the attacker its kit (needs SSH on the attacker)
~/redblue/defender/make_red_kit.sh <user>@192.168.56.5
# Attacker VM
tar -xf ~/red-kit.tar -C ~
```

## Demo runbook (about 6 minutes of the 5–8 minute video)

Arrange three windows: **left** attacker terminal, **centre** Client VM browser on
`https://dhrubotara.test/soc/`, **right** server terminal with `journalctl -fu dhrubotara-blue`.

| Time | Say | Do |
| --- | --- | --- |
| 0:00 | "Three VMs on an isolated host-only network; the root CA VM is switched off." | Show VirtualBox; `sudo root_ceremony.sh status` on the server |
| 0:30 | "The attacker will try everything the spec lists, one step at a time." | Attacker: `~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --kit ~/red-kit --interactive` |
| 0:45 | Downgrade and weak ciphers: "refused, and the SOC saw it." | Enter ×4, point to SOC feed |
| 1:45 | Stolen / expired / rogue / wrong-type certificates: "refused at the TLS layer, nothing stored." | Enter ×5; on the server `ls /var/www/upload/received` unchanged |
| 3:00 | Forged reports: "editing one number breaks the signature; a look-alike CA is untrusted; a stolen revoked key is flagged." | Enter ×4; open the doctor verifier on the Client VM |
| 4:15 | AI impersonation: "the 'MD' gets nothing; the revoke request waits for a call-back and a second officer." | Enter ×2; server: `sudo pki-approval list` |
| 5:00 | Insider: "even an insider with CA access is caught and revoked in about a second." | Server: `~/redblue/defender/insider_drill.sh` |
| 5:30 | "After this many attack types, the attacker is cut off." | SOC shows CONTAINED; re-run `--only RB-08` → CONTAINED |
| 6:00 | Purple report | `scp` results to the server, run `purple_report.py`, open the HTML |

```bash
# purple report (on the Server VM)
scp <user>@192.168.56.5:red-results/red_results_latest.json .
python3 /usr/local/lib/dhrubotara/purple_report.py --red red_results_latest.json --out ~/exercise_report.html
```

Fresh run for the recording: `sudo mv /var/log/dhrubotara-blue/detections.jsonl{,.old} && sudo systemctl restart dhrubotara-blue`.
After a containment, release the attacker with `sudo ufw delete deny from 192.168.56.5`.

## Files

| File | Runs on | Purpose |
| --- | --- | --- |
| `scenarios.json` | all | single source of truth: scenario ↔ category ↔ requirement ↔ test ID ↔ detection |
| `attacker/setup_attacker.sh` | Attacker | installs tools, builds look-alike CA, rogue client cert, evil-twin cert |
| `attacker/red_team.py` | Attacker | runs the campaign, writes `~/red-results/red_results_*.json` |
| `defender/blue_team.py` | Server | detection + response daemon (`dhrubotara-blue.service`) |
| `defender/soc/index.html` | Server | live dashboard reading `/soc/state.json` |
| `defender/make_red_kit.sh` | Server | builds the red kit of lab test credentials |
| `defender/insider_drill.sh` | Server | RB-18 out-of-policy issuance drill |
| `purple_report.py` | Server | joins red results and blue detections into `exercise_report.html` |
