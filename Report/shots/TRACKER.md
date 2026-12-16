# Screenshot capture tracker — CSE487 Track 2 (`pulok.test`)

Updated: 2026-12-16

Legend: `[x]` genuine capture present; `[!]` capture present with an actual deployment limitation.

| # | Status | What it shows |
|---|---|---|
| S01 | [x] | VirtualBox deployment view / host environment; only Server and Client VMs exist |
| S02 | [x] | Server `hostnamectl`, Debian 13 and kernel |
| S03 | [x] | Server addresses; 192.168.56.3 |
| S04 | [!] | Actual server service/configuration state because setup completed before the capture |
| S05 | [x] | Attacker/Client VM hostname and 192.168.56.4 |
| S06 | [x] | Client VM as attacker with red/blue tooling |
| S07 | [x] | Client ping to Server; 0% loss |
| S08 | [x] | Attacker-role ping from the same Client VM |
| S09 | [x] | BIND configuration and zone checks |
| S10 | [x] | Forward/reverse DNS for pulok.test |
| S11 | [x] | External DNS resolution |
| S12 | [x] | Apache configuration and virtual hosts |
| S13 | [x] | www-data account nologin |
| S14 | [x] | HTTPS lab home and trusted padlock |
| S15 | [x] | SSH listening on 3000 |
| S16 | [!] | Server port 22 is blocked by UFW; port 3000 succeeds |
| S17 | [x] | UFW status and default-deny policy |
| S18 | [x] | Suricata configuration test |
| S19 | [x] | Genuine Suricata fast.log evidence with SIDs 1000001 (SYN), 1000002 (SSH :3000), and 1000003 (ICMP) |
| S20 | [!] | Root certificate evidence; installed certificate has CA:TRUE but no keyUsage extension |
| S21 | [x] | DV/OV/EV sub-CAs verify |
| S22 | [x] | DV sub-CA constraints |
| S23 | [!] | No destructive offline root ceremony was run; root key remains on Server |
| S24 | [!] | Actual 2-VM limitation: no separate offline Root-CA VM/import ceremony |
| S25 | [!] | Actual state: root key is present; issuing CAs verify |
| S26 | [x] | TLS 1.3 handshake (`TLS_AES_256_GCM_SHA384`), verify 0, `OCSP Response Status: successful (0x0)`, `Cert Status: good` |
| S27 | [x] | TLS 1.2 and ECDHE-AES-GCM |
| S28 | [x] | HTTP redirect to HTTPS |
| S29 | [x] | HSTS header |
| S30 | [x] | Old TLS/weak suite refusal |
| S31 | [x] | RB-04 TLS-policy scan, control held |
| S32 | [x] | mTLS valid/rejected certificate demonstration |
| S33 | [x] | Apache AH02276 certificate-verification errors |
| S34 | [x] | Upload/audit evidence |
| S35 | [!] | OCSP limitation/demo; responder was disabled after a busy-loop instability |
| S36 | [x] | Revoked/pre-revoked browser behaviour |
| S37 | [x] | CA-portal certificate/revoke interface |
| S38 | [x] | Revoked site response and serial 100E status |
| S39 | [x] | Expiry warning evidence |
| S40 | [x] | Portal interface/dashboard |
| S41 | [x] | Argon2id password hashes |
| S42 | [x] | Browser DevTools/CSR generation view |
| S43 | [x] | Portal lockout/browser evidence |
| S44 | [x] | Approval workflow CLI |
| S45 | [x] | External urgent request/intake verification |
| S46 | [x] | Second-officer approval and one-time code evidence |
| S47 | [x] | Genuine PDF verification result |
| S48 | [x] | Tampered PDF verification failure |
| S49 | [x] | Revoked-signer PDF verification result |
| S50 | [x] | Genuine lab PDF opened in Evince |
| S51 | [x] | Append-only audit attribute and protected sed failure |
| S52 | [x] | CRITICAL AUDIT_CHAIN_BROKEN tampered-copy test |
| S53 | [x] | ACME 5-minute certificate issuance |
| S54 | [x] | Rotated ACME serials and successful HTTPS |
| S55 | [x] | Red-team campaign output |
| S56 | [x] | Live SOC dashboard |
| S57 | [x] | Blue-team detections/purple report evidence |
| S58 | [x] | Insider certificate revoked and held |
| S59 | [x] | Purple-team exercise report |
| S60 | [x] | UFW temporary containment rule, then removal |
| S61 | [x] | Client verification summary |
| S62 | [x] | Nmap TCP scan; port 22 absent |
| S63 | [x] | TCP/UDP DNS scan |
| S64 | [x] | Wireshark capture of TLS traffic |
| S65 | [x] | Wireshark capture/filter view |
