Screenshot inventory — genuine captures for the pulok.test 2-VM deployment

S01: VirtualBox/host environment showing the two-VM deployment.
S02: Server hostnamectl, Debian 13 and kernel.
S03: Server IP configuration with 192.168.56.3.
S04: Server state/check after setup (setup banner was not re-run).
S05: Client/attacker hostname and IP 192.168.56.4.
S06: Red/blue tooling present on the Client/attacker VM.
S07: Client ping to Server.
S08: Attacker-role ping from 192.168.56.4.
S09: BIND configuration and zone validation.
S10: Forward/reverse DNS evidence.
S11: External DNS resolution.
S12: Apache configuration and virtual hosts.
S13: www-data nologin account.
S14: HTTPS lab home with padlock.
S15: SSH listening on port 3000.
S16: Port 22 blocked and port 3000 login successful.
S17: UFW active/default-deny status.
S18: Suricata configuration test.
S19: Suricata network evidence (including available SID evidence).
S20: Root certificate subject/issuer/dates/basicConstraints; no keyUsage extension.
S21: Three issuing CAs verify.
S22: DV sub-CA constraints.
S23: Actual Server state; no offline-root ceremony was run.
S24: Actual 2-VM limitation; no offline Root-CA VM exists.
S25: Root key remains on Server; issuing CAs verify.
S26: TLS 1.3 evidence; OCSP stapling unavailable.
S27: TLS 1.2 ECDHE-AES-GCM evidence.
S28: HTTP redirect to HTTPS.
S29: HSTS header.
S30: Old TLS/weak cipher refusal.
S31: RB-04 TLS scan control held.
S32: mTLS valid/rejected upload evidence.
S33: Apache mTLS verification error evidence.
S34: Upload/audit evidence.
S35: OCSP limitation evidence (responders disabled for stability).
S36: Revoked/pre-revoked browser behavior.
S37: CA portal revoke interface/state.
S38: Revoked site and serial 100E status.
S39: Expiring-certificate warning.
S40: Portal dashboard/interface.
S41: Argon2id password hashes.
S42: Browser DevTools/CSR view.
S43: Portal lockout evidence.
S44: pki-approval workflow.
S45: External urgent request verification/refusal.
S46: Two-officer approval/one-time code evidence.
S47: Genuine PDF verification.
S48: Tampered PDF verification failure.
S49: Revoked-signer PDF verification.
S50: PDF report in Evince.
S51: Append-only audit attribute.
S52: Audit-chain tamper test.
S53: 5-minute ACME certificate.
S54: Certificate renewal and serial rotation.
S55: Full red-team campaign.
S56: SOC dashboard.
S57: Blue-team/detection evidence.
S58: Insider-drill revoked/control-held evidence.
S59: Purple-team exercise report.
S60: Temporary UFW containment rule and removal.
S61: Client verification summary.
S62: Nmap TCP scan.
S63: TCP/UDP DNS scan.
S64: Wireshark TLS capture.
S65: Wireshark capture/filter view.
