Put your screenshots here as PNG files named exactly as listed below.
Each one replaces the dashed placeholder box of the same name when you recompile main.tex.

S01.png  -  VirtualBox Manager showing the four VMs and, for one VM, Settings -> Network with Adapter 1 = NAT and Adapter 2 = Host-only; the Root CA VM's network page showing no adapter enabled.
S02.png  -  Terminal on the Server VM: hostnamectl showing hostname server, OS and kernel.
S03.png  -  ip address showing the NAT interface and the host-only interface with 192.168.56.3.
S04.png  -  End of setup_server.sh: the green completion banner and the line "Secrets saved to /root/dhrubotara-lab-secrets.txt (root only)". Do NOT show the file's contents.
S05.png  -  Client VM terminal: hostnamectl + ip address showing 192.168.56.4.
S06.png  -  Attacker/Client VM terminal: hostnamectl + ip address showing 192.168.56.4 (2-VM) or 192.168.56.5 (3-VM) with ~/redblue/attacker/ ready.
S07.png  -  Client VM: ping -c 4 192.168.56.3.
S08.png  -  Attacker/Client VM: ping -c 4 192.168.56.3.
S09.png  -  Server VM: named-checkconf (no output) and both named-checkzone commands returning "OK".
S10.png  -  Client VM: dig portal.dhrubotara.test +short, dig upload.dhrubotara.test +short, dig -x 192.168.56.3 +short.
S11.png  -  Client VM: dig google.com +short returning public addresses.
S12.png  -  Server VM: sudo apache2ctl configtest (Syntax OK) and sudo apache2ctl -S listing the virtual hosts above.
S13.png  -  grep www-data /etc/passwd.
S14.png  -  Firefox on the Client VM at https://dhrubotara.test/home.html with the padlock visible.
S15.png  -  Server VM: sudo ss -tlnp | grep ssh.
S16.png  -  Client VM: ssh <user>@192.168.56.3 refused, then ssh -p 3000 <user>@192.168.56.3 logging in.
S17.png  -  Server VM: sudo ufw status verbose showing "Default: deny (incoming)" and the rules above.
S18.png  -  Server VM: sudo suricata -T -c /etc/suricata/suricata.yaml ending in success.
S19.png  -  fast.log lines for SIDs 1000001, 1000002, 1000003 after running viva_demo.sh option 12 (rate-limited hping3, no --flood).
S20.png  -  Server VM: openssl x509 -in rootca.crt -noout -subject -issuer -dates -ext basicConstraints,keyUsage --- subject = issuer "Dhrubotara Lab Root CA", 10-year validity, CA:TRUE, keyCertSign, cRLSign.
S21.png  -  The for t in dv ov ev; do openssl verify ... loop printing three "OK" lines.
S22.png  -  openssl x509 -in dvsubca.crt -noout -ext basicConstraints,crlDistributionPoints.
S23.png  -  Server VM: root_ceremony.sh export-from-server printing the bundle SHA-256 and, after typing SHRED, the line that the key was removed.
S24.png  -  Root CA VM terminal running import with "OK" from sha256sum -c; optionally the VM's network settings showing no adapter.
S25.png  -  "Root private key is NOT on this machine (offline)" and the three issuing CAs still verifying OK.
S26.png  -  Client VM: the -tls1_3 -status command showing TLSv1.3, the cipher, "Verify return code: 0 (ok)" and "OCSP Response Status: successful".
S27.png  -  Client VM: the -tls1_2 command showing TLSv1.2 and an ECDHE ... GCM cipher.
S28.png  -  curl -sI http://dhrubotara.test/ showing 302 Found and the https Location.
S29.png  -  curl -sI https://portal.dhrubotara.test/ showing Strict-Transport-Security.
S30.png  -  Client or Attacker VM: the four commands above, each ending with a handshake failure / alert (no "Cipher is" line with a real cipher).
S31.png  -  Output of red_team.py --only RB-04: tls1/tls1_1 refused, tls1_2/tls1_3 accepted, only policy suites accepted, and PASS status.
S32.png  -  Client VM: viva_demo.sh option 3 output --- valid upload accepted, then the five attack certificates each rejected.
S33.png  -  Server VM: sudo grep AH02276 /var/log/apache2/error.log | tail showing errors 10, 19/20, 23 and 26.
S34.png  -  Server VM: ls -l /var/www/upload/received before and after, and tail /var/log/dhrubotara-upload.log.
S35.png  -  Client VM: viva_demo.sh option 4.
S36.png  -  Firefox on the Client VM at https://local-demo.test showing SEC_ERROR_REVOKED_CERTIFICATE.
S37.png  -  CA portal confirmation after clicking Revoke for revoke-demo.dhrubotara.test.
S38.png  -  Client VM: curl https://revoke-demo.dhrubotara.test failing, and openssl crl -in dvsubca.crl -noout -text showing the serial with its reason.
S39.png  -  Server VM: sudo /usr/local/bin/check_cert_expiry.sh; cat /var/log/pki-audit/expiry_warnings.log showing [EXPIRY-WARNING] for expiring-soon.dhrubotara.test.
S40.png  -  Firefox at https://dhrubotara.test/index.php: the logged-in admin dashboard.
S41.png  -  Server VM: sudo sqlite3 /var/lib/ca-portal/portal.db "SELECT username, substr(password_hash,1,30) FROM users;" showing \$argon2id\$.
S42.png  -  Browser DevTools Network tab open while generating a key pair and CSR: no request sent at the moment of generation (TC-14).
S43.png  -  The portal's lockout message, and the failed_attempts/locked_until row in SQLite (TC-15).
S44.png  -  Server VM: pki-approval approve refused for the requester themselves, then adopt refused with a caller-supplied number, then a valid approve by officer2 printing a one-time code.
S45.png  -  CA portal with Urgent ticked and a wrong/blank code: the red "needs a one-time approval code from a SECOND IT officer" message.
S46.png  -  The same request with the officer2 code succeeding; resubmitting the same code is refused.
S47.png  -  Client VM Firefox at https://doctor.dhrubotara.test/verify-pdf.php with report-2001-signed.pdf (or the Genuine sample button).
S48.png  -  Same page with report-2001-EDITED.pdf (HbA1c changed from 9.1% HIGH to 5.1% normal).
S49.png  -  Same page with report-2002-revoked-signer.pdf.
S50.png  -  report-2001-signed.pdf open in Okular or Acrobat Reader: the visible signature box and the signature panel saying the signature is valid (after trusting the lab root).
S51.png  -  Server VM: lsattr showing the a flag and sed -i failing with "Operation not permitted".
S52.png  -  The blue_team.py --once run on the edited copy printing CRITICAL AUDIT_CHAIN_BROKEN.
S53.png  -  Client VM: viva_demo.sh option 2 and step certificate inspect --short showing a 5-minute validity.
S54.png  -  Output of step ca renew + curl loop showing rotated certificate serials and zero failed HTTP requests.
S55.png  -  Attacker VM terminal during red_team.py --interactive: several scenarios with "BLOCKED -> CONTROL HELD" in green, and the final "N/N attacks stopped by the controls" line.
S56.png  -  Client VM Firefox at https://dhrubotara.test/soc/ during the campaign: KPI tiles, live feed with severity chips and test IDs, the attacker panel showing CONTAINED, and control health.
S57.png  -  Coloured detection lines with test IDs and a RESPONSE CONTAINED line.
S58.png  -  Server VM: insider_drill.sh printing "REVOKED -> CONTROL HELD detected and revoked in X s; on published CRL: yes".
S59.png  -  exercise_report.html in a browser: KPI row and the scenario table with PASS results.
S60.png  -  Attacker/Client VM after containment (or 3rd Attacker VM .5): red_team.py --only RB-08 reporting CONTAINED (server unreachable); Server VM sudo ufw status numbered showing the DENY rule for the attacker IP. See Guides/SCREENSHOT_CAPTURE_GUIDE.txt for the 2-VM allowlist note.
S61.png  -  Client VM: viva_demo.sh and OpenSSL/OCSP/mTLS verification summary passing all checks.
S62.png  -  Client VM: sudo nmap -sS -sV 192.168.56.3 listing the ports above; 22 absent.
S63.png  -  Client VM: -p- result and -sU -p 53 showing 53/udp open.
S64.png  -  Wireshark on the Client VM, filter ip.addr == 192.168.56.3 && tls.
S65.png  -  Wireshark with the (Pre)-Master-Secret log file set, showing decrypted HTTP.
