# Simple Setup & Demonstration Guide (2-VM Lab)

- **Server VM:** `192.168.56.3` (SSH port `3000`)
- **Client / Attacker VM:** `192.168.56.4`
- **Example Domain:** `pulok.test` *(use the same domain in every step)*

---

## Step 1 — Run `setup_server.sh` (Server VM)

```bash
cd ~/Downloads/acme-pki-infrastructure
bash Server/setup_server.sh
```

Use: domain `pulok.test`, server IP `192.168.56.3`, client IP `192.168.56.4`, SSH port `3000`.

---

## Step 2 — Run `install_track2_upgrade.sh` (Server VM)

```bash
cd ~/Downloads/acme-pki-infrastructure
bash Upgrade/install_track2_upgrade.sh
```

Accept defaults or set Officer 1 (`admin`), Officer 2 (`officer2`), and directory numbers when prompted.

---

## Step 3 — Run `setup_client.sh` (Client VM)

```bash
cd ~/Downloads/acme-pki-infrastructure
chmod +x Client/setup_client.sh
bash Client/setup_client.sh
```

Match the same domain (`pulok.test`), server IP (`192.168.56.3`), client IP (`192.168.56.4`), and SSH port (`3000`).

---

## Step 4 — Build the Defender Red-Kit (`make_red_kit.sh`, Server VM)

```bash
cd ~/Downloads/acme-pki-infrastructure/RedBlue/defender
DOMAIN=pulok.test ./make_red_kit.sh
```

Watch live detections on Server VM during the demo:

```bash
sudo systemctl restart dhrubotara-blue && sudo journalctl -fu dhrubotara-blue
```

---

## Step 5 — Run `setup_attacker.sh` (Client VM)

```bash
cd ~/Downloads/acme-pki-infrastructure/RedBlue/attacker
DOMAIN=pulok.test ./setup_attacker.sh
```

---

## Step 6 — Copy Files (`scp`), Run `red_team.py` & Generate Demo Report

### 6.1 Server → Client (pull & extract `red-kit.tar` on Client VM)

```bash
scp -P 3000 <server_user>@192.168.56.3:~/red-kit.tar ~/
tar -xf ~/red-kit.tar -C ~
```

### 6.2 Run the Red vs. Blue Demonstration (Client VM)

Open `https://pulok.test/soc/` in Firefox on the Client VM, then run:

```bash
# Full 18-scenario interactive demonstration
~/redblue/attacker/red_team.py --target-ip 192.168.56.3 --domain pulok.test --kit ~/red-kit --interactive
```

*(Optional interactive PKI/mTLS/ACME viva menu on Client VM: `~/client-certs/viva_demo.sh`)*

### 6.3 Client → Server (copy red results to Server VM)

```bash
scp -P 3000 ~/red-results/red_results_latest.json <server_user>@192.168.56.3:~/
```

### 6.4 Run Insider Drill & Build Final Purple Report (Server VM)

```bash
~/redblue/defender/insider_drill.sh
python3 /usr/local/lib/dhrubotara/purple_report.py --red ~/red_results_latest.json --out ~/exercise_report.html
```

*(Optional — copy the HTML report back to Client VM to view in Firefox:)*

```bash
scp -P 3000 <server_user>@192.168.56.3:~/exercise_report.html ~/
```
