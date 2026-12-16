#!/usr/bin/env python3
"""
Purple-team report: joins what the red team tried with what the blue team saw.

For every scenario it shows the attack, the control that should stop it, what actually happened
(red), which detection fired and how fast (blue), the automated response, and the test ID it
evidences in the report (Template A7). Output is one self-contained HTML page that prints cleanly
to PDF for the appendix, plus a JSON summary.

    purple_report.py --red red_results_latest.json --blue /var/log/dhrubotara-blue/detections.jsonl \
                     [--drills /var/log/dhrubotara-blue/drills.jsonl] --out exercise_report.html
"""
import argparse
import html
import json
import os
import statistics
from datetime import datetime, timezone

E = html.escape


def load_jsonl(path):
    out = []
    if path and os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def correlate(red, blue, drills, window_after=12.0, window_before=1.0):
    attacker = red.get("attacker_ip")
    rows, used = [], set()
    for r in red["results"]:
        row = dict(r)
        row["detection"], row["latency_s"], row["response"] = None, None, None
        if r["id"] == "RB-18":
            d = next((x for x in reversed(drills) if x.get("id") == "RB-18"), None)
            if d:
                row["outcome"] = d.get("outcome")
                row["passed"] = d.get("outcome") == "REVOKED"
                row["evidence"] = f"serial {d.get('serial')} for {d.get('name')}: {d.get('outcome')}, on CRL: {d.get('crl_published')}"
                det = next((b for b in reversed(blue) if b.get("type") == "OUT_OF_POLICY_CERT"
                            and str(d.get("serial", "")).upper() in str(b.get("serial", "")).upper()), None)
                if det:
                    row["detection"] = det["type"]; row["response"] = det.get("response")
                    try:
                        row["latency_s"] = float(d.get("latency_s"))
                    except (TypeError, ValueError):
                        pass
            rows.append(row)
            continue
        if r.get("client_side"):
            row["response"] = "client refused the connection itself (no server-side log by design)"
            rows.append(row)
            continue
        first = None
        for want in r.get("detections_expected", []):      # first listed type wins (e.g. TLS_SCAN over WEAK_CIPHER)
            cands = [b for b in blue if b.get("type") == want and id(b) not in used
                     and (attacker is None or b.get("src_ip") in (attacker, None))
                     and r["start_epoch"] - window_before <= b.get("epoch", 0) <= r["end_epoch"] + window_after]
            if cands:
                first = min(cands, key=lambda b: b["epoch"])
                break
        if first is not None:
            used.add(id(first))
            row["detection"] = first["type"]
            row["latency_s"] = round(max(0.0, first["epoch"] - r["start_epoch"]), 2)
            row["response"] = first.get("response")
        rows.append(row)
    return rows


ACR = {"TLS": "TLS", "MTLS": "mTLS", "CA": "CA", "AI": "AI"}


def nice(t):
    return " ".join(ACR.get(w, w.capitalize() if i == 0 else w.lower()) for i, w in enumerate(t.split("_")))


def verdict(row):
    if row.get("passed") is None:
        return "NOT RUN", "skip"
    if not row["passed"]:
        return "FAIL", "fail"
    if row.get("client_side") or row.get("detection"):
        return "PASS", "pass"
    return "HELD, NOT DETECTED", "warn"


def build(red, blue, drills, out):
    rows = correlate(red, blue, drills)
    ran = [r for r in rows if r.get("passed") is not None]
    held = [r for r in ran if r["passed"]]
    server_side = [r for r in ran if not r.get("client_side")]
    detected = [r for r in server_side if r.get("detection")]
    lats = [r["latency_s"] for r in rows if isinstance(r.get("latency_s"), (int, float))]
    responses = [b for b in blue if b.get("type") in ("CONTAINED", "RELEASED")]
    revoked = [b for b in blue if b.get("type") == "OUT_OF_POLICY_CERT"]
    cats = {}
    for r in rows:
        c = cats.setdefault(r["category"], {"run": 0, "held": 0, "tcs": set()})
        if r.get("passed") is not None:
            c["run"] += 1; c["held"] += 1 if r["passed"] else 0
        c["tcs"].add(r["tc"])

    summary = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "attacker_ip": red.get("attacker_ip"), "target": red.get("target"),
        "scenarios_run": len(ran), "controls_held": len(held),
        "server_side_scenarios": len(server_side), "detected": len(detected),
        "median_detection_latency_s": round(statistics.median(lats), 2) if lats else None,
        "max_detection_latency_s": round(max(lats), 2) if lats else None,
        "containment_actions": len([b for b in responses if b["type"] == "CONTAINED"]),
        "auto_revocations": len(revoked),
    }

    def tr(r):
        v, cls = verdict(r)
        lat = f"{r['latency_s']:.1f} s" if isinstance(r.get("latency_s"), (int, float)) else "—"
        det = E(nice(r["detection"])) if r.get("detection") else ("client-side" if r.get("client_side") else "—")
        return (f"<tr><td class='mono nw'>{E(r['id'])}</td><td><b>{E(r['title'])}</b><div class=sm>{E(r['category'])} · {E(r['req'])}</div></td>"
                f"<td class='mono nw'>{E(r['tc'])}</td><td>{E(r['control'])}</td>"
                f"<td><span class=mono>{E(str(r.get('outcome')))}</span><div class=sm>{E(str(r.get('evidence', ''))[:180])}</div></td>"
                f"<td>{det}<div class=sm>{lat}</div></td><td class=sm>{E(r.get('response') or '—')}</td>"
                f"<td><span class='v {cls}'>{v}</span></td></tr>")

    cat_rows = "".join(f"<tr><td>{E(c)}</td><td>{v['held']}/{v['run']}</td><td class=mono>{E(', '.join(sorted(v['tcs'])))}</td></tr>"
                       for c, v in cats.items())
    resp_rows = "".join(f"<li><span class=mono>{E(b.get('ts', '')[11:19])}</span> {E(b.get('type'))} {E(b.get('src_ip') or '')}: {E(b.get('summary', ''))}</li>"
                        for b in responses + revoked) or "<li>None</li>"
    doc = f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>Red vs Blue exercise report — Dhrubotara PKI lab</title>
<style>
body{{font:13.5px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2430;max-width:1180px;margin:28px auto;padding:0 20px}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:15px;margin:26px 0 8px;border-bottom:1px solid #d9dee5;padding-bottom:4px}}
.sub{{color:#5b6573}} .nw{{white-space:nowrap}} .mono{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}} .sm{{color:#5b6573;font-size:12px}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:16px 0}}
.kpi{{border:1px solid #d9dee5;border-radius:8px;padding:10px 12px}} .kpi b{{font-size:24px;display:block}}
table{{border-collapse:collapse;width:100%}} th,td{{border-bottom:1px solid #e6e9ee;padding:7px 6px;text-align:left;vertical-align:top}}
th{{font-size:11.5px;text-transform:uppercase;letter-spacing:.5px;color:#5b6573}}
.v{{font-weight:700;font-size:11.5px;border-radius:4px;padding:2px 6px;white-space:nowrap}}
.pass{{background:#e3f5ea;color:#1b7f3b}} .fail{{background:#fde4e2;color:#b3261e}} .warn{{background:#fff1d6;color:#8a5a00}} .skip{{background:#eef0f3;color:#5b6573}}
@media print{{body{{margin:0}} .kpis{{break-inside:avoid}} tr{{break-inside:avoid}}}}
</style></head><body>
<h1>Red vs Blue exercise — Dhrubotara Diagnostics PKI lab</h1>
<div class=sub>CSE487 Track 2 · attacker {E(str(red.get('attacker_ip')))} → server {E(str(red.get('target')))} ({E(red.get('domain', ''))}) ·
red run {E(red.get('started', ''))} to {E(red.get('finished', ''))} · report generated {E(summary['generated'])}</div>
<div class=kpis>
<div class=kpi><b>{len(held)}/{len(ran)}</b>attacks stopped by a control</div>
<div class=kpi><b>{len(detected)}/{len(server_side)}</b>server-side attacks detected</div>
<div class=kpi><b>{summary['median_detection_latency_s'] if lats else '—'} s</b>median time to detect</div>
<div class=kpi><b>{summary['containment_actions']}</b>attacker IPs contained</div>
<div class=kpi><b>{summary['auto_revocations']}</b>rogue certificates auto-revoked</div>
</div>
<p>Each row is one attack from <span class=mono>RedBlue/scenarios.json</span>. <b>PASS</b> means the control refused or flagged the
attack <i>and</i> the blue team logged it (client-side checks such as an evil-twin site cannot appear in server logs, so the
client's own refusal is the evidence). All data is synthetic; all traffic stayed on the isolated host-only network.</p>
<h2>Scenario results</h2>
<table><thead><tr><th>ID</th><th>Attack</th><th>Test</th><th>Control</th><th>Red: what happened</th><th>Blue: detection</th><th>Automated response</th><th>Result</th></tr></thead>
<tbody>{''.join(tr(r) for r in rows)}</tbody></table>
<h2>Coverage of the Section 7 test categories</h2>
<table><thead><tr><th>Category</th><th>Stopped</th><th>Test IDs evidenced</th></tr></thead><tbody>{cat_rows}</tbody></table>
<h2>Blue-team responses during the exercise</h2><ul>{resp_rows}</ul>
<h2>Rules of engagement</h2>
<p class=sm>Target restricted in code to the lab network and the reserved .test domain. One request per step, paced; no flooding,
password guessing or exploit code. Stolen credentials are lab test credentials representing a stolen branch laptop, a decommissioned
PC, a lobby-display certificate and a compromised pathologist key. The AI-impersonation tests use written role-play only; no synthetic
voice or video of any person was created.</p>
</body></html>"""
    with open(out, "w") as fh:
        fh.write(doc)
    with open(os.path.splitext(out)[0] + ".json", "w") as fh:
        json.dump({"summary": summary, "rows": rows}, fh, indent=2, default=str)
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--red", required=True)
    ap.add_argument("--blue", default="/var/log/dhrubotara-blue/detections.jsonl")
    ap.add_argument("--drills", default="/var/log/dhrubotara-blue/drills.jsonl")
    ap.add_argument("--out", default="exercise_report.html")
    a = ap.parse_args()
    s = build(json.load(open(a.red)), load_jsonl(a.blue), load_jsonl(a.drills), a.out)
    print(json.dumps(s, indent=2))
    print(f"report: {os.path.abspath(a.out)}")


if __name__ == "__main__":
    main()
