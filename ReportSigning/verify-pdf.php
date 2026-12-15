<?php
// Doctor-facing report checker: upload ONE PDF (no .p7s needed) and get a plain verdict.
// Runs /usr/local/lib/dhrubotara/verify_report.py against the lab root and current CRLs.
$lib  = '/usr/local/lib/dhrubotara';
$log  = '/var/log/dhrubotara-reports/verify.jsonl';
$crls = ['/var/www/html/crl/rootca.crl', '/var/www/html/crl/ovsubca.crl', '/var/www/html/crl/dvsubca.crl', '/var/www/html/crl/evsubca.crl'];
$samples = [
    'genuine' => '/var/www/portal/reports/pades/report-2001-signed.pdf',
    'edited'  => '/var/www/portal/reports/pades/report-2001-EDITED.pdf',
    'revoked' => '/var/www/portal/reports/pades/report-2002-revoked-signer.pdf',
];
$result = null;

function run_verify($pdf, $lib, $crls, $log, $name = null) {
    $cmd = ['python3', "$lib/verify_report.py", $pdf, '--json', '--root', "$lib/rootca.crt",
            '--intermediates', "$lib/intermediates.pem", '--log', $log,
            '--source-ip', $_SERVER['REMOTE_ADDR'] ?? 'unknown'];
    if ($name !== null) { $cmd[] = '--display-name'; $cmd[] = $name; }
    $cmd[] = '--crl';
    foreach ($crls as $c) { if (is_readable($c)) $cmd[] = $c; }
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($p)) return ['verdict' => 'ERROR', 'message' => 'Verifier unavailable.'];
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]); fclose($pipes[2]); proc_close($p);
    $r = json_decode($out, true);
    return is_array($r) ? $r : ['verdict' => 'ERROR', 'message' => 'Verifier returned no result.'];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!empty($_POST['sample']) && isset($samples[$_POST['sample']])) {
        $result = run_verify($samples[$_POST['sample']], $lib, $crls, $log);
    } elseif (isset($_FILES['pdf']) && is_uploaded_file($_FILES['pdf']['tmp_name']) && $_FILES['pdf']['size'] < 10 * 1024 * 1024) {
        $result = run_verify($_FILES['pdf']['tmp_name'], $lib, $crls, $log, basename($_FILES['pdf']['name']));
    } else {
        $result = ['verdict' => 'ERROR', 'message' => 'Choose a PDF under 10 MB.'];
    }
    if (($_GET['format'] ?? '') === 'json') { header('Content-Type: application/json'); echo json_encode($result); exit; }
}
$colour = ['GENUINE' => '#1b7f3b', 'REVOKED_SIGNER' => '#b26a00'];
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES);
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Check a Dhrubotara report</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#1d2430}
 .card{border:1px solid #d5dbe3;border-radius:10px;padding:18px;margin:16px 0}
 .verdict{color:#fff;border-radius:8px;padding:14px 16px;font-size:18px;font-weight:600}
 dl{display:grid;grid-template-columns:170px 1fr;gap:6px 12px;font-size:14px} dt{color:#5b6573}
 button{padding:9px 14px;border-radius:6px;border:1px solid #9aa5b4;background:#f4f6f9;cursor:pointer}
 small{color:#5b6573}
</style></head><body>
<h1>Check a Dhrubotara lab report</h1>
<p>Upload the PDF exactly as you received it. Nothing else is needed. <a href="how-to-verify.html">Other ways to check</a>.</p>
<div class="card">
 <form method="post" enctype="multipart/form-data">
  <input type="file" name="pdf" accept="application/pdf" required> <button>Check report</button>
 </form>
 <form method="post" style="margin-top:12px"><small>Demo samples:</small>
  <button name="sample" value="genuine">Genuine</button>
  <button name="sample" value="edited">Edited copy</button>
  <button name="sample" value="revoked">Revoked signer</button>
 </form>
</div>
<?php if ($result): $v = $result['verdict'] ?? 'ERROR'; ?>
<div class="card">
 <div class="verdict" style="background:<?= $colour[$v] ?? '#b3261e' ?>"><?= $h($v) ?> — <?= $h($result['message'] ?? '') ?></div>
 <dl>
  <?php foreach (['file' => 'File', 'signer' => 'Signed by', 'timestamp' => 'Trusted timestamp', 'revoked_at' => 'Key revoked at',
                  'revocation_reason' => 'Revocation reason', 'detail' => 'Detail', 'sha256' => 'SHA-256'] as $k => $label):
        if (!empty($result[$k])): ?>
   <dt><?= $h($label) ?></dt><dd><?= $h($result[$k]) ?></dd>
  <?php endif; endforeach; ?>
 </dl>
</div>
<?php endif; ?>
<p><small>All data on this lab system is synthetic (CSE487 Track 2, fictional Dhrubotara Diagnostics).</small></p>
</body></html>
