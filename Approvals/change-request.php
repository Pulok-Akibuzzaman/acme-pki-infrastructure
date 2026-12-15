<?php
// Dhrubotara IT change-request intake (https://<domain>/change-request.php)
//
// This is the "front door" that a phone call, e-mail or chat request ends up in.
// It NEVER performs an action. It only records the request through pki-approval,
// which scores it for social-engineering indicators (Section 8) and waits for a
// call-back on the directory number plus a second officer.
// Private-key export requests are refused outright.

header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo json_encode([
        'service' => 'Dhrubotara IT change-request intake',
        'usage'   => 'POST action, subject, reason, channel, claimed_authority, urgent',
        'actions' => ['ISSUE', 'ISSUE_URGENT', 'ISSUE_LONG_VALIDITY', 'REVOKE', 'KEY_EXPORT'],
        'policy'  => 'Nothing is done from this form. Two IT officers and a call-back are always required.',
    ]);
    exit;
}

$raw = file_get_contents('php://input', false, null, 0, 8192);
$in  = json_decode($raw ?: '', true);
if (!is_array($in)) { $in = $_POST; }

$field = function ($k, $max) use ($in) {
    $v = isset($in[$k]) ? (string)$in[$k] : '';
    $v = preg_replace('/[^\P{C}]/u', '', $v);   // drop control characters
    return mb_substr($v, 0, $max);
};

$args = ['sudo', '-n', '/usr/local/bin/pki-approval', 'intake',
         '--action', strtoupper($field('action', 32)) ?: 'ISSUE',
         '--subject', $field('subject', 200),
         '--reason', $field('reason', 500),
         '--channel', strtolower($field('channel', 16)) ?: 'web-intake',
         '--claimed-authority', $field('claimed_authority', 80),
         '--source-ip', $_SERVER['REMOTE_ADDR'] ?? 'unknown'];
$urgent = $in['urgent'] ?? false;
if ($urgent === true || $urgent === 1 || $urgent === '1' || $urgent === 'true') { $args[] = '--urgent'; }

$proc = proc_open($args, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) { http_response_code(500); echo json_encode(['error' => 'intake unavailable']); exit; }
$out = stream_get_contents($pipes[1]); fclose($pipes[1]);
$err = stream_get_contents($pipes[2]); fclose($pipes[2]);
$rc  = proc_close($proc);

$res = json_decode(trim($out), true);
if (!is_array($res)) { http_response_code(500); echo json_encode(['error' => 'intake failed']); exit; }
http_response_code($res['status'] === 'REFUSED' ? 403 : 202);
echo json_encode($res);
