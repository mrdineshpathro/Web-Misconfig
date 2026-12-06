<?php
/**
 * phpcheck.php - exposed phpinfo() / debug page detector
 * Part of WebMisconfigurationScanner by mrdineshpathro. AUTHORIZED TESTING ONLY.
 *
 * Run with the PHP CLI:
 *     echo '{"target":"https://example.com"}' | php modules/php/phpcheck.php
 *
 * Technique: plain GET requests to a short list of pages that, when they exist,
 * dump environment details. Detection is content based (phpinfo() markers,
 * framework debug toolbars, stack traces) so a friendly 404 page that returns
 * HTTP 200 is not reported as a finding.
 *
 * Note: the response body is only *inspected*. Nothing extracted from it is
 * reproduced in the report beyond a short redacted signature.
 *
 * Output: one JSON object on stdout (never anything else).
 */

error_reporting(E_ALL);
ini_set('display_errors', 'stderr');   // keep stdout clean for JSON

function wms_read_ctx(): array
{
    if (!defined('STDIN') || !is_resource(STDIN)) {
        return [];
    }
    // stream_get_contents returns at EOF; main.py closes stdin after writing.
    $raw = @stream_get_contents(STDIN);
    if (!$raw) {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function wms_http_get(string $url, int $timeout = 10): array
{
    $out = ['ok' => false, 'status' => 0, 'body' => '', 'error' => null, 'headers' => []];
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER  => true,
            CURLOPT_FOLLOWLOCATION  => true,
            CURLOPT_MAXREDIRS       => 3,
            CURLOPT_TIMEOUT         => $timeout,
            CURLOPT_CONNECTTIMEOUT  => $timeout,
            CURLOPT_SSL_VERIFYPEER  => false,   // inspection only, problems reported elsewhere
            CURLOPT_SSL_VERIFYHOST  => 0,
            CURLOPT_USERAGENT       => 'WebMisconfigScanner/1.0 (php, authorized testing)',
            CURLOPT_HEADER          => false,
            CURLOPT_RANGE           => '0-262143', // 256 KiB is plenty
        ]);
        $body = curl_exec($ch);
        $out['status'] = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $out['error']  = curl_error($ch) ?: null;
        $out['ok']     = $body !== false;
        $out['body']   = is_string($body) ? substr($body, 0, 262144) : '';
        curl_close($ch);
        return $out;
    }
    // Fallback without curl.
    $ctx = stream_context_create(['http' => [
        'timeout' => $timeout,
        'user_agent' => 'WebMisconfigScanner/1.0 (php, authorized testing)',
        'follow_location' => 1, 'max_redirects' => 3, 'ignore_errors' => true,
    ], 'ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
    $body = @file_get_contents($url, false, $ctx);
    if (isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m)) {
        $out['status'] = (int) $m[1];
    }
    $out['ok'] = $body !== false;
    $out['body'] = is_string($body) ? substr($body, 0, 262144) : '';
    if ($body === false) {
        $out['error'] = error_get_last()['message'] ?? 'request failed';
    }
    return $out;
}

function wms_detect(string $body): ?array
{
    $low = strtolower($body);
    // A real phpinfo page always has this table id or the logo row.
    $phpinfo = (strpos($body, 'id="phpinfo"') !== false)
            || (strpos($body, 'PHP Credits') !== false)
            || (substr_count($low, 'php version') > 0 && strpos($low, 'configuration file') !== false);
    if ($phpinfo) {
        return ['phpinfo', 'phpinfo() output is publicly reachable', 'high',
                'Delete the phpinfo file or allow it only from 127.0.0.1.',
                'phpinfo() table'];
    }
    if (strpos($low, 'whoops') !== false && (strpos($low, 'stack trace') !== false || strpos($low, 'exception') !== false)) {
        return ['whoops', 'Framework debug page (Whoops) exposed', 'high',
                'Disable debug mode in production.', 'Whoops handler'];
    }
    if (preg_match('/fatal error:.*on line \d+/i', $body) || preg_match('/uncaught exception/i', $body)) {
        return ['php-error', 'PHP error details disclosed to visitors', 'medium',
                'Set display_errors=Off, log_errors=On.', 'PHP fatal error'];
    }
    if (strpos($body, 'SQLSTATE[') !== false) {
        return ['sql-error', 'Database error details disclosed', 'high',
                'Show a generic error page; never render PDO stack traces.', 'SQLSTATE trace'];
    }
    if (strpos($low, 'xdebug') !== false && strpos($low, '.php') !== false) {
        return ['xdebug', 'Xdebug artefacts visible on a public page', 'low',
                'Disable Xdebug in production.', 'xdebug'];
    }
    return null;
}

// ---------------------------------------------------------------------------
$ctx = wms_read_ctx();
$target = $ctx['target'] ?? ($argv[1] ?? '');
if (!is_string($target) || $target === '') {
    echo json_encode(['module' => 'php', 'ok' => false,
                      'error' => 'no target supplied (expected JSON on stdin)']) . "\n";
    exit(2);
}
if (!preg_match('#^https?://#i', $target)) {
    echo json_encode(['module' => 'php', 'ok' => false, 'target' => $target,
                      'error' => 'target must start with http:// or https://']) . "\n";
    exit(2);
}
$timeout = isset($ctx['timeout']) ? (int) $ctx['timeout'] : 10;
if ($timeout < 1 || $timeout > 120) {
    $timeout = 10;
}
$base = rtrim($target, '/') . '/';

$paths = [
    'phpinfo.php'        => 'phpinfo',
    'info.php'           => 'phpinfo',
    'php_info.php'       => 'phpinfo',
    'test.php'           => 'phpinfo',
    'i.php'              => 'phpinfo',
    'debug.php'          => 'debug',
    'phpversion.php'     => 'phpinfo',
    '.well-known/phpinfo.php' => 'phpinfo',
];

$findings = [];
$probes   = [];

foreach ($paths as $path => $kind) {
    $url = $base . $path;
    $res = wms_http_get($url, $timeout);
    $probes[] = ['path' => $path, 'status' => $res['status'],
                 'bytes' => strlen($res['body']), 'error' => $res['error']];
    if ($res['status'] !== 200 || $res['body'] === '') {
        continue;
    }
    $hit = wms_detect($res['body']);
    if ($hit === null) {
        continue;
    }
    [$slug, $title, $severity, $fix, $evidence] = $hit;
    $findings[] = [
        'id'          => 'PHPINFO-' . strtoupper($slug),
        'title'       => $title . " ($path)",
        'severity'    => $severity,
        'category'    => 'exposure',
        'url'         => $url,
        'evidence'    => "HTTP 200, " . strlen($res['body']) . " bytes, signature: $evidence",
        'remediation' => $fix,
        'reference'   => 'https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration',
        'cwe'         => 'CWE-200',
        'cvss'        => $severity === 'high' ? 7.5 : 5.3,
        'module'      => 'php',
    ];
}

// Environment sanity check: is this PHP even able to reach the network?
$phpVerbose = (bool) ini_get('expose_php');

echo json_encode([
    'module'   => 'php',
    'ok'       => true,
    'target'   => $base,
    'data'     => [
        'php_version'     => PHP_VERSION,
        'curl_available'  => function_exists('curl_init'),
        'expose_php'      => $phpVerbose,
        'probes'          => $probes,
        'note'            => $phpVerbose
            ? 'expose_php=On adds the X-Powered-By header on this host\'s PHP pages'
            : null,
    ],
    'findings' => $findings,
], JSON_UNESCAPED_SLASHES) . "\n";
