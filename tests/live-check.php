<?php
/**
 * Read-only check against the live Revixon ID (no sign-in, no tokens):
 *   php tests/live-check.php [issuer]
 */
declare(strict_types=1);

require __DIR__.'/../vendor/autoload.php';

use Firebase\JWT\JWK;

$issuer = rtrim($argv[1] ?? 'https://www.revixon.com/control/api/id', '/');
$get = function (string $url): array {
    $ctx = stream_context_create(['http' => ['timeout' => 15, 'header' => "Accept: application/json\r\n"]]);
    $body = file_get_contents($url, false, $ctx);
    if ($body === false) {
        throw new RuntimeException("GET $url failed");
    }

    return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
};
$doc = $get($issuer.'/.well-known/openid-configuration');
$checks = [
    'issuer matches' => rtrim($doc['issuer'] ?? '', '/') === $issuer,
    'code flow' => in_array('code', $doc['response_types_supported'] ?? [], true),
    'PKCE S256' => in_array('S256', $doc['code_challenge_methods_supported'] ?? [], true),
    'public client (auth none)' => in_array('none', $doc['token_endpoint_auth_methods_supported'] ?? [], true),
    'end_session_endpoint' => ! empty($doc['end_session_endpoint']),
    'mfa acr' => in_array('mfa', $doc['acr_values_supported'] ?? [], true),
];
$keys = JWK::parseKeySet($get($doc['jwks_uri']));
$checks['JWKS parses ('.implode(',', array_keys($keys)).')'] = count($keys) > 0;
$fail = 0;
foreach ($checks as $name => $ok) {
    echo ($ok ? 'ok   ' : 'FAIL ').$name.PHP_EOL;
    $fail += $ok ? 0 : 1;
}
exit($fail ? 1 : 0);
