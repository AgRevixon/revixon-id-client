<?php

declare(strict_types=1);

namespace Revixon\IdClient\Tests;

use Firebase\JWT\JWT;

/** A fake Revixon ID provider: Ed25519 and RS256 keys, a JWKS, and signed ID tokens. */
final class FakeRevixonId
{
    public const ISSUER = 'https://www.revixon.com/control/api/id';

    public const CLIENT = 'goservice-admin';

    private string $edSecret;

    private string $edPublic;

    private string $rsaPrivatePem;

    /** @var array{n: string, e: string} */
    private array $rsaPublic;

    public function __construct()
    {
        $pair = sodium_crypto_sign_keypair();
        $this->edSecret = sodium_crypto_sign_secretkey($pair);
        $this->edPublic = sodium_crypto_sign_publickey($pair);

        // Windows PHP builds need an explicit openssl.cnf to generate keys.
        $cnf = getenv('OPENSSL_CONF') ?: dirname(PHP_BINARY).'/extras/ssl/openssl.cnf';
        $extra = is_file($cnf) ? ['config' => $cnf] : [];
        $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA] + $extra);
        openssl_pkey_export($rsa, $pem, null, $extra);
        $this->rsaPrivatePem = $pem;
        $details = openssl_pkey_get_details($rsa);
        $this->rsaPublic = ['n' => self::b64($details['rsa']['n']), 'e' => self::b64($details['rsa']['e'])];
    }

    /** @return array<string, string> */
    public function discovery(): array
    {
        return [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER.'/authorize',
            'token_endpoint' => self::ISSUER.'/token',
            'userinfo_endpoint' => self::ISSUER.'/userinfo',
            'jwks_uri' => self::ISSUER.'/jwks',
            'end_session_endpoint' => self::ISSUER.'/logout',
        ];
    }

    /** @return array{keys: list<array<string, string>>} */
    public function jwks(bool $includeRsa = true): array
    {
        $keys = [['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::b64($this->edPublic), 'kid' => 'ed-1', 'alg' => 'EdDSA', 'use' => 'sig']];
        if ($includeRsa) {
            $keys[] = ['kty' => 'RSA', 'n' => $this->rsaPublic['n'], 'e' => $this->rsaPublic['e'], 'kid' => 'rsa-1', 'alg' => 'RS256', 'use' => 'sig'];
        }

        return ['keys' => $keys];
    }

    /** @param array<string, mixed> $overrides */
    public function idToken(string $nonce, array $overrides = [], string $alg = 'EdDSA'): string
    {
        $now = time();
        $claims = array_merge([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT,
            'sub' => 'actor_01HX',
            'iat' => $now,
            'exp' => $now + 600,
            'auth_time' => $now - 5,
            'nonce' => $nonce,
            'name' => 'Ada Operator',
            'email' => 'ada@example.com',
            'org' => 'org_revixon',
            'org_slug' => 'revixon',
            'org_role' => 'MEMBER',
            'entitlement' => 'INTERNAL',
            'amr' => ['pwd'],
        ], $overrides);
        $claims = array_filter($claims, fn ($v) => $v !== null);

        return $alg === 'RS256'
            ? JWT::encode($claims, $this->rsaPrivatePem, 'RS256', 'rsa-1')
            : JWT::encode($claims, base64_encode($this->edSecret), 'EdDSA', 'ed-1');
    }

    /** A back-channel logout token as Revixon ID sends it (RS256). */
    public function logoutToken(array $overrides = []): string
    {
        $now = time();
        $claims = array_merge([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT,
            'sub' => 'actor_01HX',
            'iat' => $now,
            'exp' => $now + 120,
            'jti' => bin2hex(random_bytes(8)),
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => new \stdClass],
        ], $overrides);
        $claims = array_filter($claims, fn ($v) => $v !== null);

        return JWT::encode($claims, $this->rsaPrivatePem, 'RS256', 'rsa-1');
    }

    private static function b64(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }
}
