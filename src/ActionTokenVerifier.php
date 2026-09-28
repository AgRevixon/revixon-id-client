<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Cache;
use Throwable;
use UnexpectedValueException;

/**
 * Verifies the short-lived, one-use tokens Control Tower sends when it invokes
 * a registered product action.
 *
 * A valid token proves which Revixon actor asked Control Tower to invoke one
 * specific action for one organization. The product still applies its own
 * authorization and tenant rules afterwards.
 */
final class ActionTokenVerifier
{
    public function __construct(
        private readonly Discovery $discovery,
        private readonly int $leeway = 60,
        private readonly int $maxLifetimeSeconds = 90,
    ) {}

    /** @return array<string, mixed> */
    public function verify(string $token, string $expectedProduct, string $expectedAction): array
    {
        if ($expectedProduct === '' || $expectedAction === '') {
            throw new RevixonIdException('action token: expected product and action are required');
        }

        if ($this->algorithm($token) !== 'RS256') {
            throw new RevixonIdException('action token: algorithm must be RS256');
        }

        $claims = $this->decode($token, false);

        if (($claims['iss'] ?? null) !== $this->discovery->issuer()) {
            throw new RevixonIdException('action token: wrong issuer');
        }
        if (! in_array($expectedProduct, (array) ($claims['aud'] ?? []), true)) {
            throw new RevixonIdException('action token: wrong audience');
        }
        if (($claims['typ'] ?? null) !== 'revixon-action') {
            throw new RevixonIdException('action token: wrong type');
        }
        if (($claims['act'] ?? null) !== $expectedAction) {
            throw new RevixonIdException('action token: wrong action');
        }

        foreach (['sub', 'handle', 'org', 'org_slug', 'org_role', 'jti'] as $required) {
            if (! is_string($claims[$required] ?? null) || trim((string) $claims[$required]) === '') {
                throw new RevixonIdException('action token: missing '.$required);
            }
        }

        if (! in_array($claims['kind'] ?? null, ['HUMAN', 'AGENT'], true)) {
            throw new RevixonIdException('action token: invalid actor kind');
        }
        if (! is_array($claims['amr'] ?? null)) {
            throw new RevixonIdException('action token: invalid amr');
        }

        $now = time();
        $iat = (int) ($claims['iat'] ?? 0);
        $exp = (int) ($claims['exp'] ?? 0);

        if ($iat <= 0 || $iat > $now + $this->leeway) {
            throw new RevixonIdException('action token: iat out of range');
        }
        if ($exp <= $iat || ($exp - $iat) > $this->maxLifetimeSeconds) {
            throw new RevixonIdException('action token: lifetime out of range');
        }

        $jti = (string) $claims['jti'];
        $ttl = max(1, $exp - $now + $this->leeway);

        if (! Cache::add('revixon-id:action-jti:'.hash('sha256', $jti), 1, $ttl)) {
            throw new RevixonIdException('action token: replayed');
        }

        return $claims;
    }

    /** @return array<string, mixed> */
    private function decode(string $token, bool $refreshed): array
    {
        $previous = JWT::$leeway;
        JWT::$leeway = $this->leeway;

        try {
            $keys = JWK::parseKeySet($this->discovery->jwks($refreshed));
            $payload = JWT::decode($token, $keys);

            return json_decode((string) json_encode($payload), true, 512, JSON_THROW_ON_ERROR);
        } catch (UnexpectedValueException $e) {
            if (! $refreshed && str_contains($e->getMessage(), '"kid"')) {
                return $this->decode($token, true);
            }

            throw new RevixonIdException('action token: invalid token: '.$e->getMessage(), 0, $e);
        } catch (RevixonIdException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new RevixonIdException('action token: invalid token: '.$e->getMessage(), 0, $e);
        } finally {
            JWT::$leeway = $previous;
        }
    }

    private function algorithm(string $token): string
    {
        $header = explode('.', $token, 2)[0] ?? '';
        $padding = strlen($header) % 4;
        if ($padding !== 0) {
            $header .= str_repeat('=', 4 - $padding);
        }
        $decoded = base64_decode(strtr($header, '-_', '+/'), true);
        $data = $decoded === false ? null : json_decode($decoded, true);

        if (! is_array($data) || ! is_string($data['alg'] ?? null)) {
            throw new RevixonIdException('action token: malformed header');
        }

        return $data['alg'];
    }
}
