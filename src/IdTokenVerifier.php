<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Throwable;
use UnexpectedValueException;

/**
 * Verifies a Revixon ID token: signature against the published keys, issuer,
 * audience, expiry and the nonce this browser session sent. Nothing in the token
 * is trusted before all of that holds.
 */
final class IdTokenVerifier
{
    public function __construct(
        private readonly Discovery $discovery,
        private readonly string $clientId,
        private readonly int $leeway = 60,
    ) {}

    /** @return array<string, mixed> */
    public function verify(string $idToken, ?string $expectedNonce): array
    {
        if ($expectedNonce === null || $expectedNonce === '') {
            throw new RevixonIdException('no nonce in session');
        }

        $claims = $this->decode($idToken, false);

        if (($claims['iss'] ?? null) !== $this->discovery->issuer()) {
            throw new RevixonIdException('wrong issuer');
        }
        $aud = (array) ($claims['aud'] ?? []);
        if (! in_array($this->clientId, $aud, true)) {
            throw new RevixonIdException('wrong audience');
        }
        if (count($aud) > 1 && ($claims['azp'] ?? null) !== $this->clientId) {
            throw new RevixonIdException('wrong authorized party');
        }
        if (! hash_equals($expectedNonce, (string) ($claims['nonce'] ?? ''))) {
            throw new RevixonIdException('nonce mismatch');
        }
        if (empty($claims['sub']) || ! is_string($claims['sub'])) {
            throw new RevixonIdException('no subject');
        }

        return $claims;
    }

    /** @return array<string, mixed> */
    private function decode(string $idToken, bool $refreshed): array
    {
        $previous = JWT::$leeway;
        JWT::$leeway = $this->leeway;
        try {
            $keys = JWK::parseKeySet($this->discovery->jwks($refreshed));
            $payload = JWT::decode($idToken, $keys);

            return json_decode((string) json_encode($payload), true, 512, JSON_THROW_ON_ERROR);
        } catch (UnexpectedValueException $e) {
            // A key id we do not know yet: the provider may have rotated its keys. Retry once.
            if (! $refreshed && str_contains($e->getMessage(), '"kid"')) {
                return $this->decode($idToken, true);
            }
            throw new RevixonIdException('invalid token: '.$e->getMessage(), 0, $e);
        } catch (RevixonIdException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new RevixonIdException('invalid token: '.$e->getMessage(), 0, $e);
        } finally {
            JWT::$leeway = $previous;
        }
    }
}
