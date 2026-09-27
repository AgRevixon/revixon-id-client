<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

/**
 * Reads the Revixon ID discovery document and signing keys, cached. The keys are
 * re-read once when a token names a key id that is not in the cached set (rotation).
 */
final class Discovery
{
    public function __construct(private readonly string $issuer, private readonly int $ttl = 3600) {}

    public function issuer(): string
    {
        return rtrim($this->issuer, '/');
    }

    /** @return array<string, mixed> */
    public function document(): array
    {
        return Cache::remember($this->cacheKey('discovery'), $this->ttl, function (): array {
            $response = Http::acceptJson()->timeout(10)->get($this->issuer().'/.well-known/openid-configuration');
            if (! $response->successful()) {
                throw new RevixonIdException('discovery unavailable: HTTP '.$response->status());
            }
            $doc = $response->json();
            if (! is_array($doc) || rtrim((string) ($doc['issuer'] ?? ''), '/') !== $this->issuer()) {
                throw new RevixonIdException('discovery issuer mismatch');
            }
            foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
                if (empty($doc[$key])) {
                    throw new RevixonIdException("discovery lacks $key");
                }
            }

            return $doc;
        });
    }

    public function endpoint(string $name): string
    {
        $value = $this->document()[$name] ?? null;
        if (! is_string($value) || $value === '') {
            throw new RevixonIdException("discovery lacks $name");
        }

        return $value;
    }

    /** @return array{keys: list<array<string, mixed>>} */
    public function jwks(bool $refresh = false): array
    {
        if ($refresh) {
            Cache::forget($this->cacheKey('jwks'));
        }

        return Cache::remember($this->cacheKey('jwks'), $this->ttl, function (): array {
            $response = Http::acceptJson()->timeout(10)->get($this->endpoint('jwks_uri'));
            $jwks = $response->json();
            if (! $response->successful() || ! is_array($jwks) || empty($jwks['keys'])) {
                throw new RevixonIdException('signing keys unavailable');
            }

            return $jwks;
        });
    }

    private function cacheKey(string $what): string
    {
        return 'revixon-id:'.$what.':'.sha1($this->issuer());
    }
}
