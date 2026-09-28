<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Illuminate\Support\Facades\Cache;
use Revixon\IdClient\Contracts\EndsRevixonSessions;

/**
 * Default revocation store: one cache entry per subject holding the time of the latest
 * back-channel logout. Kept for the product's maximum session lifetime (config
 * revixon-id.backchannel.remember_seconds), after which every older session has expired anyway.
 * Use a cache store shared by all of the product's servers.
 */
final class CacheSessionRevocations implements EndsRevixonSessions
{
    public function __construct(private readonly int $rememberSeconds = 86400) {}

    public function endSessionsFor(string $sub, int $at): void
    {
        $key = self::key($sub);
        $previous = Cache::get($key);
        Cache::put($key, max((int) $previous, $at), $this->rememberSeconds);
    }

    public function revokedAt(string $sub): ?int
    {
        $value = Cache::get(self::key($sub));

        return $value === null ? null : (int) $value;
    }

    private static function key(string $sub): string
    {
        return 'revixon-id:revoked:'.hash('sha256', $sub);
    }
}
