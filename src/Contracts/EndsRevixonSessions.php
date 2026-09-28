<?php

declare(strict_types=1);

namespace Revixon\IdClient\Contracts;

/**
 * Ends a person's sessions in this product when Revixon ID says so (back-channel logout).
 * The default implementation (CacheSessionRevocations) records a revocation time per
 * subject in the product's cache; the revixon.session middleware then ends any session
 * that started before it. Products with their own session store may bind their own.
 */
interface EndsRevixonSessions
{
    public function endSessionsFor(string $sub, int $at): void;

    /** Unix time of the latest revocation for this subject, or null. */
    public function revokedAt(string $sub): ?int;
}
