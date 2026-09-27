<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Illuminate\Support\Facades\Route;
use Revixon\IdClient\Http\RevixonIdController;

final class RevixonId
{
    /**
     * Register sign-in, callback and logout routes. Call inside the "web" middleware group:
     *
     *   Route::middleware('web')->group(fn () => RevixonId::routes());
     *
     * Names: revixon-id.redirect, revixon-id.callback, revixon-id.logout.
     * The callback URL (prefix + /callback) must be registered exactly in the Control Tower.
     */
    public static function routes(?string $prefix = null): void
    {
        $prefix = trim($prefix ?? (string) config('revixon-id.routes.prefix', 'auth/revixon'), '/');

        Route::get($prefix, [RevixonIdController::class, 'redirect'])->name('revixon-id.redirect');
        Route::get($prefix.'/callback', [RevixonIdController::class, 'callback'])->name('revixon-id.callback');
        Route::post($prefix.'/logout', [RevixonIdController::class, 'logout'])->name('revixon-id.logout');
    }
}
