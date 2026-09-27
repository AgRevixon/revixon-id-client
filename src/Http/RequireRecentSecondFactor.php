<?php

declare(strict_types=1);

namespace Revixon\IdClient\Http;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Step-up for sensitive routes: `->middleware('revixon.step-up')` or `'revixon.step-up:600'`.
 * Passes when the Revixon sign-in used a second factor within the last N seconds
 * (default revixon-id.routes.step_up_max_age); otherwise sends the person back through
 * Revixon ID with acr_values=mfa and max_age, and returns them here afterwards.
 */
final class RequireRecentSecondFactor
{
    public function handle(Request $request, Closure $next, ?string $maxAge = null): Response
    {
        $seconds = (int) ($maxAge ?? config('revixon-id.routes.step_up_max_age', 300));
        $claims = (array) $request->session()->get(RevixonIdController::SESSION_KEY, []);
        $authTime = isset($claims['auth_time']) ? (int) $claims['auth_time'] : 0;
        $fresh = $authTime > 0 && (time() - $authTime) <= $seconds;

        if (! empty($claims['second_factor']) && $fresh) {
            return $next($request);
        }
        if ($request->expectsJson()) {
            return response()->json(['error' => 'step_up_required'], 401);
        }
        $request->session()->put('url.intended', $request->fullUrl());

        return redirect()->route('revixon-id.redirect', ['step_up' => 1]);
    }
}
