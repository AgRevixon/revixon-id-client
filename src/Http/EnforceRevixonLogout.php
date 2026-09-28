<?php

declare(strict_types=1);

namespace Revixon\IdClient\Http;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Revixon\IdClient\Contracts\EndsRevixonSessions;
use Symfony\Component\HttpFoundation\Response;

/**
 * Ends this browser session when Revixon ID has logged the person out after the session
 * started (membership removed, organization closed, password changed, signed out
 * everywhere). Added to the "web" group by the service provider unless disabled with
 * revixon-id.backchannel.enforce = false.
 */
final class EnforceRevixonLogout
{
    public function __construct(private readonly EndsRevixonSessions $sessions) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }
        $claims = (array) $request->session()->get(RevixonIdController::SESSION_KEY, []);
        $sub = $claims['sub'] ?? null;
        $since = (int) ($claims['signed_in_at'] ?? 0);
        if (is_string($sub) && $sub !== '') {
            $revoked = $this->sessions->revokedAt($sub);
            if ($revoked !== null && $revoked >= $since) {
                Auth::guard(config('revixon-id.routes.guard'))->logout();
                $request->session()->invalidate();
                $request->session()->regenerateToken();
                if ($request->expectsJson()) {
                    return response()->json(['error' => 'signed_out'], 401);
                }

                return redirect((string) config('revixon-id.routes.failure_redirect', '/'))->with('revixon_id_error', 'signed_out');
            }
        }

        return $next($request);
    }
}
