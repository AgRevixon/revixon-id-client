<?php

declare(strict_types=1);

namespace Revixon\IdClient\Http;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Log;
use Revixon\IdClient\Contracts\EndsRevixonSessions;
use Revixon\IdClient\IdTokenVerifier;
use Revixon\IdClient\RevixonIdException;

/**
 * POST {prefix}/backchannel-logout with form field logout_token, called server to server
 * by Revixon ID. Answers 200 after recording the revocation, 400 when the token is refused
 * (Revixon ID audits both). No session, no CSRF, never cached.
 */
final class BackchannelLogoutController
{
    public function __invoke(Request $request, IdTokenVerifier $verifier, EndsRevixonSessions $sessions): Response
    {
        $token = (string) $request->input('logout_token', '');
        $headers = ['Cache-Control' => 'no-store'];
        if ($token === '') {
            return response('', 400, $headers);
        }
        try {
            $claims = $verifier->verifyLogoutToken($token, (int) config('revixon-id.backchannel.max_token_age', 300));
        } catch (RevixonIdException $e) {
            Log::warning('revixon_id.backchannel_refused', ['reason' => $e->getMessage()]);

            return response('', 400, $headers);
        }

        if (! empty($claims['sub'])) {
            $sessions->endSessionsFor((string) $claims['sub'], time());
        }
        Log::info('revixon_id.backchannel_logout', ['sub' => $claims['sub'] ?? null, 'jti' => $claims['jti'] ?? null]);

        return response('', 200, $headers);
    }
}
