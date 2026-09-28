<?php

declare(strict_types=1);

namespace Revixon\IdClient\Http;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\InvalidStateException;
use Revixon\IdClient\Contracts\ResolvesRevixonUsers;
use Revixon\IdClient\RevixonIdException;
use Revixon\IdClient\RevixonUser;
use Throwable;

/**
 * Ready-made sign-in, callback and logout for products (registered by RevixonId::routes()).
 * Keeps the verified claims the step-up middleware needs in the session under "revixon_id".
 */
final class RevixonIdController
{
    public const SESSION_KEY = 'revixon_id';

    public function redirect(Request $request): RedirectResponse
    {
        $driver = Socialite::driver('revixon');
        if ($request->boolean('step_up')) {
            $driver->stepUp(true, (int) config('revixon-id.routes.step_up_max_age', 300));
        }

        return $driver->redirect();
    }

    public function callback(Request $request, ResolvesRevixonUsers $resolver): RedirectResponse
    {
        $failure = (string) config('revixon-id.routes.failure_redirect', '/');
        try {
            /** @var RevixonUser $person */
            $person = Socialite::driver('revixon')->user();
        } catch (InvalidStateException) {
            return redirect($failure)->with('revixon_id_error', 'expired');
        } catch (RevixonIdException|Throwable $e) {
            Log::warning('revixon_id.callback_refused', ['reason' => $e->getMessage()]);

            return redirect($failure)->with('revixon_id_error', 'refused');
        }

        $user = $resolver->resolve($person);
        if ($user === null) {
            Log::notice('revixon_id.person_refused_by_product', ['sub' => $person->getId(), 'org' => $person->organization()]);

            return redirect($failure)->with('revixon_id_error', 'not_allowed');
        }

        Auth::guard(config('revixon-id.routes.guard'))->login($user);
        $request->session()->regenerate();
        $request->session()->put(self::SESSION_KEY, [
            'sub' => $person->getId(),
            'org' => $person->organization(),
            'org_role' => $person->organizationRole(),
            'revixon_role' => $person->revixonRole(),
            'amr' => $person->authenticationMethods(),
            'auth_time' => $person->authenticatedAt(),
            'second_factor' => $person->hasSecondFactor(),
            'master_admin' => $person->isMasterAdmin(),
            'id_token' => $person->idToken,
            'signed_in_at' => time(),
        ]);
        Log::info('revixon_id.signed_in', ['sub' => $person->getId(), 'org' => $person->organization(), 'master' => $person->isMasterAdmin()]);

        return redirect()->intended((string) config('revixon-id.routes.home', '/'));
    }

    public function logout(Request $request): RedirectResponse
    {
        $hint = $request->session()->get(self::SESSION_KEY.'.id_token');
        Auth::guard(config('revixon-id.routes.guard'))->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $after = url((string) config('revixon-id.routes.after_logout', '/'));
        if (! is_string($hint) || $hint === '') {
            return redirect($after);
        }

        return redirect()->away(Socialite::driver('revixon')->logoutUrl($hint, $after));
    }
}
