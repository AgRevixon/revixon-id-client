# revixon/id-client

"Sign in with Revixon" for Laravel products: the client side of **Revixon ID**, the single
Revixon identity served by the Revixon Control Tower (OpenID Connect).

- Authorization Code flow with PKCE (S256), `state` and `nonce`; public client, **no client
  secret** (Revixon ID contract V0).
- The ID token is verified against the published keys (RS256 or EdDSA), with issuer, audience,
  expiry, nonce and the RFC 9207 `iss` callback parameter checked. Key rotation is handled.
- Claims exposed on `RevixonUser`: `sub` (the stable link), `org`, `org_slug`, `org_role`,
  `entitlement`, `revixon_role`, `amr`, `auth_time`.
- The shared rule for "master login": `isMasterAdmin()` is true only for a portfolio role **and**
  a second factor. `isOrganizationAdmin()` covers OWNER/ADMIN inside the signed-in organization.
- Step-up for sensitive actions (`acr_values=mfa`, `max_age`) and RP-initiated logout.

Contract: `docs/REVIXON-ID.md` in `AgRevixon/revixon-control-tower` (as built) and
`AgRevixon/revixon-web` (proposal and V0 terms).

## Install

```json
"repositories": [{ "type": "vcs", "url": "https://github.com/AgRevixon/revixon-id-client" }]
```

```
composer require revixon/id-client
```

`.env` (the client id is not a secret; there is no client secret):

```
REVIXON_ID_CLIENT_ID=<issued by Revixon Control Tower>
REVIXON_ID_REDIRECT_URI=https://admin.example.com/auth/revixon/callback
```

Registering the client (product key + exact redirect URIs) is a portfolio ADMIN step in the
Control Tower.

## Use: ready-made routes (v0.2)

Write one class that maps a Revixon person to the product's user, bind it, and register the routes:

```php
use Revixon\IdClient\Contracts\ResolvesRevixonUsers;
use Revixon\IdClient\RevixonUser;

final class RevixonUsers implements ResolvesRevixonUsers
{
    public function resolve(RevixonUser $person): ?Authenticatable
    {
        $user = User::updateOrCreate(
            ['revixon_sub' => $person->getId()],          // link on sub, never on e-mail
            ['name' => $person->getName(), 'email' => $person->getEmail()],
        );
        $user->forceFill(['is_admin' => $person->isMasterAdmin() || $person->isOrganizationAdmin()])->save();

        return $user;                                      // or null to refuse
    }
}

// AppServiceProvider::register()
$this->app->bind(ResolvesRevixonUsers::class, RevixonUsers::class);

// routes/web.php
RevixonId::routes();                                      // /auth/revixon, /auth/revixon/callback, POST /auth/revixon/logout
Route::get('/payments', PaymentsController::class)->middleware(['auth', 'revixon.step-up']);   // second factor within 5 min
```

The callback URL (`/auth/revixon/callback` under the product's host) and the `after_logout` URL
must be registered exactly in the Control Tower. Refusals redirect to `routes.failure_redirect`
with the flash key `revixon_id_error` (`expired`, `refused`, `not_allowed`).

## Back-channel logout (v0.3)

`RevixonId::routes()` also registers `POST /auth/revixon/backchannel-logout` (no CSRF, no session).
Revixon ID calls it when a membership is removed, an organization closes, the password changes or
the person signs out everywhere. The token is verified (signature, iss, aud, iat, logout event, no
nonce, jti replay) and the subject's revocation time is stored in the cache; the middleware
`revixon.session`, added to the `web` group automatically, ends every session of that person that
started earlier. Register the exact https URL of the route as the client's back-channel logout URI
in the Control Tower. Use a cache store shared by all servers of the product; set
`revixon-id.backchannel.remember_seconds` to at least the longest session lifetime. Products with
their own session store can bind `ContractsndsRevixonSessions`.

## Use: by hand (Socialite)

```php
use Laravel\Socialite\Facades\Socialite;

Route::get('/auth/revixon', fn () => Socialite::driver('revixon')->redirect());

Route::get('/auth/revixon/callback', function () {
    $person = Socialite::driver('revixon')->user();   // RevixonUser, verified

    $user = User::updateOrCreate(
        ['revixon_sub' => $person->getId()],          // link on sub, never on e-mail
        ['name' => $person->getName(), 'email' => $person->getEmail()],
    );
    $user->forceFill([
        'is_admin' => $person->isMasterAdmin() || $person->isOrganizationAdmin(),
    ])->save();

    Auth::login($user);
    session(['revixon_id_token' => $person->idToken]);

    return redirect()->intended('/');
});

// Sensitive action: demand a second factor within the last 5 minutes.
Route::get('/auth/revixon/step-up', fn () => Socialite::driver('revixon')->stepUp()->redirect());

// Sign out of the product and of Revixon.
Route::post('/logout', function () {
    $hint = session('revixon_id_token');
    Auth::logout();
    session()->invalidate();

    return redirect()->away(Socialite::driver('revixon')->logoutUrl($hint, url('/')));
});
```

Keep the product's own authorization: Revixon ID says who the person is, in which
organization, with which role; the product decides what that role may do. Keep one audited
break-glass admin for the case where Revixon ID is unreachable.

## Test

```
composer install
vendor/bin/phpunit            # 41 tests: fake provider (Ed25519, RS256), routes, step-up, back-channel logout
php tests/live-check.php      # read-only check of the live discovery document and keys
```
