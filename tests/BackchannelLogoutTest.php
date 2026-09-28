<?php

declare(strict_types=1);

namespace Revixon\IdClient\Tests;

use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Laravel\Socialite\SocialiteServiceProvider;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Revixon\IdClient\Contracts\EndsRevixonSessions;
use Revixon\IdClient\Http\RevixonIdController;
use Revixon\IdClient\RevixonId;
use Revixon\IdClient\RevixonIdServiceProvider;

final class BackchannelLogoutTest extends TestCase
{
    private FakeRevixonId $idp;

    protected function getPackageProviders($app): array
    {
        return [SocialiteServiceProvider::class, RevixonIdServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('revixon-id.client_id', FakeRevixonId::CLIENT);
        $app['config']->set('revixon-id.redirect', 'http://localhost/auth/revixon/callback');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
    }

    protected function defineRoutes($router): void
    {
        Route::middleware('web')->group(function (): void {
            RevixonId::routes();
            Route::get('/dashboard', fn () => Auth::check() ? 'in' : 'out');
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->idp = new FakeRevixonId;
        Http::fake([
            FakeRevixonId::ISSUER.'/.well-known/openid-configuration' => Http::response($this->idp->discovery()),
            FakeRevixonId::ISSUER.'/jwks' => Http::response($this->idp->jwks()),
        ]);
    }

    public function test_valid_logout_token_is_accepted_and_recorded(): void
    {
        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $this->idp->logoutToken()])
            ->assertOk()->assertHeader('Cache-Control', 'no-store, private');
        $this->assertNotNull($this->app->make(EndsRevixonSessions::class)->revokedAt('actor_01HX'));
    }

    public function test_route_needs_no_csrf_token_or_session(): void
    {
        // A POST without any session or CSRF token (as Revixon ID sends it) must reach the controller.
        $this->call('POST', '/auth/revixon/backchannel-logout', ['logout_token' => $this->idp->logoutToken()])->assertOk();
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function badTokens(): iterable
    {
        yield 'wrong audience' => [['aud' => 'other-client']];
        yield 'wrong issuer' => [['iss' => 'https://evil.example/id']];
        yield 'has a nonce' => [['nonce' => 'n']];
        yield 'no event' => [['events' => ['something-else' => new \stdClass]]];
        yield 'no sub or sid' => [['sub' => null]];
        yield 'no jti' => [['jti' => null]];
        yield 'too old' => [['iat' => time() - 3600, 'exp' => time() + 60]];
        yield 'from the future' => [['iat' => time() + 3600, 'exp' => time() + 4000]];
    }

    #[DataProvider('badTokens')]
    public function test_bad_logout_tokens_are_refused(array $overrides): void
    {
        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $this->idp->logoutToken($overrides)])->assertStatus(400);
        $this->assertNull($this->app->make(EndsRevixonSessions::class)->revokedAt('actor_01HX'));
    }

    public function test_replayed_logout_token_is_refused(): void
    {
        $token = $this->idp->logoutToken();
        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $token])->assertOk();
        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $token])->assertStatus(400);
    }

    public function test_missing_token_is_refused(): void
    {
        $this->post('/auth/revixon/backchannel-logout', [])->assertStatus(400);
    }

    public function test_session_started_before_the_logout_is_ended(): void
    {
        Auth::login(new GenericUser(['id' => 'actor_01HX', 'password' => '', 'remember_token' => null]));
        $this->withSession([RevixonIdController::SESSION_KEY => ['sub' => 'actor_01HX', 'signed_in_at' => time() - 30]]);
        $this->get('/dashboard')->assertOk()->assertSee('in');

        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $this->idp->logoutToken()])->assertOk();

        $this->get('/dashboard')->assertRedirect('/')->assertSessionHas('revixon_id_error', 'signed_out');
        $this->assertFalse(Auth::check());
    }

    public function test_session_started_after_the_logout_survives(): void
    {
        $this->app->make(EndsRevixonSessions::class)->endSessionsFor('actor_01HX', time() - 60);
        Auth::login(new GenericUser(['id' => 'actor_01HX', 'password' => '', 'remember_token' => null]));
        $this->withSession([RevixonIdController::SESSION_KEY => ['sub' => 'actor_01HX', 'signed_in_at' => time()]]);
        $this->get('/dashboard')->assertOk()->assertSee('in');
    }

    public function test_other_people_are_not_affected(): void
    {
        $this->post('/auth/revixon/backchannel-logout', ['logout_token' => $this->idp->logoutToken(['sub' => 'someone_else'])])->assertOk();
        Auth::login(new GenericUser(['id' => 'actor_01HX', 'password' => '', 'remember_token' => null]));
        $this->withSession([RevixonIdController::SESSION_KEY => ['sub' => 'actor_01HX', 'signed_in_at' => time() - 30]]);
        $this->get('/dashboard')->assertOk()->assertSee('in');
    }
}
