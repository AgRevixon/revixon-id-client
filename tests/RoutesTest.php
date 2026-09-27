<?php

declare(strict_types=1);

namespace Revixon\IdClient\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Laravel\Socialite\Contracts\Factory as SocialiteFactory;
use Laravel\Socialite\SocialiteServiceProvider;
use Orchestra\Testbench\TestCase;
use Revixon\IdClient\Contracts\ResolvesRevixonUsers;
use Revixon\IdClient\Discovery;
use Revixon\IdClient\Http\RevixonIdController;
use Revixon\IdClient\IdTokenVerifier;
use Revixon\IdClient\RevixonId;
use Revixon\IdClient\RevixonIdServiceProvider;
use Revixon\IdClient\RevixonProvider;
use Revixon\IdClient\RevixonUser;

final class RoutesTest extends TestCase
{
    private FakeRevixonId $idp;

    /** @var array<string, mixed> claim overrides for the next token */
    private array $claims = [];

    public ?RevixonUser $resolvedPerson = null;

    public bool $refuse = false;

    protected function getPackageProviders($app): array
    {
        return [SocialiteServiceProvider::class, RevixonIdServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('revixon-id.client_id', FakeRevixonId::CLIENT);
        $app['config']->set('revixon-id.redirect', 'http://localhost/auth/revixon/callback');
        $app['config']->set('revixon-id.routes.home', '/dashboard');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
    }

    protected function defineRoutes($router): void
    {
        Route::middleware('web')->group(function (): void {
            RevixonId::routes();
            Route::get('/dashboard', fn () => 'dashboard');
            Route::get('/payments', fn () => 'payments')->middleware('revixon.step-up');
            Route::get('/payments-strict', fn () => 'strict')->middleware('revixon.step-up:60');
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

        $test = $this;
        $this->app->instance(ResolvesRevixonUsers::class, new class($test) implements ResolvesRevixonUsers
        {
            public function __construct(private readonly RoutesTest $test) {}

            public function resolve(RevixonUser $person): ?Authenticatable
            {
                $this->test->resolvedPerson = $person;

                return $this->test->refuse ? null : new GenericUser(['id' => $person->getId(), 'name' => $person->getName(), 'password' => '', 'remember_token' => null]);
            }
        });

        // The token endpoint answers with a freshly signed ID token for the nonce in the session.
        $this->app->make(SocialiteFactory::class)->extend('revixon', function ($app) use ($test) {
            $provider = new RevixonProvider($app['request'], $app->make(Discovery::class), $app->make(IdTokenVerifier::class), (array) $app['config']->get('revixon-id'));
            $nonce = (string) $app['session.store']->get(RevixonProvider::NONCE_SESSION_KEY, '');
            $body = json_encode(['access_token' => 'at', 'id_token' => $test->idp()->idToken($nonce, $test->claims())]);
            $provider->setHttpClient(new Client(['handler' => HandlerStack::create(new MockHandler([new Response(200, [], $body)]))]));

            return $provider;
        });
    }

    public function idp(): FakeRevixonId
    {
        return $this->idp;
    }

    /** @return array<string, mixed> */
    public function claims(): array
    {
        return $this->claims;
    }

    /** Runs /auth/revixon then /auth/revixon/callback like a browser would. */
    private function signIn(array $claims = [], string $start = '/auth/revixon'): \Illuminate\Testing\TestResponse
    {
        $this->claims = $claims;
        $location = (string) $this->get($start)->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $q);
        $this->app->make(SocialiteFactory::class)->forgetDrivers();

        return $this->get('/auth/revixon/callback?code=c&state='.urlencode($q['state']));
    }

    public function test_routes_are_registered_with_names(): void
    {
        $this->assertTrue(Route::has('revixon-id.redirect'));
        $this->assertTrue(Route::has('revixon-id.callback'));
        $this->assertTrue(Route::has('revixon-id.logout'));
    }

    public function test_full_sign_in_logs_the_product_user_in(): void
    {
        $response = $this->signIn(['revixon_role' => 'PRESIDENCY', 'amr' => ['pwd', 'otp'], 'org_role' => 'OWNER']);
        $response->assertRedirect('/dashboard');
        $this->assertTrue(Auth::check());
        $this->assertSame('actor_01HX', Auth::id());
        $this->assertTrue($this->resolvedPerson->isMasterAdmin());
        $session = session(RevixonIdController::SESSION_KEY);
        $this->assertTrue($session['master_admin']);
        $this->assertTrue($session['second_factor']);
        $this->assertNotEmpty($session['id_token']);
    }

    public function test_product_can_refuse_a_person(): void
    {
        $this->refuse = true;
        $response = $this->signIn();
        $response->assertRedirect('/');
        $response->assertSessionHas('revixon_id_error', 'not_allowed');
        $this->assertFalse(Auth::check());
    }

    public function test_forged_state_is_refused(): void
    {
        $this->get('/auth/revixon');
        $this->get('/auth/revixon/callback?code=c&state=forged')->assertRedirect('/')->assertSessionHas('revixon_id_error', 'expired');
        $this->assertFalse(Auth::check());
    }

    public function test_step_up_route_sends_people_without_a_second_factor_through_revixon(): void
    {
        $this->signIn(['amr' => ['pwd']]);
        $response = $this->get('/payments');
        $response->assertRedirect(route('revixon-id.redirect', ['step_up' => 1]));
        $this->assertSame(url('/payments'), session('url.intended'));

        $location = (string) $this->get(route('revixon-id.redirect', ['step_up' => 1]))->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $q);
        $this->assertSame('mfa', $q['acr_values']);
        $this->assertSame('300', $q['max_age']);
    }

    public function test_step_up_passes_with_a_fresh_second_factor_and_returns_to_the_page(): void
    {
        $this->get('/payments'); // stores the intended URL
        $response = $this->signIn(['amr' => ['pwd', 'otp']], '/auth/revixon?step_up=1');
        $response->assertRedirect(url('/payments'));
        $this->get('/payments')->assertOk()->assertSee('payments');
    }

    public function test_stale_second_factor_needs_a_new_step_up(): void
    {
        $this->signIn(['amr' => ['pwd', 'otp'], 'auth_time' => time() - 120]);
        $this->get('/payments')->assertOk();                       // 300 s window
        $this->get('/payments-strict')->assertRedirect();         // 60 s window
        $this->getJson('/payments-strict')->assertStatus(401)->assertJson(['error' => 'step_up_required']);
    }

    public function test_logout_ends_the_revixon_session(): void
    {
        $this->signIn();
        $hint = session(RevixonIdController::SESSION_KEY)['id_token'];
        $response = $this->post('/auth/revixon/logout');
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(FakeRevixonId::ISSUER.'/logout?', $location);
        $this->assertStringContainsString('id_token_hint='.$hint, $location);
        $this->assertFalse(Auth::check());
    }
}
