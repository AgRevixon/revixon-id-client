<?php

declare(strict_types=1);

namespace Revixon\IdClient\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\SocialiteServiceProvider;
use Laravel\Socialite\Two\InvalidStateException;
use Orchestra\Testbench\TestCase;
use Revixon\IdClient\RevixonIdException;
use Revixon\IdClient\RevixonIdServiceProvider;
use Revixon\IdClient\RevixonProvider;
use Revixon\IdClient\RevixonUser;

final class RevixonIdTest extends TestCase
{
    private FakeRevixonId $idp;

    /** @var list<array{request: \Psr\Http\Message\RequestInterface}> */
    private array $history = [];

    protected function getPackageProviders($app): array
    {
        return [SocialiteServiceProvider::class, RevixonIdServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('revixon-id.client_id', FakeRevixonId::CLIENT);
        $app['config']->set('revixon-id.redirect', 'https://admin.goservice.dk/auth/revixon/callback');
        $app['config']->set('cache.default', 'array');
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

    /** Starts a sign-in and returns [provider, query params of the authorization URL]. */
    private function begin(): array
    {
        $request = Request::create('/auth/revixon', 'GET');
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
        /** @var RevixonProvider $provider */
        $provider = Socialite::driver('revixon');
        $url = $provider->redirect()->getTargetUrl();
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return [$url, $query];
    }

    /** Completes the callback with a token endpoint that returns $tokenBody. */
    private function finish(array $query, array $tokenBody, ?string $state = null): RevixonUser
    {
        $request = Request::create('/auth/revixon/callback', 'GET', ['code' => 'the-code', 'state' => $state ?? $query['state']]);
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
        $this->app['Laravel\Socialite\Contracts\Factory']->forgetDrivers();
        /** @var RevixonProvider $provider */
        $provider = Socialite::driver('revixon');
        $stack = HandlerStack::create(new MockHandler([new Response(200, ['Content-Type' => 'application/json'], json_encode($tokenBody))]));
        $stack->push(Middleware::history($this->history));
        $provider->setHttpClient(new Client(['handler' => $stack]));

        return $provider->user();
    }

    public function test_authorization_request_uses_pkce_state_and_nonce_without_secret(): void
    {
        [$url, $q] = $this->begin();
        $this->assertStringStartsWith(FakeRevixonId::ISSUER.'/authorize?', $url);
        $this->assertSame(FakeRevixonId::CLIENT, $q['client_id']);
        $this->assertSame('code', $q['response_type']);
        $this->assertSame('openid profile email', $q['scope']);
        $this->assertSame('S256', $q['code_challenge_method']);
        $this->assertNotEmpty($q['code_challenge']);
        $this->assertNotEmpty($q['state']);
        $this->assertSame($this->app['session.store']->get(RevixonProvider::NONCE_SESSION_KEY), $q['nonce']);
        $this->assertArrayNotHasKey('client_secret', $q);
    }

    public function test_callback_verifies_the_id_token_and_returns_claims(): void
    {
        [, $q] = $this->begin();
        $user = $this->finish($q, ['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 600, 'id_token' => $this->idp->idToken($q['nonce'])]);

        $this->assertSame('actor_01HX', $user->getId());
        $this->assertSame('ada@example.com', $user->getEmail());
        $this->assertSame('org_revixon', $user->organization());
        $this->assertSame('revixon', $user->organizationSlug());
        $this->assertSame('MEMBER', $user->organizationRole());
        $this->assertSame('INTERNAL', $user->entitlement());
        $this->assertFalse($user->isMasterAdmin());
        $this->assertFalse($user->isOrganizationAdmin());
        $this->assertTrue($user->authenticatedWithin(60));

        $sent = [];
        parse_str((string) $this->history[0]['request']->getBody(), $sent);
        $this->assertSame('authorization_code', $sent['grant_type']);
        $this->assertSame('the-code', $sent['code']);
        $this->assertNotEmpty($sent['code_verifier']);
        $this->assertArrayNotHasKey('client_secret', $sent);
        $this->assertNull($this->app['session.store']->get(RevixonProvider::NONCE_SESSION_KEY), 'nonce is single-use');
    }

    public function test_rs256_tokens_are_accepted_too(): void
    {
        [, $q] = $this->begin();
        $user = $this->finish($q, ['access_token' => 'at', 'id_token' => $this->idp->idToken($q['nonce'], [], 'RS256')]);
        $this->assertSame('actor_01HX', $user->getId());
    }

    public function test_master_admin_requires_portfolio_role_and_second_factor(): void
    {
        [, $q] = $this->begin();
        $user = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], ['revixon_role' => 'PRESIDENCY', 'amr' => ['pwd', 'otp'], 'org_role' => 'OWNER'])]);
        $this->assertTrue($user->isMasterAdmin());
        $this->assertTrue($user->isOrganizationAdmin());

        [, $q] = $this->begin();
        $noOtp = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], ['revixon_role' => 'PRESIDENCY', 'amr' => ['pwd']])]);
        $this->assertFalse($noOtp->isMasterAdmin(), 'a portfolio role without a second factor is not master');
    }

    /** Live Revixon ID sends revixon_role as a list (Control Tower id.php); v0.3.0 crashed on it (ReviTel 2026-10-31). */
    public function test_portfolio_roles_arrive_as_a_list_and_org_name_is_exposed(): void
    {
        [, $q] = $this->begin();
        $user = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], ['revixon_role' => ['PORTFOLIO_VIEWER', 'PRESIDENCY'], 'amr' => ['pwd', 'swk'], 'org' => 'org_1', 'org_name' => 'Mentola ApS', 'org_role' => 'OWNER'])]);
        $this->assertSame(['PORTFOLIO_VIEWER', 'PRESIDENCY'], $user->revixonRoles());
        $this->assertSame('PRESIDENCY', $user->revixonRole());
        $this->assertTrue($user->isMasterAdmin());
        $this->assertSame('Mentola ApS', $user->organizationName());

        [, $q] = $this->begin();
        $viewer = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], ['revixon_role' => ['PORTFOLIO_VIEWER'], 'amr' => ['pwd', 'otp']])]);
        $this->assertFalse($viewer->isMasterAdmin(), 'a non-master portfolio role is not master, list or not');
        $this->assertSame('PORTFOLIO_VIEWER', $viewer->revixonRole());

        [, $q] = $this->begin();
        $none = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], ['revixon_role' => []])]);
        $this->assertSame([], $none->revixonRoles());
        $this->assertNull($none->revixonRole());
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function badTokens(): iterable
    {
        yield 'wrong audience' => [['aud' => 'another-product'], 'wrong audience'];
        yield 'wrong issuer' => [['iss' => 'https://evil.example/id'], 'wrong issuer'];
        yield 'expired' => [['exp' => time() - 3600, 'iat' => time() - 4000], 'invalid token'];
        yield 'wrong nonce' => [['nonce' => 'replayed'], 'nonce mismatch'];
        yield 'multiple audiences without azp' => [['aud' => [FakeRevixonId::CLIENT, 'other']], 'wrong authorized party'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('badTokens')]
    public function test_bad_tokens_are_refused(array $overrides, string $message): void
    {
        [, $q] = $this->begin();
        $token = $this->idp->idToken($q['nonce'], $overrides);
        $this->expectException(RevixonIdException::class);
        $this->expectExceptionMessage($message);
        $this->finish($q, ['id_token' => $token]);
    }

    public function test_token_signed_by_an_unknown_key_is_refused(): void
    {
        [, $q] = $this->begin();
        $stranger = new FakeRevixonId;
        $this->expectException(RevixonIdException::class);
        $this->finish($q, ['id_token' => $stranger->idToken($q['nonce'])]);
    }

    public function test_key_rotation_refetches_the_key_set_once(): void
    {
        Http::swap(new HttpFactory);
        http::fake([
            FakeRevixonId::ISSUER.'/.well-known/openid-configuration' => Http::response($this->idp->discovery()),
            FakeRevixonId::ISSUER.'/jwks' => Http::sequence()->push($this->idp->jwks(false))->push($this->idp->jwks(true)),
        ]);
        [, $q] = $this->begin();
        $user = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'], [], 'RS256')]);
        $this->assertSame('actor_01HX', $user->getId());
        $jwksCalls = collect(Http::recorded())->filter(fn ($pair) => str_ends_with($pair[0]->url(), '/jwks'))->count();
        $this->assertSame(2, $jwksCalls, 'an unknown key id triggers exactly one refetch');
    }

    public function test_state_mismatch_is_refused(): void
    {
        [, $q] = $this->begin();
        $this->expectException(InvalidStateException::class);
        $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'])], 'forged-state');
    }

    public function test_provider_error_is_reported(): void
    {
        [, $q] = $this->begin();
        $request = Request::create('/auth/revixon/callback', 'GET', ['error' => 'access_denied', 'state' => $q['state']]);
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
        $this->app['Laravel\Socialite\Contracts\Factory']->forgetDrivers();
        $this->expectException(RevixonIdException::class);
        $this->expectExceptionMessage('access_denied');
        Socialite::driver('revixon')->user();
    }

    public function test_step_up_adds_acr_values_and_max_age(): void
    {
        $request = Request::create('/auth/revixon', 'GET');
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
        $url = Socialite::driver('revixon')->stepUp()->redirect()->getTargetUrl();
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        $this->assertSame('mfa', $q['acr_values']);
        $this->assertSame('300', $q['max_age']);
    }

    public function test_logout_url_uses_end_session_endpoint(): void
    {
        [, $q] = $this->begin();
        $user = $this->finish($q, ['id_token' => $this->idp->idToken($q['nonce'])]);
        $url = Socialite::driver('revixon')->logoutUrl($user->idToken, 'https://admin.goservice.dk/');
        $this->assertStringStartsWith(FakeRevixonId::ISSUER.'/logout?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $lq);
        $this->assertSame($user->idToken, $lq['id_token_hint']);
        $this->assertSame('https://admin.goservice.dk/', $lq['post_logout_redirect_uri']);
    }

    public function test_callback_from_another_issuer_is_refused(): void
    {
        [, $q] = $this->begin();
        $request = Request::create('/auth/revixon/callback', 'GET', ['code' => 'c', 'state' => $q['state'], 'iss' => 'https://evil.example/id']);
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
        $this->app['Laravel\Socialite\Contracts\Factory']->forgetDrivers();
        $this->expectException(RevixonIdException::class);
        $this->expectExceptionMessage('different issuer');
        Socialite::driver('revixon')->user();
    }

    public function test_discovery_with_a_foreign_issuer_is_refused(): void
    {
        Http::swap(new HttpFactory);
        http::fake([FakeRevixonId::ISSUER.'/.well-known/openid-configuration' => Http::response(array_merge($this->idp->discovery(), ['issuer' => 'https://evil.example']))]);
        $this->expectException(RevixonIdException::class);
        $this->expectExceptionMessage('issuer mismatch');
        $this->begin();
    }

    public function test_missing_configuration_is_explicit(): void
    {
        $this->app['config']->set('revixon-id.client_id', null);
        $this->app['Laravel\Socialite\Contracts\Factory']->forgetDrivers();
        $this->expectException(RevixonIdException::class);
        Socialite::driver('revixon');
    }
}
