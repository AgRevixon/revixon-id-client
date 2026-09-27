<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use GuzzleHttp\RequestOptions;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\InvalidStateException;
use Laravel\Socialite\Two\ProviderInterface;

/**
 * Socialite driver "revixon": OpenID Connect Authorization Code flow with PKCE (S256),
 * state and nonce, as a public client (no client secret, Revixon ID contract V0).
 * The signed-in person comes from the verified ID token, not from an unverified
 * userinfo response.
 */
final class RevixonProvider extends AbstractProvider implements ProviderInterface
{
    public const NONCE_SESSION_KEY = 'revixon_id_nonce';

    protected $usesPKCE = true;

    protected $scopeSeparator = ' ';

    /** @param array<string, mixed> $config */
    public function __construct(
        Request $request,
        private readonly Discovery $discovery,
        private readonly IdTokenVerifier $verifier,
        private readonly array $config,
    ) {
        parent::__construct($request, (string) $config['client_id'], '', (string) $config['redirect']);
        $this->scopes = (array) ($config['scopes'] ?? ['openid', 'profile', 'email']);
    }

    protected function getAuthUrl($state): string
    {
        return $this->buildAuthUrlFromBase($this->discovery->endpoint('authorization_endpoint'), $state);
    }

    protected function getCodeFields($state = null): array
    {
        $nonce = Str::random(40);
        $this->request->session()->put(self::NONCE_SESSION_KEY, $nonce);

        return array_merge(parent::getCodeFields($state), ['nonce' => $nonce]);
    }

    /**
     * Step-up for sensitive actions: ask Revixon ID for a second factor and/or a
     * fresh authentication. Check the result with RevixonUser::hasSecondFactor()
     * and ::authenticatedWithin().
     */
    public function stepUp(bool $requireSecondFactor = true, ?int $maxAgeSeconds = 300): self
    {
        $params = [];
        if ($requireSecondFactor) {
            $params['acr_values'] = 'mfa';
        }
        if ($maxAgeSeconds !== null) {
            $params['max_age'] = (string) $maxAgeSeconds;
        }

        return $this->with($params);
    }

    /** URL that ends the Revixon session too (RP-initiated logout). */
    public function logoutUrl(string $idTokenHint, ?string $postLogoutRedirectUri = null): string
    {
        $query = array_filter([
            'id_token_hint' => $idTokenHint,
            'client_id' => $this->clientId,
            'post_logout_redirect_uri' => $postLogoutRedirectUri,
        ]);

        return $this->discovery->endpoint('end_session_endpoint').'?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    protected function getTokenUrl(): string
    {
        return $this->discovery->endpoint('token_endpoint');
    }

    protected function getTokenFields($code): array
    {
        $fields = parent::getTokenFields($code);
        unset($fields['client_secret']);
        $fields['grant_type'] = 'authorization_code';

        return $fields;
    }

    public function getAccessTokenResponse($code): array
    {
        $response = $this->getHttpClient()->post($this->getTokenUrl(), [
            RequestOptions::HEADERS => ['Accept' => 'application/json'],
            RequestOptions::FORM_PARAMS => $this->getTokenFields($code),
        ]);

        return json_decode((string) $response->getBody(), true) ?? [];
    }

    public function user(): RevixonUser
    {
        if ($this->user instanceof RevixonUser) {
            return $this->user;
        }
        if ($this->hasInvalidState()) {
            throw new InvalidStateException;
        }
        if ($error = $this->request->input('error')) {
            throw new RevixonIdException('sign-in refused by Revixon ID: '.Str::limit((string) $error, 80));
        }
        // RFC 9207: Revixon ID names itself in the callback; a different issuer means mix-up.
        if ($this->request->has('iss') && rtrim((string) $this->request->input('iss'), '/') !== $this->discovery->issuer()) {
            throw new RevixonIdException('callback from a different issuer');
        }

        $response = $this->getAccessTokenResponse($this->getCode());
        $idToken = Arr::get($response, 'id_token');
        if (! is_string($idToken) || $idToken === '') {
            throw new RevixonIdException('no id_token in token response');
        }

        $nonce = $this->request->session()->pull(self::NONCE_SESSION_KEY);
        $claims = $this->verifier->verify($idToken, is_string($nonce) ? $nonce : null);

        $user = RevixonUser::fromClaims($claims, $this->config);
        $user->idToken = $idToken;
        $user->setToken((string) Arr::get($response, 'access_token', ''))
            ->setExpiresIn(Arr::get($response, 'expires_in'))
            ->setApprovedScopes(explode($this->scopeSeparator, (string) Arr::get($response, 'scope', implode(' ', $this->scopes))));

        return $this->user = $user;
    }

    protected function getUserByToken($token): array
    {
        $response = $this->getHttpClient()->get($this->discovery->endpoint('userinfo_endpoint'), [
            RequestOptions::HEADERS => ['Accept' => 'application/json', 'Authorization' => 'Bearer '.$token],
        ]);

        return json_decode((string) $response->getBody(), true) ?? [];
    }

    protected function mapUserToObject(array $user): RevixonUser
    {
        return RevixonUser::fromClaims($user, $this->config);
    }
}
