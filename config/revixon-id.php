<?php

return [
    // The Revixon ID issuer. Discovery is read from {issuer}/.well-known/openid-configuration.
    'issuer' => env('REVIXON_ID_ISSUER', 'https://www.revixon.com/control/api/id'),

    // Public client: an id and exact redirect URI registered in Revixon Control Tower.
    // There is no client secret (PKCE S256 protects the code exchange).
    'client_id' => env('REVIXON_ID_CLIENT_ID'),
    'redirect' => env('REVIXON_ID_REDIRECT_URI'),

    'scopes' => ['openid', 'profile', 'email'],

    // Portfolio roles that make a person administrator of this product ("master login").
    // Honoured only when the token also shows a second factor (see second_factor_amr).
    'master_roles' => ['PRESIDENCY', 'PORTFOLIO_EXECUTIVE', 'PORTFOLIO_ADMIN'],
    'second_factor_amr' => ['otp', 'hwk', 'swk', 'mfa'],

    // Organization roles that administer the product inside their own organization.
    'org_admin_roles' => ['OWNER', 'ADMIN'],

    // Clock skew allowed when checking exp/iat/nbf, in seconds.
    'leeway' => 60,

    // How long discovery and JWKS documents are cached, in seconds.
    'cache_ttl' => 3600,

    // Ready-made routes (RevixonId::routes()) and the step-up middleware.
    'routes' => [
        'prefix' => 'auth/revixon',
        'guard' => null,               // auth guard to log into; null = default guard
        'home' => '/',                 // after sign-in when there is no intended URL
        'failure_redirect' => '/',     // after a refused sign-in (flash key revixon_id_error)
        'after_logout' => '/',         // must be a registered post_logout_redirect_uri
        'step_up_max_age' => 300,      // seconds a second-factor sign-in counts as fresh
    ],

    // Back-channel logout: Revixon ID POSTs a logout_token to {prefix}/backchannel-logout.
    'backchannel' => [
        'enforce' => true,             // add revixon.session (EnforceRevixonLogout) to the web group
        'max_token_age' => 300,        // seconds a logout token's iat may be old
        'remember_seconds' => 86400,   // keep revocations at least as long as the longest session
    ],
];
