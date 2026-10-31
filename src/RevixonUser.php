<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Laravel\Socialite\Two\User;

/**
 * A person signed in with Revixon ID. The stable key is id() (the Revixon Actor id);
 * never link accounts on e-mail. Authorization helpers follow the shared rule:
 * a portfolio role with a second factor = product administrator (master login);
 * OWNER/ADMIN of the organization = administrator inside that organization.
 */
final class RevixonUser extends User
{
    /** @var array<string, mixed> */
    public array $claims = [];

    /** The raw ID token, kept for RP-initiated logout (id_token_hint). Store it in the session only. */
    public ?string $idToken = null;

    /** @var list<string> */
    private array $masterRoles = [];

    /** @var list<string> */
    private array $secondFactorAmr = [];

    /** @var list<string> */
    private array $orgAdminRoles = [];

    /**
     * @param  array<string, mixed>  $claims
     * @param  array<string, mixed>  $config
     */
    public static function fromClaims(array $claims, array $config): self
    {
        $user = new self;
        $user->claims = $claims;
        $user->masterRoles = array_values((array) ($config['master_roles'] ?? []));
        $user->secondFactorAmr = array_values((array) ($config['second_factor_amr'] ?? []));
        $user->orgAdminRoles = array_values((array) ($config['org_admin_roles'] ?? []));
        $user->setRaw($claims)->map([
            'id' => (string) $claims['sub'],
            'name' => $claims['name'] ?? null,
            'email' => $claims['email'] ?? null,
            'nickname' => $claims['preferred_username'] ?? null,
            'avatar' => $claims['picture'] ?? null,
        ]);

        return $user;
    }

    public function organization(): ?string
    {
        return isset($this->claims['org']) ? (string) $this->claims['org'] : null;
    }

    public function organizationSlug(): ?string
    {
        return isset($this->claims['org_slug']) ? (string) $this->claims['org_slug'] : null;
    }

    public function organizationRole(): ?string
    {
        return isset($this->claims['org_role']) ? (string) $this->claims['org_role'] : null;
    }

    public function entitlement(): ?string
    {
        return isset($this->claims['entitlement']) ? (string) $this->claims['entitlement'] : null;
    }

    /**
     * Every portfolio role the person holds. Revixon ID sends `revixon_role` as a LIST (Control Tower id.php:
     * `array_values($roles)`); a single string is accepted too. v0.3.0 cast the list to a string and every sign-in
     * of a person with a portfolio role failed with "Array to string conversion" (ReviTel, 2026-10-31).
     *
     * @return list<string>
     */
    public function revixonRoles(): array
    {
        $raw = $this->claims['revixon_role'] ?? [];

        return array_values(array_filter(array_map('strval', is_array($raw) ? $raw : [$raw]), fn (string $r) => $r !== ''));
    }

    /** The person's master role when they hold one, else their first portfolio role, else null. */
    public function revixonRole(): ?string
    {
        $roles = $this->revixonRoles();
        foreach ($roles as $r) {
            if (in_array($r, $this->masterRoles, true)) {
                return $r;
            }
        }

        return $roles[0] ?? null;
    }

    /** The display name of the organization the person signed in for (claim `org_name`). */
    public function organizationName(): ?string
    {
        return isset($this->claims['org_name']) && ! is_array($this->claims['org_name']) ? (string) $this->claims['org_name'] : null;
    }

    /** @return list<string> */
    public function authenticationMethods(): array
    {
        return array_values(array_map('strval', (array) ($this->claims['amr'] ?? [])));
    }

    public function authenticatedAt(): ?int
    {
        return isset($this->claims['auth_time']) ? (int) $this->claims['auth_time'] : null;
    }

    public function hasSecondFactor(): bool
    {
        return array_intersect($this->authenticationMethods(), $this->secondFactorAmr) !== [];
    }

    /** Revixon administrator in this product: a portfolio role AND a second factor. */
    public function isMasterAdmin(): bool
    {
        return array_intersect($this->revixonRoles(), $this->masterRoles) !== []
            && $this->hasSecondFactor();
    }

    /** Administrator inside the organization the person signed in for. */
    public function isOrganizationAdmin(): bool
    {
        return in_array($this->organizationRole(), $this->orgAdminRoles, true);
    }

    /** True when the authentication happened within the last $seconds (step-up checks). */
    public function authenticatedWithin(int $seconds): bool
    {
        $at = $this->authenticatedAt();

        return $at !== null && (time() - $at) <= $seconds;
    }
}
