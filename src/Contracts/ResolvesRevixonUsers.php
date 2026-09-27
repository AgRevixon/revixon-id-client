<?php

declare(strict_types=1);

namespace Revixon\IdClient\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Revixon\IdClient\RevixonUser;

/**
 * The one piece each product writes: turn a verified Revixon person into the
 * product's own user (create or update by $person->getId(), never by e-mail),
 * applying the product's own roles. Return null to refuse the person.
 */
interface ResolvesRevixonUsers
{
    public function resolve(RevixonUser $person): ?Authenticatable;
}
