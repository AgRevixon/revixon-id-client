<?php

declare(strict_types=1);

namespace Revixon\IdClient\Tests;

use Orchestra\Testbench\TestCase;
use Revixon\IdClient\ActionTokenVerifier;

final class ActionTokenVerifierTest extends TestCase
{
    public function test_verifier_class_is_available(): void
    {
        $this->assertTrue(class_exists(ActionTokenVerifier::class));
    }
}
