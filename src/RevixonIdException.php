<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use RuntimeException;

/** Any refusal while signing someone in with Revixon ID. The message is safe to log, never to show verbatim. */
final class RevixonIdException extends RuntimeException
{
}
