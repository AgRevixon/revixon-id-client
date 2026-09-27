<?php

declare(strict_types=1);

namespace Revixon\IdClient;

use Illuminate\Support\ServiceProvider;
use Laravel\Socialite\Contracts\Factory as SocialiteFactory;
use Laravel\Socialite\SocialiteManager;

final class RevixonIdServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/revixon-id.php', 'revixon-id');

        $this->app->singleton(Discovery::class, fn ($app) => new Discovery(
            (string) $app['config']->get('revixon-id.issuer'),
            (int) $app['config']->get('revixon-id.cache_ttl', 3600),
        ));
        $this->app->singleton(IdTokenVerifier::class, fn ($app) => new IdTokenVerifier(
            $app->make(Discovery::class),
            (string) $app['config']->get('revixon-id.client_id'),
            (int) $app['config']->get('revixon-id.leeway', 60),
        ));
    }

    public function boot(): void
    {
        $this->publishes([__DIR__.'/../config/revixon-id.php' => config_path('revixon-id.php')], 'revixon-id-config');

        $this->app['router']->aliasMiddleware('revixon.step-up', Http\RequireRecentSecondFactor::class);

        $this->callAfterResolving(SocialiteFactory::class, function (SocialiteManager $socialite): void {
            $socialite->extend('revixon', function ($app) {
                $config = (array) $app['config']->get('revixon-id');
                if (empty($config['client_id']) || empty($config['redirect'])) {
                    throw new RevixonIdException('REVIXON_ID_CLIENT_ID and REVIXON_ID_REDIRECT_URI must be set');
                }

                return new RevixonProvider($app['request'], $app->make(Discovery::class), $app->make(IdTokenVerifier::class), $config);
            });
        });
    }
}
