<?php

namespace App\Console\Commands;

use App\Models\User;
use App\Services\Node\NodeState;
use BaconQrCode\Common\ErrorCorrectionLevel;
use BaconQrCode\Encoder\Encoder;
use BaconQrCode\Renderer\PlainTextRenderer;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Laravel\Fortify\Fortify;
use Laravel\Fortify\RecoveryCode;

/**
 * Two-factor for the standby sign-in. It is set up in a terminal because the
 * account lives in this machine's standby database, which the settings pages
 * never open, and because it works whichever role the node has.
 */
class NodeTwoFactor extends Command
{
    protected $signature = 'node:two-factor
        {--disable : Turn two-factor off again}';

    protected $description = 'Add two-factor to this machine\'s standby sign-in';

    public function handle(NodeState $state, TwoFactorAuthenticationProvider $provider): int
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->error('Run this as the web user, not root.');

            return self::FAILURE;
        }

        $operator = $state->isStandalone() || ! is_file((string) config('database.connections.standby.database'))
            ? null
            : User::on('standby')->where('email', $state->get('operator_email'))->first();

        if (! $operator) {
            $this->error('This machine has no standby sign-in yet. Set up High Availability first.');

            return self::FAILURE;
        }

        if ($this->option('disable')) {
            $operator->forceFill(['two_factor_secret' => null, 'two_factor_recovery_codes' => null, 'two_factor_confirmed_at' => null])->save();
            $this->info('Two-factor is off for this machine\'s standby sign-in.');

            return self::SUCCESS;
        }

        if ($operator->hasEnabledTwoFactorAuthentication()
            && ! $this->confirm('Two-factor is already on. Replace it with a new code? The old one stops working.')) {
            return self::SUCCESS;
        }

        $secret = $provider->generateSecretKey();
        $url = $provider->qrCodeUrl('WireTier standby', (string) $state->get('name', gethostname()), $secret);

        $this->line('Scan this with your authenticator app:');
        $this->line((new PlainTextRenderer(2))->render(Encoder::encode($url, ErrorCorrectionLevel::L())));
        $this->line('Or enter this key by hand: '.$secret);
        $this->newLine();

        // Nothing is saved until a code proves the app is set up, so giving
        // up here never locks anyone out.
        for ($attempt = 0; $attempt < 3; $attempt++) {
            $code = preg_replace('/\s+/', '', (string) $this->ask('Enter the 6-digit code it shows'));

            if ($code !== '' && $provider->verify($secret, $code)) {
                $recovery = Collection::times(8, fn () => RecoveryCode::generate())->all();

                $operator->forceFill([
                    'two_factor_secret' => Fortify::currentEncrypter()->encrypt($secret),
                    'two_factor_recovery_codes' => Fortify::currentEncrypter()->encrypt(json_encode($recovery)),
                    'two_factor_confirmed_at' => now(),
                ])->save();

                $this->info('Two-factor is on for this machine\'s standby sign-in.');
                $this->newLine();
                $this->line('Recovery codes, each usable once if you lose the app:');
                collect($recovery)->each(fn ($line) => $this->line('  '.$line));
                $this->warn('Store these with the standby password. They are not shown again.');

                return self::SUCCESS;
            }

            $this->error('That code is not right. Check that this machine\'s clock and your phone\'s agree.');
        }

        $this->error('Nothing was changed.');

        return self::FAILURE;
    }
}
