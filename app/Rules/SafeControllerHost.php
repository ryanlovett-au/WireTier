<?php

namespace App\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * The API token goes to the controller with every request, so over the
 * internet it must be encrypted. ZeroTier's own API speaks plain HTTP only,
 * which is fine on the same machine or a private network.
 */
class SafeControllerHost implements ValidationRule
{
    /** Name endings that only ever resolve inside a private network. */
    private const PRIVATE_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home.arpa', '.test'];

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $url = parse_url((string) $value);

        if (strtolower($url['scheme'] ?? '') === 'https' || $this->isPrivate(strtolower(trim($url['host'] ?? '', '[]')))) {
            return;
        }

        $fail('Use https for a controller reached over the internet, so its API token is not sent unencrypted. Plain http is only allowed for this machine or a private network address.');
    }

    protected function isPrivate(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            // 100.64.0.0/10 is shared address space, used by overlay networks.
            return ! filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
                || (str_contains($host, '.') && (ip2long($host) & 0xFFC00000) === ip2long('100.64.0.0'));
        }

        // A name without a dot can't be a public one.
        return ($host !== '' && ! str_contains($host, '.'))
            || collect(self::PRIVATE_SUFFIXES)->contains(fn ($suffix) => str_ends_with($host, $suffix));
    }
}
