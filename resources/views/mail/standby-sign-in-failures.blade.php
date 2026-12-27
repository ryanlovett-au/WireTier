<x-mail::message>
# Wrong Sign-in Attempts on the Standby

There were {{ $attempts }} wrong attempts within an hour to sign in to **{{ $nodeText }}**, the {{ config('app.name') }} standby node. The latest was at {{ $when }}{{ $ip ? ' from '.$ip : '' }}.

If that was you or a colleague, there is nothing to do.

If not, someone may be trying to get in. The standby sign-in can promote that node, so restrict who can reach it over the web, and issue a new password by running `php artisan node:init --reset-operator` on that machine as the web user. Add two-factor with `php artisan node:two-factor` if you have not.

You will get at most one of these an hour.

Thanks,<br>
{{ config('app.name') }}
</x-mail::message>
