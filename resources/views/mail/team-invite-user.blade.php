<x-mail::message>
# You've Been Invited

You have been invited to join the **{{ $teamNameText }}** team on {{ config('app.name') }} as a **{{ $role['name'] }}**.

To accept this invitation, register for an account with this email address and verify it. You will then be added to the team automatically. If you already have an account, sign in and verify your email address.

<x-mail::button :url="url('/register')">
Register
</x-mail::button>

Thanks,<br>
{{ config('app.name') }}
</x-mail::message>
