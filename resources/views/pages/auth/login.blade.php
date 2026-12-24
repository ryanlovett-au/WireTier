{{-- A standby holds one account and sends no mail, so there is no signing up or resetting a password there. --}}
@php($onStandby = app(\App\Services\Node\NodeState::class)->isStandby())

<x-layouts::auth :title="__('Log in')">
    <div class="flex flex-col gap-6">
        <x-auth-header :title="__('Log in to your account')" :description="__('Enter your email and password below to log in')" />

        <!-- Session Status -->
        <x-auth-session-status class="text-center" :status="session('status')" />

        {{-- After a failover role change the accounts live in a different database. --}}
        @if (request()->query('node') === 'promoted')
            <flux:callout icon="check-circle" variant="success">
                <flux:callout.text>This node is now the primary. Sign in with your usual account.</flux:callout.text>
            </flux:callout>
        @elseif (request()->query('node') === 'switched')
            <flux:callout icon="check-circle" variant="success">
                <flux:callout.text>The other node is now the primary. Sign in there with your usual account. This node is on standby.</flux:callout.text>
            </flux:callout>
        @elseif (request()->query('node') === 'switching')
            <flux:callout icon="arrow-path" variant="warning">
                <flux:callout.text>The switchover is still running. In a minute, check that the other node is the primary.</flux:callout.text>
            </flux:callout>
        @elseif (request()->query('node') === 'unresolved')
            <flux:callout icon="exclamation-triangle" variant="danger">
                <flux:callout.text>The switchover could not be confirmed. Check the other node now. For details, sign in here with this node's standby operator account.</flux:callout.text>
            </flux:callout>
        @elseif (request()->query('node') === 'standby' || $onStandby)
            <flux:callout icon="pause-circle" variant="warning">
                <flux:callout.text>This node is on standby. Sign in with its standby operator account.</flux:callout.text>
            </flux:callout>
        @endif

        <form method="POST" action="{{ route('login.store') }}" class="flex flex-col gap-6">
            @csrf

            <!-- Email Address -->
            <flux:input
                name="email"
                :label="__('Email address')"
                :value="old('email')"
                type="email"
                required
                autofocus
                autocomplete="email"
                placeholder="email@example.com"
            />

            <!-- Password -->
            <div class="relative">
                <flux:input
                    name="password"
                    :label="__('Password')"
                    type="password"
                    required
                    autocomplete="current-password"
                    :placeholder="__('Password')"
                    viewable
                />

                @if (Route::has('password.request') && ! $onStandby)
                    <flux:link class="absolute top-0 text-sm end-0" :href="route('password.request')" wire:navigate>
                        {{ __('Forgot your password?') }}
                    </flux:link>
                @endif
            </div>

            <!-- Remember Me -->
            <flux:checkbox name="remember" :label="__('Remember me')" :checked="old('remember')" />

            <div class="flex items-center justify-end">
                <flux:button variant="primary" type="submit" class="w-full" data-test="login-button">
                    {{ __('Log in') }}
                </flux:button>
            </div>
        </form>

        @if (Route::has('register') && ! $onStandby)
            <div class="space-x-1 text-sm text-center rtl:space-x-reverse text-zinc-600 dark:text-zinc-400">
                <span>{{ __('Don\'t have an account?') }}</span>
                <flux:link :href="route('register')" wire:navigate>{{ __('Sign up') }}</flux:link>
            </div>
        @endif
    </div>
</x-layouts::auth>
