<?php

use App\Concerns\PasswordValidationRules;
use App\Concerns\ProfileValidationRules;
use App\Models\AuditLog;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Session;
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Computed;
use Livewire\Attributes\Locked;
use Livewire\Attributes\Title;
use Livewire\Component;

new #[Title('Profile settings')] class extends Component {
    use PasswordValidationRules, ProfileValidationRules;

    public string $name = '';
    public string $email = '';

    /** Required only when the email address is being changed. */
    public string $current_password = '';

    /** The address on the account, so the page knows when it is being changed. */
    #[Locked]
    public string $saved_email = '';

    /**
     * Mount the component.
     */
    public function mount(): void
    {
        $this->name = Auth::user()->name;
        $this->email = Auth::user()->email;
        $this->saved_email = Auth::user()->email;
    }

    /**
     * Update the profile information for the currently authenticated user.
     *
     * Changing the email address needs the current password: the address is
     * where password resets go, so a borrowed session must not be able to
     * move the account to another inbox.
     */
    public function updateProfileInformation(): void
    {
        $user = Auth::user();
        $rules = $this->profileRules($user->id);
        $changingEmail = $this->email !== $user->email;

        if ($changingEmail) {
            $rules['current_password'] = $this->currentPasswordRules();
            $throttleKey = 'email-change:'.$user->id;

            if (RateLimiter::tooManyAttempts($throttleKey, 5)) {
                $this->reset('current_password');

                throw ValidationException::withMessages([
                    'current_password' => __('Too many attempts. Please wait a minute and try again.'),
                ]);
            }
        }

        try {
            $validated = $this->validate($rules);
        } catch (ValidationException $e) {
            if ($changingEmail && $e->validator->errors()->has('current_password')) {
                RateLimiter::hit($throttleKey, 60);
            }

            $this->reset('current_password');

            throw $e;
        }

        $user->fill(Arr::only($validated, ['name', 'email']));

        if ($user->isDirty('email')) {
            $user->email_verified_at = null;
        }

        $user->save();

        if ($changingEmail) {
            RateLimiter::clear($throttleKey);
            AuditLog::record('auth.email_changed', details: ['old_email' => $this->saved_email, 'new_email' => $user->email]);
        }

        $this->reset('current_password');
        $this->saved_email = $user->email;

        $this->dispatch('profile-updated', name: $user->name);
    }

    /**
     * Send an email verification notification to the current user.
     */
    public function resendVerificationNotification(): void
    {
        $user = Auth::user();

        if ($user->hasVerifiedEmail()) {
            $this->redirectIntended(default: route('dashboard', absolute: false));

            return;
        }

        $user->sendEmailVerificationNotification();

        Session::flash('status', 'verification-link-sent');
    }

    #[Computed]
    public function hasUnverifiedEmail(): bool
    {
        return Auth::user() instanceof MustVerifyEmail && ! Auth::user()->hasVerifiedEmail();
    }

    #[Computed]
    public function showDeleteUser(): bool
    {
        return ! Auth::user() instanceof MustVerifyEmail
            || (Auth::user() instanceof MustVerifyEmail && Auth::user()->hasVerifiedEmail());
    }
}; ?>

<section class="w-full">
    @include('partials.settings-heading')

    <flux:heading class="sr-only">{{ __('Profile settings') }}</flux:heading>

    <x-pages::settings.layout :heading="__('Profile')" :subheading="__('Update your name and email address')">
        <div class="max-w-lg">
        <form wire:submit="updateProfileInformation" class="my-6 w-full space-y-6">
            <flux:input wire:model="name" :label="__('Name')" type="text" required autofocus autocomplete="name" />

            <div>
                <flux:input wire:model="email" :label="__('Email')" type="email" required autocomplete="email" />

                @if ($this->hasUnverifiedEmail)
                    <div>
                        <flux:text class="mt-4">
                            {{ __('Your email address is unverified.') }}

                            <flux:link class="text-sm cursor-pointer" wire:click.prevent="resendVerificationNotification">
                                {{ __('Click here to re-send the verification email.') }}
                            </flux:link>
                        </flux:text>

                        @if (session('status') === 'verification-link-sent')
                            <flux:text class="mt-2 font-medium !dark:text-green-400 !text-green-600">
                                {{ __('A new verification link has been sent to your email address.') }}
                            </flux:text>
                        @endif
                    </div>
                @endif
            </div>

            <div x-data x-show="$wire.email !== $wire.saved_email" x-cloak>
                <flux:input
                    wire:model="current_password"
                    :label="__('Current password')"
                    :description="__('Enter your password to change your email address.')"
                    type="password"
                    autocomplete="current-password"
                    viewable
                />
            </div>

            <div class="flex items-center gap-4">
                <div class="flex items-center justify-end">
                    <flux:button variant="primary" type="submit" class="w-full" data-test="update-profile-button">
                        {{ __('Save') }}
                    </flux:button>
                </div>

                <x-action-message class="me-3" on="profile-updated">
                    {{ __('Saved.') }}
                </x-action-message>
            </div>
        </form>

        @if ($this->showDeleteUser)
            <livewire:pages::settings.delete-user-form />
        @endif
        </div>
    </x-pages::settings.layout>
</section>
