<?php

namespace App\Actions\Fortify;

use App\Concerns\PasswordValidationRules;
use App\Concerns\ProfileValidationRules;
use App\Models\User;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Laravel\Fortify\Contracts\CreatesNewUsers;

class CreateNewUser implements CreatesNewUsers
{
    use PasswordValidationRules, ProfileValidationRules;

    /**
     * Validate and create a newly registered user.
     *
     * @param  array<string, string>  $input
     */
    public function create(array $input): User
    {
        $rules = [
            ...$this->profileRules(),
            'password' => $this->passwordRules(),
        ];

        if (config('wiretier.registration') === 'invite') {
            $rules['email'] = array_merge((array) $rules['email'], [
                Rule::exists('team_invitations', 'email')->where(function ($query) {
                    $query->where(function ($q) {
                        $q->whereNull('expires')
                            ->orWhere('expires', '>=', now()->format('Y-m-d'));
                    });
                }),
            ]);
        }

        Validator::make($input, $rules, [
            'email.exists' => __('Registration is by invitation only. Please ask a team admin to invite this email address.'),
        ])->validate();

        $user = User::create([
            'name' => $input['name'],
            'email' => $input['email'],
            'password' => $input['password'],
        ]);

        // Pending team invitations are NOT applied here: nothing yet proves
        // this person owns the address. They are accepted once the address is
        // verified (see User::acceptPendingInvitations()).

        return $user;
    }
}
