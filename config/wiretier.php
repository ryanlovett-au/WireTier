<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Admin Team
    |--------------------------------------------------------------------------
    |
    | The UUID of the admin team. Users in this team have system-wide admin
    | access to manage all teams and settings.
    |
    */
    'admin_team' => env('ADMIN_TEAM_UUID', ''),

    /*
    |--------------------------------------------------------------------------
    | Registration Mode
    |--------------------------------------------------------------------------
    |
    | Controls who can register a new account.
    |
    |   open    - anyone can register (default)
    |   invite  - only emails with a pending, non-expired TeamInvitation may
    |             register
    |   closed  - the /register route is removed entirely
    |
    */
    'registration' => env('WIRETIER_REGISTRATION', 'open'),

    /*
    |--------------------------------------------------------------------------
    | Hide Welcome Page
    |--------------------------------------------------------------------------
    |
    | When true, the marketing welcome page at "/" is hidden. Guests are
    | redirected to the login page and authenticated users go straight to the
    | dashboard.
    |
    */
    'hide_welcome' => env('WIRETIER_HIDE_WELCOME', false),

    /*
    |--------------------------------------------------------------------------
    | Content Security Policy
    |--------------------------------------------------------------------------
    |
    | How the Content-Security-Policy header is sent (see SecurityHeaders).
    |
    |   enforce      - browsers block anything the policy doesn't allow (default)
    |   report-only  - violations are only logged in the browser console
    |   off          - no policy is sent
    |
    */
    'csp' => env('WIRETIER_CSP', 'enforce'),

    /*
    |--------------------------------------------------------------------------
    | Team Roles
    |--------------------------------------------------------------------------
    |
    | Available roles for team members.
    |
    */
    'roles' => [
        'admin' => [
            'name' => 'Admin',
            'description' => 'Full access to manage the team and all resources',
            'colour' => 'red',
        ],
        'member' => [
            'name' => 'Member',
            'description' => 'Can view and manage networks assigned to the team',
            'colour' => 'blue',
        ],
        'viewer' => [
            'name' => 'Viewer',
            'description' => 'Read-only access to team networks',
            'colour' => 'zinc',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Sync Debounce
    |--------------------------------------------------------------------------
    |
    | Minimum number of seconds between actual controller syncs for a single
    | network. Interactive "Refresh" requests within this window are treated as
    | no-ops and served from the last sync, so a user hammering Refresh cannot
    | spam the controller API. Member mutations (authorise/delete/…) force a
    | sync regardless. Set to 0 to disable.
    |
    */
    'sync_debounce_seconds' => (int) env('WIRETIER_SYNC_DEBOUNCE', 15),

    /*
    |--------------------------------------------------------------------------
    | Invitation Limit
    |--------------------------------------------------------------------------
    |
    | How many team invitations (including existing users added directly) one
    | account may send per hour. Each one emails an address the sender chose,
    | so this stops the invite form being used to send bulk mail from your
    | domain. Set to 0 to disable.
    |
    */
    'invites_per_hour' => (int) env('WIRETIER_INVITES_PER_HOUR', 30),

    /*
    |--------------------------------------------------------------------------
    | Last Team Member Grace Period
    |--------------------------------------------------------------------------
    |
    | Number of days to extend expiry for the last member of a team.
    |
    */
    'last_team_member_grace' => 30,

    /*
    |--------------------------------------------------------------------------
    | Elevate Last Member
    |--------------------------------------------------------------------------
    |
    | Automatically elevate the last remaining team member to admin.
    |
    */
    'elevate_last_member' => true,

];
