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
    | Failover Node
    |--------------------------------------------------------------------------
    |
    | Settings for running WireTier as a primary/standby pair (see
    | docs/failover.md). A node with no state file is "standalone" and none of
    | this applies.
    |
    |   state_path        - where this node keeps its role and status
    |   helper            - the root helper installed by the setup command
    |   dump_minutes      - how often the primary dumps its database for the standby
    |   stale_minutes     - replication older than this is flagged in the UI
    |   standby_database  - SQLite file used while this node is on standby
    |
    */
    'node' => [
        'state_path' => env('WIRETIER_NODE_STATE', storage_path('app/node')),
        'helper' => env('WIRETIER_NODE_HELPER', '/usr/local/sbin/wiretier-node'),
        'dump_minutes' => (int) env('WIRETIER_NODE_DUMP_MINUTES', 5),
        'stale_minutes' => (int) env('WIRETIER_NODE_STALE_MINUTES', 10),
        'standby_database' => env('WIRETIER_STANDBY_DATABASE', storage_path('app/node/standby.sqlite')),
        // Seconds a promotion or step-down waits for a copy already under way.
        'lock_wait' => (int) env('WIRETIER_NODE_LOCK_WAIT', 90),
        'mysqldump' => env('WIRETIER_MYSQLDUMP', 'mysqldump'),
        'mysql' => env('WIRETIER_MYSQL', 'mysql'),
    ],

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
    | Audit Log Retention
    |--------------------------------------------------------------------------
    |
    | Months audit log entries are kept. Older ones are permanently deleted
    | each night by "audit:prune", which records how many. Set to 0 to keep
    | everything.
    |
    */
    'audit_retention_months' => (int) env('WIRETIER_AUDIT_RETENTION_MONTHS', 24),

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
