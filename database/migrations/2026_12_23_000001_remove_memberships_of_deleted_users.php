<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        // Deleting an account used to leave its team memberships behind.
        // Accounts now take their memberships with them (see User); this
        // removes the ones already left pointing at accounts that are gone.
        DB::table('team_users')
            ->whereNotIn('user_id', DB::table('users')->select('id'))
            ->delete();
    }

    public function down(): void
    {
        // Nothing to restore: the rows referred to accounts that no longer exist.
    }
};
