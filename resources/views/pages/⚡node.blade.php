<?php

use App\Models\User;
use App\Services\Node\FinalCopyFailedException;
use App\Services\Node\NodeException;
use App\Services\Node\NodeHelper;
use App\Services\Node\NodeManager;
use App\Services\Node\NodeState;
use App\Services\Node\PeerUnreachableException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Computed;
use Livewire\Attributes\Locked;
use Livewire\Attributes\Title;
use Livewire\Component;

new #[Title('High Availability')] class extends Component
{
    /** The signed-in user's password, asked for before any role change. */
    public string $password = '';

    /** Promote: the administrator vouches that the unreachable node is not running. */
    public bool $confirm_peer_down = false;

    /** Demote: go ahead even though the other node can't be sent a final copy. */
    public bool $without_final_copy = false;

    /** Pairing: how the other node reaches this one over SSH. */
    public string $this_host = '';

    public string $ssh_port = '22';

    /** Setup: the other node's address, typed here to build the root commands. */
    public string $peer_address = '';

    #[Locked]
    public string $pairing_command = '';

    /** Set by the server when the other node did not answer a promotion check. */
    #[Locked]
    public bool $peer_unreachable = false;

    /** Set by the server when the final copy could not be delivered. */
    #[Locked]
    public string $final_copy_error = '';

    /** Why the last promotion or step-down was refused, shown in its dialog. */
    #[Locked]
    public string $action_error = '';

    /** Why the other node can't take over, found when the switch dialog opened. */
    #[Locked]
    public array $switch_blockers = [];

    /**
     * Checked on every request. On the primary this page is for system
     * admins; on a standby it is for that node's own operator account, the
     * only account its local database holds.
     */
    public function boot(): void
    {
        $state = app(NodeState::class);
        $user = auth()->user();

        abort_unless(
            $state->isStandby() ? $user->email === $state->get('operator_email') : $user->isAdmin(),
            403,
        );
    }

    public function mount(): void
    {
        $this->this_host = (string) request()->server('SERVER_ADDR', '');
    }

    #[Computed]
    public function state(): NodeState
    {
        return app(NodeState::class)->refresh();
    }

    #[Computed]
    public function local(): ?array
    {
        return app(NodeManager::class)->localStatus();
    }

    #[Computed]
    public function snapshot(): ?array
    {
        return app(NodeManager::class)->snapshot();
    }

    /**
     * The typed address, only if it is a plain IP address or host name. It
     * goes into a command an administrator pastes into a root shell, so
     * anything else produces no command at all.
     */
    #[Computed]
    public function peerAddress(): ?string
    {
        $address = trim($this->peer_address);

        return strlen($address) <= 253 && preg_match('/^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$/', $address) ? $address : null;
    }

    /** The account the app runs as, for commands that must be run as it. */
    #[Computed]
    public function webUser(): string
    {
        $user = function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;

        return is_string($user) && preg_match('/^[a-z_][a-z0-9_-]*$/i', $user) ? $user : 'www-data';
    }

    /** Whether this machine's standby sign-in asks for a second factor; null if there is no such account yet. */
    #[Computed]
    public function operatorTwoFactor(): ?bool
    {
        return rescue(
            fn () => User::on('standby')->where('email', $this->state->get('operator_email'))->first()?->hasEnabledTwoFactorAuthentication(),
            report: false,
        );
    }

    /** "5 minutes ago" for a stored timestamp, or a dash. */
    public function ago(mixed $timestamp): string
    {
        return is_numeric($timestamp) && (int) $timestamp > 0
            ? Carbon::createFromTimestamp((int) $timestamp)->diffForHumans()
            : '-';
    }

    /** Whether a stored timestamp is older than the configured staleness limit. */
    public function stale(mixed $timestamp): bool
    {
        return ! is_numeric($timestamp)
            || now()->timestamp - (int) $timestamp > max(1, (int) config('wiretier.node.stale_minutes')) * 60;
    }

    public function checkPeer(NodeManager $nodes): void
    {
        if ($this->state->isStandalone()) {
            return;
        }

        $peer = $nodes->checkPeer();
        unset($this->state, $this->local);

        $peer['reachable']
            ? Flux::toast(variant: 'success', heading: 'Other Node Reached', text: 'It reports itself as '.($peer['role'] ?? 'not set up').'.')
            : Flux::toast(variant: 'danger', heading: 'Other Node Unreachable', text: (string) $peer['error']);
    }

    public function generatePairingCommand(NodeManager $nodes): void
    {
        if (! $this->state->isPrimary()) {
            return;
        }

        $this->validate([
            'this_host' => ['required', 'string', 'max:253', 'regex:/^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$/'],
            'ssh_port' => 'required|integer|min:1|max:65535',
        ], [
            'this_host.regex' => 'Enter an IP address or host name.',
        ], [
            'this_host' => 'address',
            'ssh_port' => 'SSH port',
        ]);

        try {
            $this->pairing_command = $nodes->pairingCommand($this->this_host, (int) $this->ssh_port);
        } catch (NodeException $e) {
            $this->pairing_command = '';
            Flux::toast(variant: 'danger', heading: 'Error', text: $e->describe());
        }
    }

    // ─── Promote ─────────────────────────────────────────────────────

    public function confirmPromote(NodeManager $nodes): void
    {
        if (! $this->state->isStandby()) {
            return;
        }

        $this->reset('password', 'confirm_peer_down');
        $this->resetValidation();
        $this->action_error = '';

        // Check first, so the confirmation can say what it found.
        $this->peer_unreachable = ! $nodes->checkPeer()['reachable'];
        unset($this->state);

        Flux::modal('promoteConfirm')->show();
    }

    public function promote(NodeManager $nodes): void
    {
        if (! $this->state->isStandby()) {
            return;
        }

        $this->checkPassword();
        $this->action_error = '';

        try {
            $nodes->promote(
                peerConfirmedDown: $this->peer_unreachable && $this->confirm_peer_down,
                by: auth()->user()->email,
            );
        } catch (PeerUnreachableException $e) {
            $this->peer_unreachable = true;
            $this->reset('password');
            Flux::toast(variant: 'warning', heading: 'Confirmation Needed', text: $e->describe().' Confirm below that it is not running, then try again.');

            return;
        } catch (NodeException $e) {
            // Shown in the dialog itself, which stays open: the reason a
            // promotion was refused must never depend on a passing notice.
            $this->action_error = $e->describe();
            $this->reset('password', 'confirm_peer_down');
            unset($this->state, $this->local, $this->snapshot);

            return;
        }

        $this->signOutTo('promoted');
    }

    // ─── Switch over ─────────────────────────────────────────────────

    public function confirmSwitchOver(NodeManager $nodes): void
    {
        if (! $this->state->isPrimary()) {
            return;
        }

        $this->reset('password');
        $this->resetValidation();
        $this->action_error = '';

        $this->switch_blockers = $nodes->switchBlockers($this->local, $nodes->checkPeer());
        unset($this->state);

        Flux::modal('switchConfirm')->show();
    }

    public function switchOver(NodeManager $nodes): void
    {
        if (! $this->state->isPrimary()) {
            return;
        }

        $this->checkPassword();
        $this->action_error = '';

        try {
            $nodes->requestSwitchOver(auth()->user()->email, auth()->id());
            $result = $nodes->awaitSwitchOver();
        } catch (NodeException $e) {
            $result = ['status' => NodeManager::SWITCH_FAILED, 'message' => $e->describe()];
        }

        // Only while this node is the primary do the signed-in accounts
        // still apply here.
        if ($result['status'] === NodeManager::SWITCH_FAILED && $this->state->refresh()->isPrimary()) {
            $this->action_error = $result['message'];
            $this->reset('password');
            unset($this->state, $this->local, $this->snapshot);

            return;
        }

        $this->signOutTo(match ($result['status']) {
            NodeManager::SWITCH_DONE => 'switched',
            NodeManager::SWITCH_RUNNING => 'switching',
            default => 'unresolved',
        });
    }

    // ─── Demote ──────────────────────────────────────────────────────

    public function confirmDemote(): void
    {
        if (! $this->state->isPrimary()) {
            return;
        }

        $this->reset('password', 'without_final_copy');
        $this->resetValidation();
        $this->final_copy_error = '';
        $this->action_error = '';

        Flux::modal('demoteConfirm')->show();
    }

    public function demote(NodeManager $nodes): void
    {
        if (! $this->state->isPrimary()) {
            return;
        }

        $this->checkPassword();
        $this->action_error = '';

        try {
            $nodes->demote(
                withoutFinalCopy: $this->final_copy_error !== '' && $this->without_final_copy,
                by: auth()->user()->email,
            );
        } catch (FinalCopyFailedException $e) {
            $this->final_copy_error = $e->describe();
            $this->reset('password');

            return;
        } catch (NodeException $e) {
            $this->action_error = $e->describe();
            $this->reset('password', 'without_final_copy');
            unset($this->state, $this->local);

            return;
        }

        $this->signOutTo('standby');
    }

    // ─── Helpers ─────────────────────────────────────────────────────

    /** Require the signed-in user's password, with a limit on wrong guesses. */
    protected function checkPassword(): void
    {
        $key = 'node-confirm:'.auth()->id();

        if (RateLimiter::tooManyAttempts($key, 5)) {
            $this->reset('password');

            throw ValidationException::withMessages(['password' => 'Too many attempts. Please wait a minute and try again.']);
        }

        if (! Hash::check($this->password, (string) auth()->user()->password)) {
            RateLimiter::hit($key, 60);
            $this->reset('password');

            throw ValidationException::withMessages(['password' => __('auth.password')]);
        }

        RateLimiter::clear($key);
    }

    /**
     * The role just changed, and with it the database the accounts live in,
     * so the current sign-in no longer applies. Send the user to sign in
     * again with a note saying which account to use.
     */
    protected function signOutTo(string $outcome): void
    {
        Auth::guard('web')->logout();
        session()->invalidate();
        session()->regenerateToken();

        $this->skipRender();
        $this->redirect(route('login', ['node' => $outcome]));
    }
}; ?>

@php
    $state = $this->state;
    $local = $this->local;
    $snapshot = $this->snapshot;
    $peer = $state->get('peer');
    $helperReady = is_array($local) && ! isset($local['error']);
    $peerHost = $helperReady ? ($local['peer_host'] ?? '') : '';
    $roleColours = ['primary' => 'green', 'standby' => 'amber', 'standalone' => 'zinc'];

    // Setup progress, worked out from what the nodes report.
    $paired = $peerHost && ($peer['reachable'] ?? false) && ($peer['role'] ?? null) === 'standby';
    $copied = $paired && $state->get('last_push_ok_at');
    // A promotion clears the record of delivered copies, but a pair that has
    // already failed over (generation above 1) needs no setting up.
    $showSetup = $state->isStandalone() || ($state->isPrimary() && ! $copied && ! ($paired && $state->generation() > 1));

    // Exact commands for this install, ready to paste.
    $script = NodeHelper::appPath('bin/wiretier-node');
    $artisan = 'sudo -u '.$this->webUser.' php '.NodeHelper::appPath('artisan');
    $helperOutdated = NodeHelper::outdated($local);
    $localZerotier = $helperReady ? NodeHelper::zerotierVersion($local['zerotier_version'] ?? null) : null;
    $peerZerotier = ($peer['reachable'] ?? false) ? NodeHelper::zerotierVersion($peer['zerotier_version'] ?? null) : null;
    // How the last switchover went, while that still matters. An unresolved
    // one settles itself once the other node is seen running as primary.
    $switch = $state->get('switch') ?? [];
    $switchNotice = match ($switch['status'] ?? null) {
        NodeManager::SWITCH_STARTING, NodeManager::SWITCH_RUNNING => app(NodeManager::class)->busy() ? 'running' : 'interrupted',
        NodeManager::SWITCH_UNRESOLVED => 'unresolved',
        NodeManager::SWITCH_FAILED => now()->timestamp - (int) $switch['at'] < 3600 ? 'failed' : null,
        default => null,
    };

    if ($state->isStandby() && ($peer['reachable'] ?? false) && ($peer['role'] ?? null) === 'primary' && $peer['zerotier_active']) {
        $switchNotice = null;
    }

    // The other node's scheduler is judged as of the moment it was checked: if
    // this node stopped checking, that says nothing about the other one.
    $schedulerRunning = $state->isStandalone() || $state->schedulerRunning();
    $peerSchedulerStopped = $state->isPrimary() && $paired
        && ! NodeState::schedulerSeenBy($peer['scheduler_at'] ?? null, (int) ($peer['checked_at'] ?? 0));
    $zerotierMismatch = $localZerotier && $peerZerotier && $localZerotier !== $peerZerotier;
    $peerPort = $helperReady ? (int) ($local['peer_port'] ?? 22) : 22;
    $sshTest = 'sudo ssh -i /etc/wiretier/id_ed25519 -o UserKnownHostsFile=/etc/wiretier/known_hosts'.($peerPort !== 22 ? ' -p '.$peerPort : '').' wiretier-sync@'.$peerHost.' status';
@endphp

<div class="mx-auto max-w-4xl p-6">
    <div class="flex items-center justify-between mb-6">
        <div>
            <flux:heading size="xl">High Availability</flux:heading>
            <flux:subheading>Run a second WireTier node that holds a live copy and can take over as the ZeroTier controller.</flux:subheading>
        </div>
        @if (! $state->isStandalone())
            <flux:button size="sm" icon="arrow-path" wire:click="checkPeer">Check other node</flux:button>
        @endif
    </div>

    @if ($state->get('fenced'))
        <flux:callout icon="shield-exclamation" variant="danger" class="mb-6">
            <flux:callout.heading>This node stepped down by itself {{ $this->ago($state->get('fenced.at')) }}</flux:callout.heading>
            <flux:callout.text>{{ $state->get('fenced.reason') }} ZeroTier was stopped here so that only one copy of the controller runs.</flux:callout.text>
        </flux:callout>
    @endif

    @if ($switchNotice === 'running')
        <flux:callout icon="arrow-path" variant="warning" class="mb-6">
            <flux:callout.heading>A switchover is under way</flux:callout.heading>
            <flux:callout.text>Reload this page in a moment to see how it went.</flux:callout.text>
        </flux:callout>
    @elseif ($switchNotice === 'interrupted')
        <flux:callout icon="exclamation-triangle" variant="danger" class="mb-6">
            <flux:callout.heading>The last switchover was cut off before it finished</flux:callout.heading>
            <flux:callout.text>This node is the {{ $state->role() }}. Check the other node now: exactly one of the two should be the primary with ZeroTier running.</flux:callout.text>
        </flux:callout>
    @elseif ($switchNotice)
        <flux:callout icon="exclamation-triangle" variant="danger" class="mb-6">
            <flux:callout.heading>{{ $switchNotice === 'unresolved' ? 'The switchover needs your attention' : 'The last switchover did not go through' }}</flux:callout.heading>
            <flux:callout.text>{{ $switch['message'] }} ({{ $this->ago($switch['at']) }})</flux:callout.text>
        </flux:callout>
    @endif

    @if (is_array($local) && isset($local['error']))
        <flux:callout icon="exclamation-triangle" variant="danger" class="mb-6">
            <flux:callout.heading>The node helper is not responding</flux:callout.heading>
            <flux:callout.text>{{ $local['error'] }}</flux:callout.text>
        </flux:callout>
    @endif

    @if ($helperOutdated)
        <flux:callout icon="arrow-path" variant="warning" class="mb-6">
            <flux:callout.heading>The root helper on this machine is out of date</flux:callout.heading>
            <flux:callout.text>
                WireTier was upgraded and its root helper was not. Run this in a terminal on this machine. It keeps the role, the other node's address and the keys as they are.
            </flux:callout.text>
            <div class="mt-3"><x-command :value="'sudo bash '.$script.' update'" /></div>
        </flux:callout>
    @endif

    {{-- ─── Setup guide ────────────────────────────────────────── --}}
    @if ($showSetup)
        <flux:card class="mb-6">
            <flux:heading size="lg">Set up a standby node</flux:heading>
            <flux:subheading class="mb-6">
                Steps marked "as root" are run in a terminal on the machine named, not from this page: they decide where the
                controller's private identity is copied, so they need root on the machine itself. Click a command to copy it.
            </flux:subheading>

            <div class="space-y-5">
                <x-setup-step number="1" title="Prepare the second machine">
                    <flux:text>The second machine needs, before you go on:</flux:text>
                    <ul class="list-disc ps-5 space-y-1 text-zinc-600 dark:text-zinc-300">
                        <li>Linux with systemd, and ZeroTier installed from the package at the same version as here. To see the version on each machine:</li>
                    </ul>
                    <x-command value="zerotier-cli -v" />
                    <ul class="list-disc ps-5 space-y-1 text-zinc-600 dark:text-zinc-300">
                        <li>WireTier installed at the same version, with its own MySQL database migrated and the scheduler running.</li>
                        <li>The same <code class="text-xs">APP_KEY</code> as this machine. Run this here, and put the same line in the other machine's <code class="text-xs">.env</code>:</li>
                    </ul>
                    <x-command :value="'sudo grep ^APP_KEY= '.NodeHelper::appPath('.env')" />
                    <ul class="list-disc ps-5 space-y-1 text-zinc-600 dark:text-zinc-300">
                        <li>SSH open between the two machines, in both directions.</li>
                    </ul>
                </x-setup-step>

                <x-setup-step number="2" title="Make this machine the primary (as root, here)" :done="$state->isPrimary() && $peerHost">
                    <flux:input wire:model.live.debounce.400ms="peer_address" label="Address of the second machine" description="The IP address or host name this machine uses to reach it over SSH." class="max-w-sm" />
                    @if (trim($peer_address) !== '' && ! $this->peerAddress)
                        <flux:text class="!text-red-600">Enter a plain IP address or host name.</flux:text>
                    @elseif (! $this->peerAddress)
                        <flux:text variant="subtle">Enter the address to get the command.</flux:text>
                    @elseif ($state->isStandalone())
                        <flux:text>Run this in a terminal on <strong>this</strong> machine:</flux:text>
                        <x-command :value="'sudo bash '.$script.' install --peer '.$this->peerAddress" />
                        <flux:text variant="subtle">
                            It prints a standby sign-in for this machine. Store it: it is how you sign in here while this machine is on standby, and it is shown once.
                            Then reload this page.
                        </flux:text>
                    @else
                        <flux:text>This machine is the primary but has no second machine recorded. Run this in a terminal on <strong>this</strong> machine, then reload this page:</flux:text>
                        <x-command :value="'sudo wiretier-node set-peer '.$this->peerAddress" />
                    @endif
                </x-setup-step>

                <x-setup-step number="3" title="Make the second machine the standby (as root, there)" :done="$paired" :waiting="! ($state->isPrimary() && $peerHost && $helperReady)">
                    @if ($state->isPrimary() && $peerHost && $helperReady)
                        <flux:text>
                            Enter how <span class="font-mono text-xs">{{ $peerHost }}</span> reaches <strong>this</strong> machine over SSH, then generate the command.
                        </flux:text>
                        <div class="flex flex-wrap items-end gap-3">
                            <flux:input wire:model="this_host" label="This machine's address" class="w-64" />
                            <flux:input wire:model="ssh_port" label="SSH port" class="w-28" />
                            <flux:button wire:click="generatePairingCommand">Generate command</flux:button>
                        </div>
                        @if ($pairing_command)
                            <flux:text>Run this in a terminal on <span class="font-mono text-xs">{{ $peerHost }}</span>:</flux:text>
                            <x-command :value="$pairing_command" />
                            <flux:text variant="subtle">
                                It contains this machine's address and public keys, nothing secret. If WireTier is in a different folder there, change the path.
                                It stops ZeroTier on that machine and prints that machine's own standby sign-in. Store that too.
                            </flux:text>
                        @endif
                    @else
                        <flux:text variant="subtle">Finish step 2 first.</flux:text>
                    @endif
                </x-setup-step>

                <x-setup-step number="4" title="Confirm the two machines can see each other" :done="$paired" :waiting="! ($state->isPrimary() && $peerHost)">
                    <flux:text>After the command on the second machine finishes, check the connection from here.</flux:text>
                    <div><flux:button size="sm" icon="arrow-path" wire:click="checkPeer">Check other node</flux:button></div>
                    @if ($peer && ! $peer['reachable'] && $peerHost)
                        <flux:text class="!text-red-600">{{ $peer['error'] }}</flux:text>
                        <flux:text>To see the SSH error itself, run this on <strong>this</strong> machine:</flux:text>
                        <x-command :value="$sshTest" />
                    @elseif ($peer && $peer['reachable'] && ($peer['role'] ?? null) !== 'standby')
                        <flux:text class="!text-red-600">The other machine answered but is not set up as a standby. Run the command from step 3 on it.</flux:text>
                    @endif
                </x-setup-step>

                <x-setup-step number="5" title="First copy delivered" :done="(bool) $copied" :waiting="! $paired">
                    <flux:text>The first copy goes out within a minute of step 4. To send it now, run this on <strong>this</strong> machine, then reload this page:</flux:text>
                    <x-command :value="$artisan.' node:replicate --dump'" />
                    @if ($state->get('last_push.ok') === false)
                        <flux:text class="!text-red-600">{{ $state->get('last_push.error') }}</flux:text>
                    @endif
                </x-setup-step>
            </div>
        </flux:card>
    @endif

    @if (! $schedulerRunning)
        <flux:callout icon="exclamation-triangle" variant="danger" class="mb-6">
            <flux:callout.heading>The scheduler is not running on this node</flux:callout.heading>
            <flux:callout.text>
                It last ran: {{ $state->get('scheduler_at') ? $this->ago($state->get('scheduler_at')) : 'never recorded' }}.
                @if ($state->isPrimary())
                    Without it no copies are sent to the standby, and ZeroTier will not start again if this machine reboots.
                @else
                    This node can still be promoted, but it would then send no copies, and ZeroTier would not start again if this machine reboots.
                @endif
                In Laravel Forge, turn on the scheduler for this site. Otherwise add this line to the crontab of <code class="text-xs">{{ $this->webUser }}</code>:
            </flux:callout.text>
            <div class="mt-3"><x-command :value="'* * * * * php '.NodeHelper::appPath('artisan').' schedule:run'" /></div>
        </flux:callout>
    @endif

    @if ($peerSchedulerStopped)
        <flux:callout icon="exclamation-triangle" variant="danger" class="mb-6">
            <flux:callout.heading>The scheduler is not running on the standby</flux:callout.heading>
            <flux:callout.text>
                It last ran: {{ ($peer['scheduler_at'] ?? null) ? $this->ago($peer['scheduler_at']) : 'never reported' }}.
                If the standby were promoted now it would send no copies, and ZeroTier would not start again after a reboot.
                Turn on the scheduler for WireTier on that machine. If it is already on, check that both nodes run the same WireTier version and that their clocks agree.
            </flux:callout.text>
        </flux:callout>
    @endif

    @if ($zerotierMismatch)
        <flux:callout icon="exclamation-triangle" variant="warning" class="mb-6">
            <flux:callout.heading>The two nodes run different ZeroTier versions</flux:callout.heading>
            <flux:callout.text>
                This node has {{ $localZerotier }} and the other node has {{ $peerZerotier }}. The standby takes over the primary's controller files exactly as they are, so a failover between different versions may not work. Bring both to the same version, the standby first.
            </flux:callout.text>
        </flux:callout>
    @endif

    @if (! $state->isStandalone())
        {{-- ─── The two nodes ──────────────────────────────────── --}}
        <div class="grid gap-4 md:grid-cols-2 mb-6">
            <flux:card>
                <div class="flex items-center justify-between mb-4">
                    <flux:heading>This node</flux:heading>
                    <flux:badge :color="$roleColours[$state->role()]" size="sm">{{ ucfirst($state->role()) }}</flux:badge>
                </div>
                <dl class="text-sm space-y-2">
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Name</dt><dd class="font-mono text-xs">{{ $state->get('name', '-') }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">ZeroTier service</dt>
                        <dd>
                            @if (! $helperReady)
                                -
                            @elseif ($local['zerotier_active'] ?? false)
                                <flux:badge color="green" size="sm">Running</flux:badge>
                            @else
                                <flux:badge color="zinc" size="sm">Stopped</flux:badge>
                            @endif
                        </dd>
                    </div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">ZeroTier version</dt><dd class="font-mono text-xs">{{ $localZerotier ?? '-' }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Scheduler last ran</dt><dd>{{ $this->ago($state->get('scheduler_at')) }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Promotions</dt><dd>{{ $state->generation() }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Health check</dt><dd class="font-mono text-xs whitespace-nowrap">/up - {{ $state->isStandby() ? '503' : '200' }}</dd></div>
                </dl>
            </flux:card>

            <flux:card>
                <div class="flex items-center justify-between mb-4">
                    <flux:heading>Other node</flux:heading>
                    @if (! $peerHost)
                        <flux:badge color="zinc" size="sm">Not configured</flux:badge>
                    @elseif (! $peer)
                        <flux:badge color="zinc" size="sm">Not checked yet</flux:badge>
                    @elseif (! $peer['reachable'])
                        <flux:badge color="red" size="sm">Unreachable</flux:badge>
                    @else
                        <flux:badge :color="$roleColours[$peer['role'] ?? 'standalone']" size="sm">{{ ucfirst($peer['role'] ?? 'Not set up') }}</flux:badge>
                    @endif
                </div>
                <dl class="text-sm space-y-2">
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Address</dt><dd class="font-mono text-xs">{{ $peerHost ?: '-' }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">ZeroTier service</dt>
                        <dd>
                            @if (! $peer || ! $peer['reachable'])
                                -
                            @elseif ($peer['zerotier_active'])
                                <flux:badge color="green" size="sm">Running</flux:badge>
                            @else
                                <flux:badge color="zinc" size="sm">Stopped</flux:badge>
                            @endif
                        </dd>
                    </div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">ZeroTier version</dt><dd class="font-mono text-xs">{{ $peerZerotier ?? '-' }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Scheduler last ran</dt><dd>{{ $this->ago($peer['scheduler_at'] ?? null) }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Promotions</dt><dd>{{ $peer && $peer['reachable'] ? $peer['generation'] : '-' }}</dd></div>
                    <div class="flex justify-between gap-4"><dt class="text-zinc-500">Last checked</dt><dd>{{ $this->ago($peer['checked_at'] ?? null) }}</dd></div>
                </dl>
                @if ($peer && ! $peer['reachable'] && $peer['error'])
                    <flux:text variant="subtle" class="mt-3 text-xs">{{ $peer['error'] }}</flux:text>
                @endif
            </flux:card>
        </div>

        {{-- ─── Replication ────────────────────────────────────── --}}
        <flux:card class="mb-6">
            <flux:heading class="mb-4">Copy held by the standby</flux:heading>

            @if ($state->isPrimary())
                @if (! $peerHost)
                    <flux:text>No other node is configured, so nothing is being copied. As root on this machine, run <code class="text-xs">wiretier-node set-peer OTHER-NODE-ADDRESS</code>.</flux:text>
                @else
                    <dl class="text-sm space-y-2">
                        <div class="flex justify-between gap-4"><dt class="text-zinc-500">Last copy delivered</dt><dd>{{ $this->ago($state->get('last_push_ok_at')) }}</dd></div>
                        <div class="flex justify-between gap-4"><dt class="text-zinc-500">Last database dump</dt><dd>{{ $this->ago($state->get('last_dump_at')) }}</dd></div>
                    </dl>
                    @if ($state->get('last_push.ok') === false)
                        <flux:callout icon="exclamation-triangle" variant="danger" class="mt-4">
                            <flux:callout.heading>The last copy failed {{ $this->ago($state->get('last_push.at')) }}</flux:callout.heading>
                            <flux:callout.text>{{ $state->get('last_push.error') }}</flux:callout.text>
                        </flux:callout>
                    @elseif ($this->stale($state->get('last_push_ok_at') ?? $state->get('promoted_at')))
                        <flux:callout icon="clock" variant="warning" class="mt-4">
                            <flux:callout.text>No copy has been delivered in the last {{ config('wiretier.node.stale_minutes') }} minutes. Check that the scheduler is running on this node.</flux:callout.text>
                        </flux:callout>
                    @endif
                @endif
            @else
                @if (! $snapshot)
                    <flux:text>Nothing has arrived from the primary yet.</flux:text>
                @else
                    <dl class="text-sm space-y-2">
                        <div class="flex justify-between gap-4"><dt class="text-zinc-500">Last copy received</dt><dd>{{ $this->ago($snapshot['received_at']) }}</dd></div>
                        <div class="flex justify-between gap-4"><dt class="text-zinc-500">From</dt><dd class="font-mono text-xs">{{ $snapshot['name'] ?? '-' }}</dd></div>
                        <div class="flex justify-between gap-4"><dt class="text-zinc-500">Database dump</dt><dd>{{ $snapshot['has_dump'] ? 'Included' : 'Not yet' }}</dd></div>
                    </dl>
                    @if (! $snapshot['usable'])
                        <flux:text variant="subtle" class="mt-3">This copy is older than this node's own data, so a promotion would resume from this node's own data.</flux:text>
                    @elseif ($this->stale($snapshot['received_at']))
                        <flux:callout icon="clock" variant="warning" class="mt-4">
                            <flux:callout.text>No copy has arrived in the last {{ config('wiretier.node.stale_minutes') }} minutes. Promoting now would lose changes made on the primary since then.</flux:callout.text>
                        </flux:callout>
                    @endif
                @endif
            @endif
        </flux:card>

        {{-- ─── Change role ────────────────────────────────────── --}}
        @if ($helperReady)
            <flux:card>
                @if ($state->isPrimary())
                    @if ($paired)
                        <div class="flex items-center gap-4">
                            <div>
                                <flux:heading>Switch over to the other node</flux:heading>
                                <flux:subheading>Steps this node down, sends a final copy and promotes <span class="font-mono text-xs">{{ $peerHost }}</span>, all in one go. If it can't take over, this node goes back into service.</flux:subheading>
                            </div>
                            <flux:spacer />
                            <flux:button variant="primary" wire:click="confirmSwitchOver">Switch over</flux:button>
                        </div>
                        <flux:separator class="my-6" />
                    @endif
                    <div class="flex items-center gap-4">
                        <div>
                            <flux:heading>Switch this node to standby only</flux:heading>
                            <flux:subheading>Stops ZeroTier here, sends the other node a final copy and takes this node out of service. No controller runs until you promote a node yourself.</flux:subheading>
                        </div>
                        <flux:spacer />
                        <flux:button variant="danger" wire:click="confirmDemote">Switch to standby</flux:button>
                    </div>
                @else
                    <div class="flex items-center gap-4">
                        <div>
                            <flux:heading>Promote this node to primary</flux:heading>
                            <flux:subheading>Brings in the latest copy, starts ZeroTier here and puts this node into service.</flux:subheading>
                        </div>
                        <flux:spacer />
                        <flux:button variant="primary" wire:click="confirmPromote">Promote to primary</flux:button>
                    </div>
                @endif
            </flux:card>
        @endif

        {{-- ─── Commands ───────────────────────────────────────── --}}
        <flux:card class="mt-6">
            <flux:heading>Commands for this machine</flux:heading>
            <flux:subheading class="mb-4">Run in a terminal on this machine. Click a command to copy it.</flux:subheading>

            <div class="space-y-4 text-sm">
                @if ($state->isPrimary() && $peerHost)
                    <div>
                        <flux:text class="mb-1">Send the standby a copy now, with a fresh database dump:</flux:text>
                        <x-command :value="$artisan.' node:replicate --dump'" />
                    </div>
                @endif
                <div>
                    <flux:text class="mb-1">Check the root helper and the ZeroTier service:</flux:text>
                    <x-command value="sudo wiretier-node status" />
                </div>
                @if ($peerHost)
                    <div>
                        <flux:text class="mb-1">Test the SSH connection to the other node:</flux:text>
                        <x-command :value="$sshTest" />
                    </div>
                @endif
                <div>
                    <flux:text class="mb-1">Refresh the root helper after a WireTier upgrade:</flux:text>
                    <x-command :value="'sudo bash '.$script.' update'" />
                </div>
                <div>
                    <flux:text class="mb-1">Issue a new password for this machine's standby sign-in (shown once):</flux:text>
                    <x-command :value="$artisan.' node:init --reset-operator'" />
                </div>
                @if (! $state->isStandalone())
                    <div>
                        <flux:text class="mb-1">
                            @if ($this->operatorTwoFactor)
                                Two-factor is on for this machine's standby sign-in. To replace it:
                            @else
                                Add two-factor to this machine's standby sign-in (recommended; it can promote the node):
                            @endif
                        </flux:text>
                        <x-command :value="$artisan.' node:two-factor'" />
                    </div>
                @endif
                <div>
                    <flux:text class="mb-1">Run the once-a-minute role check now:</flux:text>
                    <x-command :value="$artisan.' node:watch'" />
                </div>
                <div>
                    <flux:text class="mb-1">See why ZeroTier did not start:</flux:text>
                    <x-command value="sudo journalctl -u zerotier-one -n 50 --no-pager" />
                </div>
                @if (! $showSetup)
                    <div>
                        <flux:text class="mb-1">Point this machine at a different second machine (the other machine then needs setting up again):</flux:text>
                        <flux:input wire:model.live.debounce.400ms="peer_address" placeholder="New address" class="max-w-sm mb-2" />
                        @if ($this->peerAddress)
                            <x-command :value="'sudo wiretier-node set-peer '.$this->peerAddress" />
                        @elseif (trim($peer_address) !== '')
                            <flux:text class="!text-red-600">Enter a plain IP address or host name.</flux:text>
                        @endif
                    </div>
                @endif
            </div>
        </flux:card>
    @endif

    {{-- ─── Promote confirmation ───────────────────────────────── --}}
    <flux:modal name="promoteConfirm" focusable class="max-w-lg">
        <flux:heading size="lg">Promote this node to primary?</flux:heading>
        <flux:subheading class="mt-2 mb-4">
            ZeroTier will start here as the controller for every network, and users will be served by this node.
        </flux:subheading>

        @if ($action_error)
            <flux:callout icon="x-circle" variant="danger" class="mb-4">
                <flux:callout.heading>This node was not promoted</flux:callout.heading>
                <flux:callout.text>{{ $action_error }}</flux:callout.text>
            </flux:callout>
        @endif

        @if (! $schedulerRunning)
            <flux:callout icon="exclamation-triangle" variant="warning" class="mb-4">
                <flux:callout.heading>This node has no scheduler running</flux:callout.heading>
                <flux:callout.text>
                    You can still promote it. Until the scheduler is turned on it will send no copies to the other node, and ZeroTier will not start again if this machine reboots.
                </flux:callout.text>
            </flux:callout>
        @endif

        @if ($peer_unreachable)
            <flux:callout icon="exclamation-triangle" variant="danger" class="mb-4">
                <flux:callout.heading>The other node cannot be reached</flux:callout.heading>
                <flux:callout.text>
                    WireTier cannot tell whether it is switched off or only out of contact. If it is still running, two copies of the controller will be live at once.
                    Make sure it is powered off, or that ZeroTier is stopped on it, before you continue.
                </flux:callout.text>
            </flux:callout>
            <flux:checkbox wire:model="confirm_peer_down" label="I have confirmed the other node is not running ZeroTier" class="mb-4" />
        @endif

        <flux:input wire:model="password" type="password" label="Your password" autocomplete="current-password" viewable class="mb-6" />

        <div class="flex justify-end space-x-2">
            <flux:modal.close><flux:button variant="filled">Cancel</flux:button></flux:modal.close>
            <flux:button variant="primary" wire:click="promote">Promote</flux:button>
        </div>
    </flux:modal>

    {{-- ─── Switch over confirmation ───────────────────────────── --}}
    <flux:modal name="switchConfirm" focusable class="max-w-lg">
        <flux:heading size="lg">Switch over to the other node?</flux:heading>
        <flux:subheading class="mt-2 mb-4">
            <span class="font-mono text-xs">{{ $peerHost }}</span> becomes the primary and this node its standby.
            For up to a minute nobody can join a network, be authorised or change anything. You will be signed out here; sign in on the other node with your usual account.
        </flux:subheading>

        @if ($action_error)
            <flux:callout icon="x-circle" variant="danger" class="mb-4">
                <flux:callout.heading>The switchover did not go through</flux:callout.heading>
                <flux:callout.text>{{ $action_error }}</flux:callout.text>
            </flux:callout>
        @endif

        @if ($switch_blockers)
            <flux:callout icon="exclamation-triangle" variant="danger" class="mb-4">
                <flux:callout.heading>The other node is not ready to take over</flux:callout.heading>
                <flux:callout.text>
                    <ul class="list-disc ps-5 space-y-1">
                        @foreach ($switch_blockers as $blocker)
                            <li>{{ $blocker }}</li>
                        @endforeach
                    </ul>
                </flux:callout.text>
            </flux:callout>
        @else
            <flux:input wire:model="password" type="password" label="Your password" autocomplete="current-password" viewable class="mb-6" />
        @endif

        <div class="flex justify-end space-x-2">
            <flux:modal.close><flux:button variant="filled">Cancel</flux:button></flux:modal.close>
            @if (! $switch_blockers)
                <flux:button variant="primary" wire:click="switchOver">Switch over</flux:button>
            @endif
        </div>
    </flux:modal>

    {{-- ─── Demote confirmation ────────────────────────────────── --}}
    <flux:modal name="demoteConfirm" focusable class="max-w-lg">
        <flux:heading size="lg">Switch this node to standby?</flux:heading>
        <flux:subheading class="mt-2 mb-4">
            ZeroTier stops here straight away. Nobody can join a network, be authorised or change anything until a node is promoted.
            You will be signed out and will need this node's standby sign-in to get back in.
        </flux:subheading>

        @if ($action_error)
            <flux:callout icon="x-circle" variant="danger" class="mb-4">
                <flux:callout.heading>This node was not switched to standby</flux:callout.heading>
                <flux:callout.text>{{ $action_error }}</flux:callout.text>
            </flux:callout>
        @endif

        @if ($final_copy_error)
            <flux:callout icon="exclamation-triangle" variant="danger" class="mb-4">
                <flux:callout.heading>The other node did not receive the final copy</flux:callout.heading>
                <flux:callout.text>{{ $final_copy_error }} ZeroTier has been started again and this node is still the primary.</flux:callout.text>
            </flux:callout>
            <flux:checkbox wire:model="without_final_copy" label="Switch to standby anyway; the other node keeps the last copy it received" class="mb-4" />
        @endif

        <flux:input wire:model="password" type="password" label="Your password" autocomplete="current-password" viewable class="mb-6" />

        <div class="flex justify-end space-x-2">
            <flux:modal.close><flux:button variant="filled">Cancel</flux:button></flux:modal.close>
            <flux:button variant="danger" wire:click="demote">Switch to standby</flux:button>
        </div>
    </flux:modal>
</div>
