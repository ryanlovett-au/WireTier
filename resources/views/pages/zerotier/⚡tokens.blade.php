<?php

use App\Models\AuditLog;
use App\Models\ZerotierNetwork;
use App\Models\ZerotierToken;
use App\Rules\SafeControllerHost;
use App\Services\ZerotierService;
use Livewire\Attributes\Title;
use Livewire\Component;

new #[Title('ZeroTier Controllers')] class extends Component
{
    public $tokens;

    public string $new_name = '';

    public string $new_token = '';

    public string $new_host = 'http://localhost:9993';

    public string $edit_id = '';

    public string $edit_name = '';

    public string $edit_host = '';

    /** A replacement API token; required when the host changes, otherwise optional. */
    public string $edit_token = '';

    public string $delete_id = '';

    public string $delete_name = '';

    /**
     * Checked on every request, not only when the page first loads, so a page
     * left open stops working once the user is no longer a system admin.
     */
    public function boot(): void
    {
        if (! auth()->user()->isAdmin()) {
            abort(403);
        }
    }

    public function mount()
    {
        $this->loadTokens();
    }

    public function loadTokens()
    {
        $this->tokens = ZerotierToken::all();
    }

    public function addToken(): void
    {
        if (! auth()->user()->isAdmin()) {
            return;
        }

        $this->validate([
            'new_name' => 'required|string|max:255',
            'new_token' => 'required|string',
            'new_host' => ['required', 'url:http,https', new SafeControllerHost],
        ]);

        $token = new ZerotierToken;
        $token->name = $this->new_name;
        $token->token = $this->new_token;
        $token->host = $this->new_host;
        $token->save();

        // Test connection and store node address
        $service = new ZerotierService($token);
        $result = $service->testConnection();

        if ($result['success']) {
            $token->node_address = $result['address'];
            $token->save();
            Flux::toast(variant: 'success', heading: 'Token Added', text: 'Connected to ZeroTier node '.$result['address'].' (v'.$result['version'].')');
        } else {
            Flux::toast(variant: 'warning', heading: 'Token Saved', text: 'Token saved but could not connect: '.$result['error']);
        }

        AuditLog::record('token.created', 'token', $token->id, ['name' => $token->name]);

        $this->new_name = '';
        $this->new_token = '';
        $this->new_host = 'http://localhost:9993';
        $this->loadTokens();
    }

    public function testToken($tokenId): void
    {
        if (! auth()->user()->isAdmin()) {
            return;
        }

        $token = ZerotierToken::findOrFail($tokenId);
        $service = new ZerotierService($token);
        $result = $service->testConnection();

        if ($result['success']) {
            $token->node_address = $result['address'];
            $token->is_active = true;
            $token->save();
            Flux::toast(variant: 'success', heading: 'Connected', text: 'Node '.$result['address'].' v'.$result['version'].' - '.($result['online'] ? 'Online' : 'Offline'));
        } else {
            Flux::toast(variant: 'danger', heading: 'Connection Failed', text: $result['error']);
        }

        AuditLog::record('token.tested', 'token', $token->id, [
            'name' => $token->name, 'success' => $result['success'], 'address' => $result['address'] ?? null,
        ]);

        $this->loadTokens();
    }

    public function toggleToken($tokenId): void
    {
        if (! auth()->user()->isAdmin()) {
            return;
        }

        $token = ZerotierToken::findOrFail($tokenId);
        $token->is_active = ! $token->is_active;
        $token->save();

        AuditLog::record('token.toggled', 'token', $token->id, ['name' => $token->name, 'is_active' => $token->is_active]);

        $this->loadTokens();
    }

    public function editTokenModal($tokenId): void
    {
        $token = ZerotierToken::findOrFail($tokenId);
        $this->edit_id = $token->id;
        $this->edit_name = $token->name;
        $this->edit_host = $token->host;
        $this->edit_token = '';
        $this->resetValidation();
        Flux::modal('editTokenModal')->show();
    }

    public function updateToken(): void
    {
        if (! auth()->user()->isAdmin()) {
            return;
        }

        $token = ZerotierToken::find($this->edit_id);

        if (! $token) {
            Flux::modal('editTokenModal')->close();
            Flux::toast(variant: 'danger', heading: 'Error', text: 'That connection no longer exists.');

            return;
        }

        // The saved token is only ever sent to the host it was entered for.
        // Pointing a connection at a different host therefore needs the token
        // typed in again; otherwise anyone able to edit the host could have
        // the stored (write-only) token delivered to a server of their own.
        $hostChanged = rtrim($this->edit_host, '/') !== rtrim((string) $token->host, '/');

        $this->validate([
            'edit_name' => 'required|string|max:255',
            // An address already in use keeps working; only a new one is judged.
            'edit_host' => ['required', 'url:http,https', ...($hostChanged ? [new SafeControllerHost] : [])],
            'edit_token' => [$hostChanged ? 'required' : 'nullable', 'string'],
        ], [
            'edit_token.required' => 'Enter the API token for the new host. The saved token is only used with the host it was entered for.',
        ], [
            'edit_name' => 'name',
            'edit_host' => 'host',
            'edit_token' => 'API token',
        ]);

        $tokenReplaced = $this->edit_token !== '';

        $token->name = $this->edit_name;
        $token->host = $this->edit_host;

        if ($tokenReplaced) {
            $token->token = $this->edit_token;
        }

        $token->save();

        AuditLog::record('token.updated', 'token', $token->id, [
            'name' => $this->edit_name,
            'host' => $this->edit_host,
            'host_changed' => $hostChanged,
            'token_replaced' => $tokenReplaced,
        ]);

        $this->edit_token = '';
        Flux::modal('editTokenModal')->close();
        Flux::toast(variant: 'success', heading: 'Updated', text: 'Token settings updated.');
        $this->loadTokens();
    }

    public function deleteTokenModal($tokenId): void
    {
        $token = ZerotierToken::findOrFail($tokenId);
        $this->delete_id = $token->id;
        $this->delete_name = $token->name;
        Flux::modal('deleteTokenConfirm')->show();
    }

    public function deleteToken(): void
    {
        if (! auth()->user()->isAdmin()) {
            return;
        }

        $networkCount = ZerotierNetwork::where('zerotier_token_id', $this->delete_id)->count();

        if ($networkCount > 0) {
            Flux::toast(variant: 'danger', heading: 'Cannot Delete', text: "This controller has {$networkCount} active network(s). Remove them first.");

            return;
        }

        AuditLog::record('token.deleted', 'token', $this->delete_id, ['name' => $this->delete_name]);

        ZerotierToken::where('id', $this->delete_id)->delete();
        Flux::modal('deleteTokenConfirm')->close();
        Flux::toast(variant: 'success', heading: 'Deleted', text: 'The token has been removed.');
        $this->loadTokens();
    }
}; ?>

<div class="mx-auto max-w-4xl p-6">
        <div class="mb-6">
            <flux:heading size="xl">ZeroTier Controllers</flux:heading>
            <flux:subheading>Connect to your self-hosted ZeroTier instances by adding their API tokens.</flux:subheading>
        </div>

        {{-- Existing Tokens --}}
        @if ($tokens->count() > 0)
        <flux:card class="mb-6">
            <flux:table>
                <flux:table.columns>
                    <flux:table.column>Name</flux:table.column>
                    <flux:table.column>Host</flux:table.column>
                    <flux:table.column>Node Address</flux:table.column>
                    <flux:table.column>Status</flux:table.column>
                    <flux:table.column>Actions</flux:table.column>
                </flux:table.columns>
                <flux:table.rows>
                @foreach ($tokens as $token)
                    <flux:table.row :key="$token->id">
                        <flux:table.cell class="font-medium">{{ $token->name }}</flux:table.cell>
                        <flux:table.cell class="text-xs font-mono">{{ $token->host }}</flux:table.cell>
                        <flux:table.cell class="text-xs font-mono">{{ $token->node_address ?? '-' }}</flux:table.cell>
                        <flux:table.cell>
                            @if ($token->is_active)
                                <flux:badge color="green" size="sm">Active</flux:badge>
                            @else
                                <flux:badge color="zinc" size="sm">Disabled</flux:badge>
                            @endif
                        </flux:table.cell>
                        <flux:table.cell>
                            <div class="flex gap-1">
                                <flux:button size="xs" icon="signal" tooltip="Test Connection" wire:click="testToken('{{ $token->id }}')" />
                                <flux:button size="xs" icon="pencil" tooltip="Edit" wire:click="editTokenModal('{{ $token->id }}')" />
                                <flux:button size="xs" icon="{{ $token->is_active ? 'pause' : 'play' }}" tooltip="{{ $token->is_active ? 'Disable' : 'Enable' }}" wire:click="toggleToken('{{ $token->id }}')" />
                                <flux:button size="xs" icon="trash" tooltip="Delete" variant="danger" wire:click="deleteTokenModal('{{ $token->id }}')" />
                            </div>
                        </flux:table.cell>
                    </flux:table.row>
                @endforeach
                </flux:table.rows>
            </flux:table>
        </flux:card>
        @endif

        {{-- Add New Token --}}
        @if (auth()->user()->isAdmin())
        <flux:card>
            <flux:heading class="mb-4">Add ZeroTier Connection</flux:heading>
            <flux:subheading class="mb-4">
                Enter the API token from your ZeroTier installation. On Linux, this is typically found at <code class="text-xs">/var/lib/zerotier-one/authtoken.secret</code>.
            </flux:subheading>

            <flux:input wire:model="new_name" label="Name" description="A friendly name for this connection" class="mb-4" />
            <flux:input wire:model="new_host" label="Host" description="The ZeroTier API endpoint" class="mb-4" />
            <flux:input wire:model="new_token" label="API Token" type="password" description="The authtoken.secret value" class="mb-4" />

            <div class="flex">
                <flux:spacer />
                <flux:button variant="primary" wire:click="addToken()">Add Connection</flux:button>
            </div>
        </flux:card>
        @endif

        {{-- Edit Modal --}}
        <flux:modal name="editTokenModal" focusable class="w-[400px]">
            <flux:heading size="lg" class="mb-4">Edit Connection</flux:heading>
            <flux:input wire:model="edit_name" label="Name" class="mb-4" />
            <flux:input wire:model="edit_host" label="Host" class="mb-4" />
            <flux:input wire:model="edit_token" label="API Token" type="password" autocomplete="off" description="Leave blank to keep the saved token. Required when the host changes." class="mb-4" />
            <div class="flex justify-end space-x-2">
                <flux:modal.close><flux:button variant="filled">Cancel</flux:button></flux:modal.close>
                <flux:button variant="primary" wire:click="updateToken()">Save</flux:button>
            </div>
        </flux:modal>

        {{-- Delete Confirm --}}
        <flux:modal name="deleteTokenConfirm" focusable class="max-w-sm">
            <div class="text-center">
                <flux:heading size="lg">Delete Connection?</flux:heading>
                <flux:subheading class="mt-2">
                    Are you sure you want to delete <strong>{{ $delete_name }}</strong>? This will also remove all tracked networks for this connection.
                </flux:subheading>
            </div>
            <div class="flex justify-end space-x-2 mt-4">
                <flux:modal.close><flux:button variant="filled">Cancel</flux:button></flux:modal.close>
                <flux:button variant="danger" wire:click="deleteToken">Delete</flux:button>
            </div>
        </flux:modal>
</div>
