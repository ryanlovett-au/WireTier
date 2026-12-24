@props(['number', 'title', 'done' => false, 'waiting' => false])

{{-- One numbered step of a setup guide: ticked when done, dimmed while it waits on an earlier step. --}}
<div {{ $attributes->class(['flex gap-4', 'opacity-50' => $waiting]) }}>
    <div class="shrink-0">
        @if ($done)
            <flux:icon name="check-circle" variant="solid" class="size-7 text-green-500" />
        @else
            <div class="size-7 rounded-full border border-zinc-300 dark:border-zinc-600 flex items-center justify-center text-sm font-medium">{{ $number }}</div>
        @endif
    </div>
    <div class="min-w-0 flex-1 pb-2">
        <flux:heading>{{ $title }}</flux:heading>
        @unless ($done)
            <div class="mt-2 space-y-3 text-sm">{{ $slot }}</div>
        @endunless
    </div>
</div>
