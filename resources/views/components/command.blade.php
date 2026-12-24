@props(['value'])

{{-- A shell command shown in full, copied to the clipboard on click. --}}
<div {{ $attributes->class('rounded-lg bg-zinc-100 dark:bg-zinc-900 p-3') }}>
    <x-copy-pill class="text-xs font-mono break-all !rounded-md" icon="size-3.5 shrink-0" :value="$value" />
</div>
