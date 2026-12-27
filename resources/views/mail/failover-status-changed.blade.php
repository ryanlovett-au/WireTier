<x-mail::message>
@if ($solved)
# Failover Is Healthy Again

The problems reported earlier by **{{ $nodeText }}** (the {{ $role }}) are gone. There is nothing to do.
@else
# Failover Needs Attention

Reported by **{{ $nodeText }}**, the {{ $role }}:

@foreach ($problemTexts as $problem)
- {{ $problem }}
@endforeach

You will get another email when this is solved, or in a day if it is not.
@endif

<x-mail::button :url="route('node.console')">
High Availability on {{ $nodeText }}
</x-mail::button>

Thanks,<br>
{{ config('app.name') }}
</x-mail::message>
