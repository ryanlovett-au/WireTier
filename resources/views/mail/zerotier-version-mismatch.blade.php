<x-mail::message>
# ZeroTier Versions Differ

The two {{ config('app.name') }} nodes are running different versions of ZeroTier.

<x-mail::table>
| Node | ZeroTier |
|:-----|:---------|
| {{ $thisNodeText }} (primary) | {{ $thisVersion }} |
| {{ $otherNodeText }} | {{ $otherVersion }} |
</x-mail::table>

The standby takes over the primary's controller files exactly as they are, so a failover between different versions may not work. Bring both nodes to the same ZeroTier version, the standby first.

This is sent once for each mismatch found. The High Availability page shows the current versions.

<x-mail::button :url="route('node.console')">
High Availability
</x-mail::button>

Thanks,<br>
{{ config('app.name') }}
</x-mail::message>
