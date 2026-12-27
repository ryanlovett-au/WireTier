<?php

namespace App\Mail;

use App\Mail\Concerns\RendersPlainText;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Carbon;

/** Sent to the system admins by the primary after repeated wrong sign-in attempts on the standby. */
class StandbySignInFailures extends Mailable
{
    use Queueable, RendersPlainText, SerializesModels;

    public function __construct(
        public string $node,
        public int $attempts,
        public ?string $ip,
        public int $at,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(
            subject: 'Wrong sign-in attempts on the '.config('app.name').' standby',
        );
    }

    public function content(): Content
    {
        return new Content(
            markdown: 'mail.standby-sign-in-failures',
            with: [
                // The node name comes from the machine, so it goes in as inert text.
                'nodeText' => $this->plainText($this->node),
                'when' => Carbon::createFromTimestamp($this->at, config('app.timezone'))->format('j M Y H:i T'),
            ],
        );
    }
}
