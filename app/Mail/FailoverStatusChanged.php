<?php

namespace App\Mail;

use App\Mail\Concerns\RendersPlainText;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;

/** Sent to the system admins by either failover node when something needs attention, and once it is solved. */
class FailoverStatusChanged extends Mailable
{
    use Queueable, RendersPlainText, SerializesModels;

    /** @param  list<string>  $problems */
    public function __construct(
        public string $node,
        public string $role,
        public array $problems,
        public bool $solved = false,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(
            subject: config('app.name').($this->solved ? ' failover is healthy again' : ' failover needs attention'),
        );
    }

    public function content(): Content
    {
        return new Content(
            markdown: 'mail.failover-status-changed',
            // Names and error messages come from the machines, so they go
            // into the template as inert text (see plainText()).
            with: [
                'nodeText' => $this->plainText($this->node),
                'problemTexts' => array_map(fn ($problem) => $this->plainText($problem), $this->problems),
            ],
        );
    }
}
