<?php

namespace App\Mail;

use App\Mail\Concerns\RendersPlainText;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;

/**
 * Sent to the system admins by the primary node when the two failover nodes
 * run different ZeroTier versions.
 */
class ZerotierVersionMismatch extends Mailable
{
    use Queueable, RendersPlainText, SerializesModels;

    public function __construct(
        public string $thisNode,
        public string $thisVersion,
        public string $otherNode,
        public string $otherVersion,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(
            subject: 'ZeroTier versions differ between the '.config('app.name').' nodes',
        );
    }

    public function content(): Content
    {
        return new Content(
            markdown: 'mail.zerotier-version-mismatch',
            // Node names come from the machines, so they go into the
            // template as inert text (see plainText()).
            with: [
                'thisNodeText' => $this->plainText($this->thisNode),
                'otherNodeText' => $this->plainText($this->otherNode),
            ],
        );
    }
}
