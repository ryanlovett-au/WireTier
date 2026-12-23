<?php

namespace App\Mail;

use App\Mail\Concerns\RendersPlainText;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;

class TeamAddedUser extends Mailable
{
    use Queueable, RendersPlainText, SerializesModels;

    public function __construct(
        public string $teamName,
        public array $role,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(
            subject: 'You\'ve been added to a team on '.config('app.name'),
        );
    }

    public function content(): Content
    {
        return new Content(
            markdown: 'mail.team-added-user',
            // The team name is chosen by users, so it goes into the template
            // as inert text (see plainText()).
            with: ['teamNameText' => $this->plainText($this->teamName)],
        );
    }
}
