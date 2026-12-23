<?php

namespace App\Mail\Concerns;

use Illuminate\Support\HtmlString;

trait RendersPlainText
{
    /**
     * Make a user-supplied value safe to place in a Markdown mail template.
     *
     * Blade's {{ }} escapes HTML but not Markdown, so a team called
     * "[Reset your password](https://evil.example)" would otherwise arrive as
     * a working link in mail sent from this domain. Markdown's own characters
     * are turned into character references, which Markdown shows literally
     * and never treats as formatting, and line breaks are collapsed so the
     * value can't start a new paragraph, heading or list.
     */
    protected function plainText(string $value): HtmlString
    {
        $singleLine = trim((string) preg_replace('/\s+/u', ' ', $value));

        return new HtmlString(strtr(e($singleLine), [
            '\\' => '&#92;',
            '`' => '&#96;',
            '*' => '&#42;',
            '_' => '&#95;',
            '[' => '&#91;',
            ']' => '&#93;',
            '(' => '&#40;',
            ')' => '&#41;',
            '!' => '&#33;',
            '#' => '&#35;',
            '~' => '&#126;',
            '|' => '&#124;',
            ':' => '&#58;',
        ]));
    }
}
