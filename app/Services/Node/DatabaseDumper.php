<?php

namespace App\Services\Node;

use App\Providers\NodeServiceProvider;
use Illuminate\Support\Facades\Process;

/**
 * Dumps the main (MySQL or MariaDB) database for the standby, and imports a
 * dump on promotion. Always the main connection, whichever database the app
 * itself is using at the time.
 */
class DatabaseDumper
{
    /** Per-node working tables: not worth copying, and safer left alone. */
    private const SKIPPED_TABLES = ['sessions', 'cache', 'cache_locks', 'jobs', 'job_batches', 'failed_jobs'];

    /** Write a gzipped dump to $path. */
    public function dump(string $path): void
    {
        $config = $this->connection();
        // Unique per run, so two dumps at once can't remove each other's file.
        $unique = bin2hex(random_bytes(6));
        $sql = $path.'.'.$unique.'.sql.tmp';
        $compressed = $path.'.'.$unique.'.tmp';

        if (! is_dir(dirname($path))) {
            mkdir(dirname($path), 0700, true);
        }

        $this->withCredentials($config, function (string $credentials) use ($config, $sql) {
            $command = [
                config('wiretier.node.mysqldump'),
                '--defaults-extra-file='.$credentials,
                '--single-transaction',
                '--quick',
                '--no-tablespaces',
                '--result-file='.$sql,
            ];

            foreach (self::SKIPPED_TABLES as $table) {
                $command[] = '--ignore-table='.$config['database'].'.'.$table;
            }

            $command[] = $config['database'];

            $result = Process::timeout(900)->run($command);

            if ($result->failed()) {
                @unlink($sql);

                throw new NodeException('The database dump failed: '.$this->firstLine($result->errorOutput()));
            }
        });

        try {
            if (! is_file($sql)) {
                throw new NodeException('The database dump produced no output.');
            }

            $this->gzip($sql, $compressed);
            chmod($compressed, 0600);
            rename($compressed, $path);
        } finally {
            @unlink($sql);
            @unlink($compressed);
        }
    }

    /** Replace the main database's contents with the dump at $path. */
    public function import(string $path): void
    {
        if (! is_file($path)) {
            throw new NodeException('There is no database dump to import.');
        }

        $config = $this->connection();
        $sql = $path.'.'.bin2hex(random_bytes(6)).'.import.tmp';

        $this->gunzip($path, $sql);

        try {
            $this->withCredentials($config, function (string $credentials) use ($config, $sql) {
                $input = fopen($sql, 'r');

                try {
                    $result = Process::timeout(1800)->input($input)->run([
                        config('wiretier.node.mysql'),
                        '--defaults-extra-file='.$credentials,
                        $config['database'],
                    ]);
                } finally {
                    fclose($input);
                }

                if ($result->failed()) {
                    throw new NodeException('Importing the database dump failed: '.$this->firstLine($result->errorOutput()));
                }
            });
        } finally {
            @unlink($sql);
        }
    }

    /** @return array the main connection's settings */
    protected function connection(): array
    {
        $name = NodeServiceProvider::primaryConnection();
        $config = config("database.connections.{$name}");

        if (! is_array($config) || ! in_array($config['driver'] ?? null, ['mysql', 'mariadb'], true)) {
            throw new NodeException("Failover copies need a MySQL or MariaDB database (the main connection is \"{$name}\").");
        }

        return $config;
    }

    /**
     * Pass the credentials in a private option file, removed afterwards, so
     * the password never appears on a command line.
     */
    protected function withCredentials(array $config, callable $callback): void
    {
        $file = tempnam(sys_get_temp_dir(), 'wtnode');
        chmod($file, 0600);

        $lines = ['[client]', 'user='.$this->quote((string) $config['username']), 'password='.$this->quote((string) ($config['password'] ?? ''))];

        if (! empty($config['unix_socket'])) {
            $lines[] = 'socket='.$this->quote($config['unix_socket']);
        } else {
            $lines[] = 'host='.$this->quote((string) ($config['host'] ?? '127.0.0.1'));
            $lines[] = 'port='.(int) ($config['port'] ?? 3306);
        }

        file_put_contents($file, implode("\n", $lines)."\n");

        try {
            $callback($file);
        } finally {
            @unlink($file);
        }
    }

    protected function quote(string $value): string
    {
        return '"'.addcslashes($value, '\\"').'"';
    }

    protected function firstLine(string $output): string
    {
        return trim(strtok(trim($output), "\n") ?: 'no details were given');
    }

    protected function gzip(string $from, string $to): void
    {
        $in = fopen($from, 'rb');
        $out = gzopen($to, 'wb6');

        while (! feof($in)) {
            gzwrite($out, (string) fread($in, 1 << 20));
        }

        fclose($in);
        gzclose($out);
    }

    protected function gunzip(string $from, string $to): void
    {
        $in = gzopen($from, 'rb');
        $out = fopen($to, 'wb');
        chmod($to, 0600);

        while (! gzeof($in)) {
            fwrite($out, (string) gzread($in, 1 << 20));
        }

        gzclose($in);
        fclose($out);
    }
}
