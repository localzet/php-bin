<?php

declare(strict_types=1);

final class RuntimeDownloader
{
    private const HOST = 'static.zorin.cloud';
    private const MAX_BYTES = 268_435_456;

    public static function ensureFile(
        string $url,
        string $destination,
        ?string $expectedSha256,
        int $maxBytes = self::MAX_BYTES
    ): bool {
        $expectedSha256 = self::normalizeDigest($expectedSha256);
        self::validateUrl($url);
        self::validateLimit($maxBytes);

        clearstatcache(true, $destination);
        if (is_file($destination)) {
            self::verifyFile($destination, $expectedSha256, $maxBytes);

            return false;
        }

        $context = stream_context_create(self::contextOptions());
        $input = @fopen($url, 'rb', false, $context);

        if (!is_resource($input)) {
            throw new RuntimeException('Runtime download failed before an HTTP response was received.');
        }

        try {
            /** @var list<string> $http_response_header */
            $headers = $http_response_header ?? [];
            self::installResponse($input, $headers, $destination, $expectedSha256, $maxBytes);
        } finally {
            fclose($input);
        }

        return true;
    }

    /** @param resource $input */
    public static function installResponse(
        $input,
        array $headers,
        string $destination,
        ?string $expectedSha256,
        int $maxBytes = self::MAX_BYTES
    ): void {
        $expectedSha256 = self::normalizeDigest($expectedSha256);
        self::validateLimit($maxBytes);
        [$status, $contentLength] = self::parseHeaders($headers, $maxBytes);

        if ($status !== 200) {
            throw new RuntimeException("Runtime server returned HTTP {$status}.");
        }

        if (!is_resource($input) || !in_array(get_resource_type($input), ['stream', 'persistent stream'], true)) {
            throw new InvalidArgumentException('Runtime response body must be a readable stream.');
        }

        $directory = dirname($destination);
        if (!is_dir($directory) || !is_writable($directory)) {
            throw new RuntimeException('Runtime destination directory is not writable.');
        }

        $temporary = tempnam($directory, '.runtime-');
        if ($temporary === false || dirname($temporary) !== $directory) {
            if (is_string($temporary) && is_file($temporary)) {
                unlink($temporary);
            }

            throw new RuntimeException('Unable to create a temporary runtime file beside the destination.');
        }

        $output = @fopen($temporary, 'wb');
        if (!is_resource($output)) {
            unlink($temporary);
            throw new RuntimeException('Unable to open the temporary runtime file.');
        }

        $installed = false;

        try {
            $hash = hash_init('sha256');
            $received = 0;

            while (!feof($input)) {
                $chunk = @fread($input, 65_536);
                if ($chunk === false) {
                    throw new RuntimeException('Runtime response could not be read completely.');
                }

                if ($chunk === '') {
                    if (feof($input)) {
                        break;
                    }

                    throw new RuntimeException('Runtime response stopped before reaching EOF.');
                }

                $chunkLength = strlen($chunk);
                $received += $chunkLength;

                if ($received > $maxBytes || ($contentLength !== null && $received > $contentLength)) {
                    throw new RuntimeException('Runtime response exceeded its declared or configured size limit.');
                }

                hash_update($hash, $chunk);
                self::writeAll($output, $chunk);
            }

            if ($received === 0) {
                throw new RuntimeException('Runtime response was empty.');
            }

            if ($contentLength !== null && $received !== $contentLength) {
                throw new RuntimeException('Runtime response length did not match Content-Length.');
            }

            $actualSha256 = hash_final($hash);
            if (!hash_equals($expectedSha256, $actualSha256)) {
                throw new RuntimeException('Runtime SHA-256 did not match the trusted expected digest.');
            }

            $flushed = fflush($output);
            $closed = fclose($output);
            $output = null;
            if (!$flushed || !$closed) {
                throw new RuntimeException('Unable to flush the verified runtime to disk.');
            }
            if (!@rename($temporary, $destination)) {
                throw new RuntimeException('Unable to atomically install the verified runtime.');
            }

            $installed = true;
        } finally {
            if (is_resource($output)) {
                fclose($output);
            }

            if (!$installed && is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    public static function verifyFile(string $path, ?string $expectedSha256, int $maxBytes = self::MAX_BYTES): void
    {
        $expectedSha256 = self::normalizeDigest($expectedSha256);
        self::validateLimit($maxBytes);
        clearstatcache(true, $path);

        if (!is_file($path) || is_link($path)) {
            throw new RuntimeException('Cached runtime must be a regular file, not a symlink.');
        }

        $size = filesize($path);
        if ($size === false || $size < 1 || $size > $maxBytes) {
            throw new RuntimeException('Cached runtime has an invalid size.');
        }

        $actualSha256 = hash_file('sha256', $path);
        if (!is_string($actualSha256) || !hash_equals($expectedSha256, $actualSha256)) {
            throw new RuntimeException('Cached runtime SHA-256 did not match the trusted expected digest.');
        }
    }

    public static function validateUrl(string $url): void
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw new InvalidArgumentException('Runtime URL is invalid.');
        }

        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower((string)($parts['host'] ?? ''));
        $path = (string)($parts['path'] ?? '');

        if (
            $scheme !== 'https'
            || $host !== self::HOST
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || (isset($parts['port']) && $parts['port'] !== 443)
            || !preg_match('#^/php/php-[0-9]+\.[0-9]+-micro(?:\.zip)?$#D', $path)
        ) {
            throw new InvalidArgumentException('Runtime URL must use the approved HTTPS host and runtime path.');
        }
    }

    /** @return array{http: array<string, mixed>, ssl: array<string, mixed>} */
    public static function contextOptions(): array
    {
        return [
            'http' => [
                'method' => 'GET',
                'protocol_version' => 1.1,
                'header' => "User-Agent: localzet/php-bin\r\nConnection: close\r\n",
                'timeout' => 30,
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 0,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => self::HOST,
                'allow_self_signed' => false,
                'SNI_enabled' => true,
            ],
        ];
    }

    public static function normalizeDigest(?string $digest): string
    {
        if (!is_string($digest) || !preg_match('/\A[a-f0-9]{64}\z/i', $digest)) {
            throw new InvalidArgumentException(
                'Set LOCALZET_PHP_MICRO_SHA256 to the independently verified SHA-256 of the runtime.'
            );
        }

        return strtolower($digest);
    }

    private static function validateLimit(int $maxBytes): void
    {
        if ($maxBytes < 1 || $maxBytes > self::MAX_BYTES) {
            throw new InvalidArgumentException('Runtime size limit must be between 1 byte and 256 MiB.');
        }
    }

    /** @param list<string> $headers @return array{int, int|null} */
    private static function parseHeaders(array $headers, int $maxBytes): array
    {
        $status = null;
        $contentLength = null;
        $foundContentLength = false;

        foreach ($headers as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d{3})(?:\s|$)/i', trim($line), $matches)) {
                $status = (int)$matches[1];
                continue;
            }

            $separator = strpos($line, ':');
            if ($separator === false || strtolower(trim(substr($line, 0, $separator))) !== 'content-length') {
                continue;
            }

            if ($foundContentLength) {
                throw new RuntimeException('Runtime response contains duplicate Content-Length headers.');
            }

            $value = trim(substr($line, $separator + 1));
            if (!preg_match('/\A[0-9]{1,12}\z/', $value)) {
                throw new RuntimeException('Runtime response contains an invalid Content-Length header.');
            }

            $contentLength = (int)$value;
            if ($contentLength < 1 || $contentLength > $maxBytes) {
                throw new RuntimeException('Runtime response Content-Length is outside the configured limit.');
            }

            $foundContentLength = true;
        }

        if ($status === null) {
            throw new RuntimeException('Runtime response did not include an HTTP status line.');
        }

        return [$status, $contentLength];
    }

    /** @param resource $output */
    private static function writeAll($output, string $chunk): void
    {
        $offset = 0;
        $length = strlen($chunk);

        while ($offset < $length) {
            $written = fwrite($output, substr($chunk, $offset));
            if ($written === false || $written === 0) {
                throw new RuntimeException('Unable to write the runtime response completely.');
            }

            $offset += $written;
        }
    }
}
