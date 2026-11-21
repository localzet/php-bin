<?php
// Copyright © 2016-2026 Localzet Group. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

final class RuntimeDownloader
{
    private const MAX_HEADER_BYTES = 16_384;

    private int $maxBytes;
    private float $timeoutSeconds;

    public function __construct(
        int $maxBytes = 268_435_456,
        float $timeoutSeconds = 120.0,
    ) {
        if ($maxBytes < 1 || !is_finite($timeoutSeconds) || $timeoutSeconds <= 0) {
            throw new InvalidArgumentException('Download limits must be positive.');
        }

        $this->maxBytes = $maxBytes;
        $this->timeoutSeconds = $timeoutSeconds;
    }

    public function download(
        string $host,
        int $port,
        string $path,
        string $destination,
        string $expectedSha256,
        ?string $caFile = null,
        ?callable $progress = null,
    ): void {
        self::validateSha256($expectedSha256);
        self::validateTarget($host, $port, $path);

        if ($caFile !== null && !is_readable($caFile)) {
            throw new RuntimeException('The configured CA file is not readable.');
        }

        $directory = realpath(dirname($destination));
        if ($directory === false || !is_dir($directory) || !is_writable($directory)) {
            throw new RuntimeException('The runtime destination directory is unavailable.');
        }

        $startedAt = hrtime(true);
        $deadline = $startedAt + (int)($this->timeoutSeconds * 1_000_000_000);
        $sslOptions = [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
            'peer_name' => $host,
        ];
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            $sslOptions['SNI_enabled'] = true;
            $sslOptions['SNI_server_name'] = $host;
        }
        if ($caFile !== null) {
            $sslOptions['cafile'] = $caFile;
        }

        $context = stream_context_create(['ssl' => $sslOptions]);
        $connectTimeout = min(30.0, $this->timeoutSeconds);
        $client = @stream_socket_client(
            sprintf('tls://%s:%d', $host, $port),
            $errorCode,
            $errorMessage,
            $connectTimeout,
            STREAM_CLIENT_CONNECT,
            $context,
        );
        if (!is_resource($client)) {
            throw new RuntimeException(sprintf('TLS connection failed (%d): %s', $errorCode, $errorMessage));
        }

        $temporaryFile = null;
        $output = null;

        try {
            $hostHeader = $port === 443 ? $host : sprintf('%s:%d', $host, $port);
            $request = sprintf(
                "GET %s HTTP/1.1\r\nHost: %s\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
                $path,
                $hostHeader,
            );
            $this->writeAll($client, $request, $deadline);

            $contentLength = $this->readContentLength($client, $deadline);
            $temporaryFile = @tempnam($directory, '.runtime-download-');
            if (!is_string($temporaryFile)) {
                throw new RuntimeException('Could not create a temporary runtime file.');
            }
            if (realpath(dirname($temporaryFile)) !== $directory) {
                throw new RuntimeException('The temporary runtime file was created outside its destination directory.');
            }

            $output = @fopen($temporaryFile, 'wb');
            if (!is_resource($output)) {
                throw new RuntimeException('Could not open the temporary runtime file.');
            }
            @chmod($temporaryFile, 0600);

            $received = 0;
            while ($received < $contentLength) {
                $chunk = $this->readChunk($client, min(65_536, $contentLength - $received), $deadline);
                $received += strlen($chunk);
                if ($received > $this->maxBytes) {
                    throw new RuntimeException('The runtime response exceeds the configured size limit.');
                }

                $this->writeAll($output, $chunk, $deadline, false);
                if ($progress !== null) {
                    $progress($received, $contentLength);
                }
            }

            fclose($output);
            $output = null;

            self::verifyFile($temporaryFile, $expectedSha256);
            if (!@rename($temporaryFile, $destination)) {
                throw new RuntimeException('Could not move the verified runtime into place.');
            }
            $temporaryFile = null;
        } finally {
            if (is_resource($output)) {
                fclose($output);
            }
            fclose($client);
            if (is_string($temporaryFile) && is_file($temporaryFile)) {
                unlink($temporaryFile);
            }
        }
    }

    public static function verifyFile(string $path, string $expectedSha256): void
    {
        self::validateSha256($expectedSha256);
        if (!is_file($path)) {
            throw new RuntimeException('The runtime file does not exist.');
        }

        $actualSha256 = hash_file('sha256', $path);
        if (!is_string($actualSha256) || !hash_equals(strtolower($expectedSha256), $actualSha256)) {
            throw new RuntimeException('The runtime SHA-256 does not match the trusted manifest.');
        }
    }

    private static function validateSha256(string $sha256): void
    {
        if (preg_match('/\A[a-f0-9]{64}\z/i', $sha256) !== 1) {
            throw new InvalidArgumentException('A trusted 64-character SHA-256 digest is required.');
        }
    }

    private static function validateTarget(string $host, int $port, string $path): void
    {
        $validIp = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $validDns = preg_match(
            '/\A(?=.{1,253}\z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\z/iD',
            $host,
        ) === 1;
        if (!$validIp && !$validDns) {
            throw new InvalidArgumentException('The runtime host is invalid.');
        }
        if ($port < 1 || $port > 65_535) {
            throw new InvalidArgumentException('The runtime port is invalid.');
        }
        if (preg_match('~\A/[a-zA-Z0-9._/-]+\z~D', $path) !== 1
            || preg_match('~(?:\A|/)\.\.(?:/|\z)~', $path) === 1
        ) {
            throw new InvalidArgumentException('The runtime path is invalid.');
        }
    }

    private function readContentLength($client, int $deadline): int
    {
        $headerBytes = 0;
        $statusLine = $this->readHeaderLine($client, $deadline, $headerBytes);
        $statusLine = rtrim($statusLine, "\r\n");
        if (preg_match('/\AHTTP\/1\.[01] 200(?:[ \t].*)?\z/', $statusLine) !== 1) {
            throw new RuntimeException('The runtime server returned an unsuccessful HTTP status.');
        }

        $contentLength = null;
        while (true) {
            $line = $this->readHeaderLine($client, $deadline, $headerBytes);
            if ($line === "\r\n" || $line === "\n") {
                break;
            }
            if ($line[0] === ' ' || $line[0] === "\t") {
                throw new RuntimeException('Folded HTTP response headers are not accepted.');
            }

            $separator = strpos($line, ':');
            if ($separator === false) {
                throw new RuntimeException('The runtime server returned a malformed HTTP header.');
            }
            $name = strtolower(substr($line, 0, $separator));
            $value = trim(substr($line, $separator + 1));
            if (preg_match('/\A[a-z0-9!#$%&\'*+.^_`|~-]+\z/i', $name) !== 1) {
                throw new RuntimeException('The runtime server returned a malformed HTTP header name.');
            }
            if ($name === 'transfer-encoding') {
                throw new RuntimeException('Chunked runtime responses are not accepted.');
            }
            if ($name !== 'content-length') {
                continue;
            }
            if ($contentLength !== null) {
                throw new RuntimeException('Duplicate Content-Length headers are not accepted.');
            }
            $contentLength = $this->parseContentLength($value);
        }

        if ($contentLength === null) {
            throw new RuntimeException('The runtime response is missing Content-Length.');
        }

        return $contentLength;
    }

    private function parseContentLength(string $value): int
    {
        if (preg_match('/\A[0-9]+\z/', $value) !== 1) {
            throw new RuntimeException('The runtime response has an invalid Content-Length.');
        }

        $normalized = ltrim($value, '0');
        if ($normalized === '') {
            throw new RuntimeException('The runtime response must not be empty.');
        }

        $maximum = (string)$this->maxBytes;
        if (strlen($normalized) > strlen($maximum)
            || (strlen($normalized) === strlen($maximum) && strcmp($normalized, $maximum) > 0)
        ) {
            throw new RuntimeException('The runtime response exceeds the configured size limit.');
        }

        return (int)$normalized;
    }

    private function readHeaderLine($client, int $deadline, int &$headerBytes): string
    {
        $remaining = self::MAX_HEADER_BYTES - $headerBytes;
        if ($remaining < 1) {
            throw new RuntimeException('The runtime response headers exceed the configured limit.');
        }
        $this->setTimeout($client, $deadline);
        $line = @fgets($client, $remaining + 1);
        if (!is_string($line)) {
            $this->throwReadError($client, 'The runtime response ended before its headers were complete.');
        }

        $headerBytes += strlen($line);
        if ($headerBytes > self::MAX_HEADER_BYTES || !str_ends_with($line, "\n")) {
            throw new RuntimeException('The runtime response headers are incomplete or too large.');
        }

        return $line;
    }

    private function readChunk($client, int $length, int $deadline): string
    {
        $this->setTimeout($client, $deadline);
        $chunk = @fread($client, $length);
        if (!is_string($chunk) || $chunk === '') {
            $this->throwReadError($client, 'The runtime response body ended before Content-Length bytes arrived.');
        }

        return $chunk;
    }

    private function writeAll($stream, string $data, int $deadline, bool $setStreamTimeout = true): void
    {
        $offset = 0;
        $length = strlen($data);
        while ($offset < $length) {
            if ($setStreamTimeout) {
                $this->setTimeout($stream, $deadline);
            } elseif ($deadline <= hrtime(true)) {
                throw new RuntimeException('The runtime download exceeded its total deadline.');
            }
            $written = @fwrite($stream, substr($data, $offset));
            if (!is_int($written) || $written < 1) {
                throw new RuntimeException('Could not write the runtime response.');
            }
            $offset += $written;
        }
    }

    private function setTimeout($stream, int $deadline): void
    {
        $remainingNanoseconds = $deadline - hrtime(true);
        if ($remainingNanoseconds <= 0) {
            throw new RuntimeException('The runtime download exceeded its total deadline.');
        }

        $remainingSeconds = $remainingNanoseconds / 1_000_000_000;
        $seconds = (int)$remainingSeconds;
        $microseconds = (int)(($remainingSeconds - $seconds) * 1_000_000);
        if (!@stream_set_timeout($stream, $seconds, $microseconds)) {
            throw new RuntimeException('Could not apply the runtime download timeout.');
        }
    }

    private function throwReadError($stream, string $message): void
    {
        $metadata = stream_get_meta_data($stream);
        if (($metadata['timed_out'] ?? false) === true) {
            throw new RuntimeException('The runtime download exceeded its total deadline.');
        }

        throw new RuntimeException($message);
    }
}
