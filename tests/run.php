<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/RuntimeDownloader.php';

function expectSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException($message);
    }
}

function expectFailure(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (Throwable) {
        return;
    }

    throw new RuntimeException($message);
}

/** @return resource */
function streamFor(string $body)
{
    $stream = fopen('php://temp', 'w+b');
    if (!is_resource($stream)) {
        throw new RuntimeException('Could not create the response fixture stream.');
    }

    fwrite($stream, $body);
    rewind($stream);

    return $stream;
}

function expectNoTemporaryFiles(string $directory): void
{
    expectSame([], glob($directory . '/.runtime-*') ?: [], 'A failed download left a temporary file behind.');
}

function expectRejectedResponse(
    string $directory,
    string $filename,
    string $payload,
    array $headers,
    ?string $digest,
    int $maxBytes,
    string $message
): void {
    $stream = streamFor($payload);
    $destination = $directory . '/' . $filename;

    try {
        expectFailure(
            static fn() => RuntimeDownloader::installResponse(
                $stream,
                $headers,
                $destination,
                $digest,
                $maxBytes
            ),
            $message
        );
    } finally {
        fclose($stream);
    }

    expectSame(false, file_exists($destination), 'A rejected runtime payload must not be installed.');
    expectNoTemporaryFiles($directory);
}

$directory = sys_get_temp_dir() . '/php-bin-runtime-tests-' . bin2hex(random_bytes(8));
if (!mkdir($directory, 0700)) {
    throw new RuntimeException('Could not create the test directory.');
}

$validUrl = 'https://static.zorin.cloud/php/php-8.2-micro.zip';
$payload = "trusted runtime\0bytes";
$digest = hash('sha256', $payload);
$destination = $directory . '/runtime.bin';
$successes = 0;

try {
    RuntimeDownloader::validateUrl($validUrl);
    $successes++;

    $contextOptions = RuntimeDownloader::contextOptions();
    expectSame(true, $contextOptions['ssl']['verify_peer'], 'TLS peer verification must be enabled.');
    expectSame(true, $contextOptions['ssl']['verify_peer_name'], 'TLS hostname verification must be enabled.');
    expectSame(0, $contextOptions['http']['follow_location'], 'HTTP redirects must be disabled.');
    $successes++;

    $body = streamFor($payload);
    RuntimeDownloader::installResponse(
        $body,
        ['HTTP/1.1 200 OK', 'Content-Length: ' . strlen($payload)],
        $destination,
        $digest,
        1024
    );
    fclose($body);
    RuntimeDownloader::verifyFile($destination, $digest, 1024);
    expectSame($payload, file_get_contents($destination), 'A correctly signed runtime must be installed unchanged.');
    $successes++;

    $reused = RuntimeDownloader::ensureFile($validUrl, $destination, $digest, 1024);
    expectSame(false, $reused, 'A valid cached runtime should be reused.');
    $successes++;

    expectFailure(
        static fn() => RuntimeDownloader::ensureFile($validUrl, $directory . '/missing.bin', null, 1024),
        'A missing expected digest must be rejected before network access.'
    );
    $malformedDigestPath = $directory . '/malformed-digest.bin';
    expectFailure(
        static fn() => RuntimeDownloader::ensureFile(
            $validUrl,
            $malformedDigestPath,
            'not-a-sha256',
            1024
        ),
        'A malformed expected digest must be rejected before network access.'
    );
    expectNoTemporaryFiles($directory);
    $successes++;

    $plainHttpUrl = 'http://static.zorin.cloud/php/php-8.2-micro.zip';
    $badHostUrl = 'https://static.zorin.cloud.evil.test/php/php-8.2-micro.zip';
    $badPathUrl = 'https://static.zorin.cloud/php/other.zip';
    expectFailure(
        static fn() => RuntimeDownloader::ensureFile(
            $plainHttpUrl,
            $directory . '/bad-url.bin',
            $digest,
            1024
        ),
        'Plain HTTP must be rejected.'
    );
    expectFailure(
        static fn() => RuntimeDownloader::ensureFile(
            $badHostUrl,
            $directory . '/bad-host.bin',
            $digest,
            1024
        ),
        'An unapproved host must be rejected.'
    );
    expectFailure(
        static fn() => RuntimeDownloader::ensureFile(
            $badPathUrl,
            $directory . '/bad-path.bin',
            $digest,
            1024
        ),
        'An unapproved runtime path must be rejected.'
    );
    expectNoTemporaryFiles($directory);
    $successes++;

    expectRejectedResponse(
        $directory,
        'redirect.bin',
        $payload,
        ['HTTP/1.1 302 Found', 'Content-Length: ' . strlen($payload)],
        $digest,
        1024,
        'Redirect responses must be rejected.'
    );
    $successes++;

    expectRejectedResponse(
        $directory,
        'duplicate-length.bin',
        $payload,
        [
            'HTTP/1.1 200 OK',
            'Content-Length: ' . strlen($payload),
            'content-length: ' . strlen($payload),
        ],
        $digest,
        1024,
        'Duplicate Content-Length headers must be rejected.'
    );
    $successes++;

    expectRejectedResponse(
        $directory,
        'declared-oversize.bin',
        $payload,
        ['HTTP/1.1 200 OK', 'Content-Length: 4097'],
        $digest,
        1024,
        'An oversized declared body must be rejected before it is written.'
    );
    $successes++;

    expectRejectedResponse(
        $directory,
        'wrong-digest.bin',
        $payload,
        ['HTTP/1.1 200 OK', 'Content-Length: ' . strlen($payload)],
        str_repeat('0', 64),
        1024,
        'A payload with a different digest must be rejected.'
    );
    $successes++;

    expectRejectedResponse(
        $directory,
        'oversized.bin',
        $payload,
        ['HTTP/1.1 200 OK'],
        $digest,
        4,
        'A body larger than the configured limit must be rejected.'
    );
    $successes++;

    expectRejectedResponse(
        $directory,
        'truncated.bin',
        $payload,
        ['HTTP/1.1 200 OK', 'Content-Length: ' . (strlen($payload) + 1)],
        $digest,
        1024,
        'A body shorter than Content-Length must be rejected.'
    );
    $successes++;

    $unknownLength = streamFor($payload);
    $withoutLength = $directory . '/without-content-length.bin';
    RuntimeDownloader::installResponse($unknownLength, ['HTTP/1.1 200 OK'], $withoutLength, $digest, 1024);
    fclose($unknownLength);
    RuntimeDownloader::verifyFile($withoutLength, $digest, 1024);
    $successes++;

    expectFailure(
        static fn() => RuntimeDownloader::verifyFile($destination, str_repeat('0', 64), 1024),
        'A cached runtime with the wrong digest must be rejected.'
    );
    $successes++;

    $symlink = $directory . '/runtime-link.bin';
    if (!symlink($destination, $symlink)) {
        throw new RuntimeException('Could not create the symlink fixture.');
    }
    expectFailure(
        static fn() => RuntimeDownloader::verifyFile($symlink, $digest, 1024),
        'A symlink must not be accepted as a cached runtime.'
    );
    $successes++;

    echo "Runtime download integrity regressions passed: {$successes} checks.\n";
} finally {
    foreach (glob($directory . '/*') ?: [] as $file) {
        if (is_file($file) || is_link($file)) {
            unlink($file);
        }
    }

    foreach (glob($directory . '/.*') ?: [] as $file) {
        if ($file !== $directory . '/.' && $file !== $directory . '/..' && (is_file($file) || is_link($file))) {
            unlink($file);
        }
    }

    rmdir($directory);
}
