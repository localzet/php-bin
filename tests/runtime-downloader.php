<?php
// Copyright © 2016-2026 Localzet Group. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

require_once __DIR__ . '/../RuntimeDownloader.php';
require_once __DIR__ . '/../RuntimeManifest.php';

if (!extension_loaded('openssl') || !function_exists('pcntl_fork') || !function_exists('proc_open')) {
    fwrite(STDERR, "The runtime downloader tests require OpenSSL, pcntl, and proc_open.\n");
    exit(1);
}

$testDirectory = sys_get_temp_dir() . '/php-bin-runtime-test-' . bin2hex(random_bytes(8));
if (!mkdir($testDirectory, 0700)) {
    throw new RuntimeException('Could not create a private test directory.');
}

$assertions = 0;

function assertTest(bool $condition, string $message): void
{
    global $assertions;
    ++$assertions;
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectRuntimeFailure(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (RuntimeException | InvalidArgumentException) {
        return;
    }

    throw new RuntimeException($message);
}

function createCertificate(string $directory, string $name, string $subjectAltName): array
{
    $certificate = $directory . '/' . $name . '.pem';
    $privateKey = $directory . '/' . $name . '.key';
    $command = [
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
        '-subj', '/CN=' . $name,
        '-keyout', $privateKey,
        '-out', $certificate,
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment',
        '-addext', 'subjectAltName=' . $subjectAltName,
    ];
    $pipes = [];
    $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start OpenSSL to create test certificates.');
    }

    $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);
    if ($status !== 0) {
        throw new RuntimeException('Could not create a test certificate: ' . trim($output));
    }

    chmod($privateKey, 0600);

    return [$certificate, $privateKey];
}

function startTlsServer(string $certificate, string $privateKey, string $headers, string $body, int $delayMicroseconds = 0): array
{
    $context = stream_context_create([
        'ssl' => [
            'local_cert' => $certificate,
            'local_pk' => $privateKey,
            'allow_self_signed' => true,
        ],
    ]);
    $server = stream_socket_server(
        'tcp://127.0.0.1:0',
        $errorCode,
        $errorMessage,
        STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
        $context,
    );
    if (!is_resource($server)) {
        throw new RuntimeException(sprintf('Could not start the test TLS server (%d): %s', $errorCode, $errorMessage));
    }

    $address = stream_socket_get_name($server, false);
    if (!is_string($address)) {
        fclose($server);
        throw new RuntimeException('Could not determine the test TLS server port.');
    }
    $port = (int)substr(strrchr($address, ':'), 1);
    $pid = pcntl_fork();
    if ($pid === -1) {
        fclose($server);
        throw new RuntimeException('Could not fork the test TLS server.');
    }
    if ($pid === 0) {
        $connection = @stream_socket_accept($server, 3);
        if (is_resource($connection)) {
            stream_set_timeout($connection, 1);
            $encrypted = @stream_socket_enable_crypto($connection, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
            if ($encrypted === true) {
                for ($line = 0; $line < 32; ++$line) {
                    $requestLine = @fgets($connection);
                    if (!is_string($requestLine) || $requestLine === "\r\n" || $requestLine === "\n") {
                        break;
                    }
                }
                @fwrite($connection, $headers);
                @fwrite($connection, $body);
                if ($delayMicroseconds > 0) {
                    usleep($delayMicroseconds);
                }
            }
            fclose($connection);
        }
        fclose($server);
        exit(0);
    }

    fclose($server);

    return [$port, $pid];
}

function runDownload(
    RuntimeDownloader $downloader,
    string $certificate,
    string $privateKey,
    string $destination,
    string $expectedSha256,
    string $headers,
    string $body,
    ?string $caFile,
    int $delayMicroseconds = 0,
    ?callable $progress = null,
): void {
    [$port, $pid] = startTlsServer($certificate, $privateKey, $headers, $body, $delayMicroseconds);
    try {
        $downloader->download('127.0.0.1', $port, '/php/runtime.bin', $destination, $expectedSha256, $caFile, $progress);
    } finally {
        pcntl_waitpid($pid, $status);
    }
}

function assertNoTemporaryDownloads(string $directory): void
{
    assertTest(glob($directory . '/.runtime-download-*') === [], 'A failed download left a temporary file.');
}

function runCli(array $command, string $workingDirectory): array
{
    $pipes = [];
    $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $workingDirectory);
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start the build fixture.');
    }

    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);

    return [proc_close($process), $stdout . $stderr];
}

function createBuildFixture(string $directory, string $runtimeFilename, array $runtimes, ?string $runtime): void
{
    if (!mkdir($directory, 0700)) {
        throw new RuntimeException('Could not create a build fixture directory.');
    }

    foreach (['build.php', 'RuntimeDownloader.php', 'RuntimeManifest.php'] as $filename) {
        if (!copy(__DIR__ . '/../' . $filename, $directory . '/' . $filename)) {
            throw new RuntimeException('Could not copy a build fixture file.');
        }
    }
    file_put_contents($directory . '/stub.php', '<?php echo "fixture"; ?>');
    file_put_contents($directory . '/runtime-manifest.json', json_encode([
        'schema_version' => 1,
        'runtimes' => $runtimes,
    ], JSON_THROW_ON_ERROR));
    if ($runtime !== null) {
        file_put_contents($directory . '/' . $runtimeFilename, $runtime);
    }
}

function removeTestDirectory(string $directory): void
{
    foreach (new DirectoryIterator($directory) as $entry) {
        if ($entry->isDot()) {
            continue;
        }

        $path = $entry->getPathname();
        if ($entry->isDir() && !$entry->isLink()) {
            removeTestDirectory($path);
        } else {
            unlink($path);
        }
    }
    rmdir($directory);
}

try {
    [$trustedCertificate, $trustedPrivateKey] = createCertificate($testDirectory, 'trusted', 'IP:127.0.0.1');
    [$wrongHostCertificate, $wrongHostPrivateKey] = createCertificate($testDirectory, 'wrong-host', 'DNS:wrong.invalid');
    $payload = "trusted-runtime\x00payload";
    $digest = hash('sha256', $payload);
    $okHeaders = "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($payload) . "\r\nConnection: close\r\n\r\n";
    $downloader = new RuntimeDownloader(1024, 2.0);
    $progress = [];
    $goodFile = $testDirectory . '/good-runtime.bin';

    runDownload(
        $downloader,
        $trustedCertificate,
        $trustedPrivateKey,
        $goodFile,
        $digest,
        $okHeaders,
        $payload,
        $trustedCertificate,
        progress: static function (int $received, int $total) use (&$progress): void {
            $progress[] = [$received, $total];
        },
    );
    assertTest(file_get_contents($goodFile) === $payload, 'The verified runtime was not installed intact.');
    assertTest(end($progress) === [strlen($payload), strlen($payload)], 'Download progress did not reach the verified content length.');
    RuntimeDownloader::verifyFile($goodFile, $digest);

    $untrustedFile = $testDirectory . '/untrusted.bin';
    expectRuntimeFailure(
        static fn() => runDownload(
            $downloader,
            $trustedCertificate,
            $trustedPrivateKey,
            $untrustedFile,
            $digest,
            $okHeaders,
            $payload,
            null,
        ),
        'The downloader accepted a certificate outside the trusted CA set.',
    );
    assertTest(!file_exists($untrustedFile), 'An untrusted TLS response was saved.');
    assertNoTemporaryDownloads($testDirectory);

    $wrongHostFile = $testDirectory . '/wrong-host.bin';
    expectRuntimeFailure(
        static fn() => runDownload(
            $downloader,
            $wrongHostCertificate,
            $wrongHostPrivateKey,
            $wrongHostFile,
            $digest,
            $okHeaders,
            $payload,
            $wrongHostCertificate,
        ),
        'The downloader accepted a certificate for the wrong host.',
    );
    assertTest(!file_exists($wrongHostFile), 'A wrong-host TLS response was saved.');

    $badHashFile = $testDirectory . '/bad-hash.bin';
    expectRuntimeFailure(
        static fn() => runDownload(
            $downloader,
            $trustedCertificate,
            $trustedPrivateKey,
            $badHashFile,
            str_repeat('0', 64),
            $okHeaders,
            $payload,
            $trustedCertificate,
        ),
        'The downloader accepted a runtime with an unexpected digest.',
    );
    assertTest(!file_exists($badHashFile), 'A runtime with the wrong digest was installed.');
    assertNoTemporaryDownloads($testDirectory);

    $oversizedFile = $testDirectory . '/oversized.bin';
    $oversizedHeaders = "HTTP/1.1 200 OK\r\nContent-Length: 1025\r\n\r\n";
    expectRuntimeFailure(
        static fn() => runDownload(
            new RuntimeDownloader(1024, 2.0),
            $trustedCertificate,
            $trustedPrivateKey,
            $oversizedFile,
            $digest,
            $oversizedHeaders,
            '',
            $trustedCertificate,
        ),
        'The downloader accepted an oversized Content-Length.',
    );
    assertTest(!file_exists($oversizedFile), 'An oversized response created a destination file.');
    assertNoTemporaryDownloads($testDirectory);

    $truncatedFile = $testDirectory . '/truncated.bin';
    $truncatedHeaders = "HTTP/1.1 200 OK\r\nContent-Length: " . (strlen($payload) + 5) . "\r\n\r\n";
    expectRuntimeFailure(
        static fn() => runDownload(
            $downloader,
            $trustedCertificate,
            $trustedPrivateKey,
            $truncatedFile,
            $digest,
            $truncatedHeaders,
            $payload,
            $trustedCertificate,
        ),
        'The downloader accepted a truncated response body.',
    );
    assertTest(!file_exists($truncatedFile), 'A truncated response created a destination file.');
    assertNoTemporaryDownloads($testDirectory);

    $timeoutFile = $testDirectory . '/timeout.bin';
    expectRuntimeFailure(
        static fn() => runDownload(
            new RuntimeDownloader(1024, 0.2),
            $trustedCertificate,
            $trustedPrivateKey,
            $timeoutFile,
            $digest,
            $okHeaders,
            substr($payload, 0, 4),
            $trustedCertificate,
            800_000,
        ),
        'The downloader accepted a response that exceeded its deadline.',
    );
    assertTest(!file_exists($timeoutFile), 'A timed-out response created a destination file.');
    assertNoTemporaryDownloads($testDirectory);

    $tamperedFile = $testDirectory . '/tampered.bin';
    file_put_contents($tamperedFile, 'tampered');
    expectRuntimeFailure(
        static fn() => RuntimeDownloader::verifyFile($tamperedFile, $digest),
        'An existing runtime with the wrong digest was imported.',
    );

    $manifestFile = $testDirectory . '/manifest.json';
    file_put_contents($manifestFile, json_encode([
        'schema_version' => 1,
        'runtimes' => ['runtime.bin' => $digest],
    ], JSON_THROW_ON_ERROR));
    assertTest((new RuntimeManifest($manifestFile))->sha256For('runtime.bin') === $digest, 'The reviewed runtime digest was not loaded.');
    expectRuntimeFailure(
        static fn() => (new RuntimeManifest($manifestFile))->sha256For('missing.bin'),
        'The runtime manifest accepted a missing digest.',
    );

    $runtimeFilename = class_exists(ZipArchive::class) ? 'php-8.2-micro.zip' : 'php-8.2-micro';
    $goodBuildDirectory = $testDirectory . '/good-build';
    createBuildFixture($goodBuildDirectory, $runtimeFilename, [$runtimeFilename => $digest], $payload);
    [$buildStatus, $buildOutput] = runCli(
        [PHP_BINARY, '-d', 'phar.readonly=0', $goodBuildDirectory . '/build.php'],
        $goodBuildDirectory,
    );
    assertTest($buildStatus === 0, 'The builder rejected a local runtime with a reviewed digest: ' . $buildOutput);
    assertTest(
        str_contains($buildOutput, 'Импорт ' . $runtimeFilename),
        'The builder did not accept the local runtime with its reviewed digest: ' . $buildOutput,
    );

    $missingHashDirectory = $testDirectory . '/missing-hash-build';
    createBuildFixture($missingHashDirectory, $runtimeFilename, [], null);
    file_put_contents($missingHashDirectory . '/phar.phar', 'preserve-this-output');
    [$missingHashStatus, $missingHashOutput] = runCli(
        [PHP_BINARY, '-d', 'phar.readonly=0', $missingHashDirectory . '/build.php'],
        $missingHashDirectory,
    );
    assertTest($missingHashStatus !== 0, 'The builder proceeded without a reviewed runtime digest.');
    assertTest(
        file_get_contents($missingHashDirectory . '/phar.phar') === 'preserve-this-output',
        'The builder removed an existing output before validating the runtime manifest.',
    );
    assertTest(
        str_contains($missingHashOutput, 'No reviewed SHA-256'),
        'The builder did not explain that a reviewed runtime digest is required.',
    );

    $tamperedBuildDirectory = $testDirectory . '/tampered-build';
    createBuildFixture($tamperedBuildDirectory, $runtimeFilename, [$runtimeFilename => $digest], 'tampered-runtime');
    file_put_contents($tamperedBuildDirectory . '/phar.phar', 'preserve-this-output');
    [$tamperedBuildStatus] = runCli(
        [PHP_BINARY, '-d', 'phar.readonly=0', $tamperedBuildDirectory . '/build.php'],
        $tamperedBuildDirectory,
    );
    assertTest($tamperedBuildStatus !== 0, 'The builder accepted a tampered existing runtime.');
    assertTest(
        file_get_contents($tamperedBuildDirectory . '/phar.phar') === 'preserve-this-output',
        'The builder removed an existing output before rejecting a tampered runtime.',
    );

    fwrite(STDOUT, sprintf("Runtime downloader checks passed (%d assertions).\n", $assertions));
} finally {
    removeTestDirectory($testDirectory);
}
