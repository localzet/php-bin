<?php
// Copyright © 2016-2026 Localzet Group. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

// Входные данные
$input_dir = null;
$input_stub = __DIR__ . '/stub.php';

// Параметры PHAR
$phar_file = __DIR__ . '/phar.phar';
$phar_alias = 'project';

// Параметры подписи
$algorithm = Phar::SHA256;
$private_key_file = null;

// Исключения
$exclude_pattern = '#^(?!.*(composer.json|/.github/|/.idea/|/.git/|/.setting/|/runtime/|/vendor-bin/|/build/))(.*)$#';
$exclude_files = [];

// Параметры бинарника
$php_version = 8.2;
$php_cdn = 'static.zorin.cloud';

if (!class_exists(Phar::class, false))
    throw new RuntimeException("Для сборки пакета требуется расширение PHAR");
if (ini_get('phar.readonly'))
    throw new RuntimeException("В конфигурации php включен параметр 'phar.readonly'! Для сборки отключите его или повторите команду с флагом: 'php -d phar.readonly=0 {command}'");
if ($input_stub && !file_exists($input_stub))
    throw new RuntimeException('Файл инициализации (build.phar_stub) не существует');
if (!in_array($algorithm, [Phar::MD5, Phar::SHA1, Phar::SHA256, Phar::SHA512, Phar::OPENSSL]))
    throw new RuntimeException('Доступные алгоритмы подписи: Phar::MD5, Phar::SHA1, Phar::SHA256, Phar::SHA512, и Phar::OPENSSL.');

require_once __DIR__ . '/RuntimeDownloader.php';
require_once __DIR__ . '/RuntimeManifest.php';

$php_version = (float)max($php_version, 8.0);
$php_version = (float)min($php_version, 8.2);
$php_version = number_format($php_version, 1, '.', '');
$supportZip = class_exists(ZipArchive::class);
$microFilename = $supportZip ? "php-$php_version-micro.zip" : "php-$php_version-micro";
$microFile = __DIR__ . "/$microFilename";
$expectedSha256 = (new RuntimeManifest(__DIR__ . '/runtime-manifest.json'))->sha256For($microFilename);
if (is_file($microFile)) {
    RuntimeDownloader::verifyFile($microFile, $expectedSha256);
    echo "Импорт $microFilename ...";
} else {
    echo "Загрузка $microFilename ...";
    $lastPercent = -1;
    $progress = static function (int $received, int $total) use (&$lastPercent): void {
        $percent = (int)floor($received * 100 / $total);
        if ($percent === $lastPercent) {
            return;
        }

        echo '[' . str_pad('', $percent, '=') . '>' . str_pad('', 100 - $percent) . "$percent%]";
        echo $percent < 100 ? "\r" : "\n";
        $lastPercent = $percent;
    };

    try {
        (new RuntimeDownloader())->download(
            $php_cdn,
            443,
            "/php/$microFilename",
            $microFile,
            $expectedSha256,
            null,
            $progress,
        );
    } catch (Throwable $exception) {
        fwrite(STDERR, "Ошибка загрузки $microFilename: {$exception->getMessage()}" . PHP_EOL);
        exit(1);
    }
}

if ($phar_file && file_exists($phar_file)) unlink($phar_file);

echo 'Инициализация PHAR ...';
$phar = new Phar($phar_file, 0, $phar_alias);
unset($phar_file);
$phar->startBuffering();

if ($algorithm === Phar::OPENSSL) {
    if (!file_exists($private_key_file))
        throw new RuntimeException("Если вы выбрали алгоритм Phar::OPENSSL - необходимо задать файл закрытого ключа (build.private_key_file).");

    $private = openssl_get_privatekey(file_get_contents($private_key_file));
    $pkey = '';
    openssl_pkey_export($private, $pkey);
    $phar->setSignatureAlgorithm($algorithm, $pkey);
    unset($private, $pkey, $algorithm, $private_key_file);
} else {
    $phar->setSignatureAlgorithm($algorithm);
    unset($algorithm, $private_key_file);
}

if ($input_dir) {
    echo 'Сбор файлов ...';
    $phar->buildFromDirectory($input_dir, $exclude_pattern);
    foreach (array_unique($exclude_files) as $file) {
        if ($phar->offsetExists($file)) {
            $phar->delete($file);
        }
    }
    echo 'Сбор файлов завершен';
}
unset($input_dir, $exclude_pattern, $exclude_files);

echo 'Запись стартера ...';
$stub = str_replace(['<?php', '?>'], '', file_get_contents($input_stub));
$phar->setStub("#!/usr/bin/env php
<?php
define('IN_PHAR', true);
Phar::mapPhar('$phar_alias');
$stub
__HALT_COMPILER();
");
echo 'Запись стартера завершена';

$phar->stopBuffering();
unset($phar, $stub, $input_stub, $phar_alias);
unset($version, $microFilename, $microFile, $expectedSha256, $progress);
