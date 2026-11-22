<?php

require_once __DIR__ . '/RuntimeDownloader.php';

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
$micro_sha256 = RuntimeDownloader::normalizeDigest(getenv('LOCALZET_PHP_MICRO_SHA256') ?: null);

if (!class_exists(Phar::class, false))
    throw new RuntimeException("Для сборки пакета требуется расширение PHAR");
if (ini_get('phar.readonly'))
    throw new RuntimeException("В конфигурации php включен параметр 'phar.readonly'! Для сборки отключите его или повторите команду с флагом: 'php -d phar.readonly=0 {command}'");
if ($input_stub && !file_exists($input_stub))
    throw new RuntimeException('Файл инициализации (build.phar_stub) не существует');
if ($phar_file && file_exists($phar_file)) unlink($phar_file);
if (!in_array($algorithm, [Phar::MD5, Phar::SHA1, Phar::SHA256, Phar::SHA512, Phar::OPENSSL]))
    throw new RuntimeException('Доступные алгоритмы подписи: Phar::MD5, Phar::SHA1, Phar::SHA256, Phar::SHA512, и Phar::OPENSSL.');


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

echo 'Инициализация бинарника ...';
$php_version = (float)max($php_version, 8.0);
$php_version = (float)min($php_version, 8.2);

$supportZip = class_exists(ZipArchive::class);
$microFilename = $supportZip ? "php-$php_version-micro.zip" : "php-$php_version-micro";
$microFile = __DIR__ . "/$microFilename";

if (!is_file($microFile)) {
    echo "Загрузка $microFilename ...";
    $microUrl = "https://$php_cdn/php/$microFilename";
    RuntimeDownloader::ensureFile($microUrl, $microFile, $micro_sha256);
    RuntimeDownloader::verifyFile($microFile, $micro_sha256);
} else {
    echo "Проверка $microFilename ...";
    RuntimeDownloader::verifyFile($microFile, $micro_sha256);
}
unset($version, $microFilename, $microUrl, $micro_sha256);
