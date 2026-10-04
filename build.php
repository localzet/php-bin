<?php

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
    $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
    $client = @stream_socket_client("ssl://$php_cdn:443", $errno, $errstr, 30, STREAM_CLIENT_CONNECT, $context);
    unset($context);

    if (!$client) exit("Ошибка подключения: ($errno) $errstr");

    fwrite($client, "GET /php/$microFilename HTTP/1.1\r\nAccept: text/html\r\nHost: $php_cdn\r\nUser-Agent: localzet/Console\r\n\r\n");
    $file = fopen($microFile, 'w');
    $lastPercent = $bodyLength = 0;
    while (!feof($client)) {
        $buffer = fread($client, 65535);
        if ($buffer === false) exit("Ошибка чтения данных: $php_errormsg");

        if ($bodyLength) fwrite($file, $buffer);
        else if ($pos = strpos($buffer, "\r\n\r\n")) {
            if (!preg_match('/Content-Length: (\d+)\r\n/', $buffer, $match)) exit("Ошибка загрузки php-$php_version-micro.zip");

            $firstLine = substr($buffer, 9, strpos($buffer, "\r\n") - 9);
            if (!str_contains($buffer, '200 '))  exit("Ошибка загрузки php-$php_version-micro.zip, $firstLine");

            $bodyLength = (int)$match[1];
            fwrite($file, substr($buffer, $pos + 4));
        }

        $receiveLength = ftell($file);
        $percent = ceil($receiveLength * 100 / $bodyLength);
        if ($percent != $lastPercent) {
            echo '[' . str_pad('', (int)$percent, '=') . '>' . str_pad('', 100 - (int)$percent) . "$percent%]";
            echo $percent < 100 ? "\r" : "\n";
        }

        $lastPercent = $percent;
        if ($bodyLength && $receiveLength >= $bodyLength) {
            break;
        }
    }
    fclose($file);
    fclose($client);
    unset($client, $lastPercent, $bodyLength);
} else {
    echo "Импорт $microFilename ...";
}
unset($version, $microFilename);