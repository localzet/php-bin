# Localzet PHP-BIN

This repository contains an unfinished PHAR and PHP micro-runtime builder. It is not a release-ready binary packager: the current tree does not include `stub.php` or a complete runtime assembly workflow.

## Runtime download integrity

Before `build.php` can remove or create a PHAR, set `LOCALZET_PHP_MICRO_SHA256` to the SHA-256 obtained from an independently trusted release manifest. Do not derive the expected digest from the same download response. No runtime digest is shipped in this repository, so the runtime build intentionally fails closed until one is supplied.

The downloader accepts only the existing `https://static.zorin.cloud/php/php-MAJOR.MINOR-micro[.zip]` endpoint, verifies TLS certificates and the hostname, does not follow redirects, caps the response at 256 MiB, checks HTTP status and `Content-Length` when present, and installs the file only after the digest matches. A cached runtime is checked against the same digest before use.

Run the focused checks with:

```sh
php tests/run.php
```

See [README.ru.md](README.ru.md) for Russian documentation.
