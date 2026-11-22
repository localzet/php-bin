<!-- Copyright © 2016-2026 Localzet Group. All rights reserved. -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PHP-BIN

PHP-BIN is a legacy prototype for packaging a PHAR with a small PHP runtime. It is not ready to produce or distribute a standalone application binary.

## Current status

The checked-in build script requires `stub.php`, which is not present. The runtime manifest has no trusted SHA-256 entries, and the current script does not assemble the downloaded runtime and PHAR into a final executable. CI tests the downloader's security boundary; it does not certify a releasable package.

Do not publish or deploy artifacts from this repository until the missing application stub, independently reviewed runtime digests, and final binary assembly have been supplied and verified.

## Runtime download security

The downloader requires HTTPS certificate and hostname verification, a reviewed SHA-256 digest from `runtime-manifest.json`, a maximum response size, a total deadline, and an exact `Content-Length`. It writes to a private temporary file and moves the file into place only after the digest matches. Existing runtime files are checked against the same manifest before import.

Never calculate a trusted digest from the same unverified download used by the build. Obtain it from an independently authenticated release source and review the corresponding version and filename before adding it to the manifest. Until then, the empty manifest intentionally blocks the build.

## Checks

```sh
php -l build.php
php -l RuntimeDownloader.php
php -l RuntimeManifest.php
php -l tests/runtime-downloader.php
php tests/runtime-downloader.php
```

The test runner needs PHP CLI with Phar, OpenSSL, `pcntl`, `proc_open`, and the OpenSSL command-line tool. GitHub Actions runs it on PHP 8.4 and 8.5.

The workflow runs on pushes, pull requests, and manual dispatch. Its token has read-only repository access, and both external actions are pinned to full commit SHAs.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing changes and [`SECURITY.md`](SECURITY.md) to report a vulnerability.

## License

PHP-BIN is distributed under the GNU Affero General Public License v3.0 or later. See [`LICENSE`](LICENSE).
