<!-- Copyright © 2016-2026 Localzet Group. All rights reserved. -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Contributing

PHP-BIN is a prototype, not a release-ready packager. Contributions that restore the missing application stub, provide authenticated runtime digests, and complete final binary assembly should include design notes and executable tests.

## Before opening a pull request

Run the checks listed in [`README.md`](README.md): PHP syntax checks and `php tests/runtime-downloader.php`. Add a regression case for any changed behavior and update the English and Russian documentation together.

Never disable TLS identity checks, commit downloaded runtime binaries, or add a digest taken from the same unverified download. Do not include private signing keys, license secrets, credentials, or generated artifacts.

Source comments should be short and explain non-obvious behavior. The project is licensed under AGPL-3.0-or-later; see [`LICENSE`](LICENSE).
