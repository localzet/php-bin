<!-- Copyright © 2016-2026 Localzet Group. All rights reserved. -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Security policy

PHP-BIN is a local build prototype and is not ready for production use or artifact distribution.

Read this policy in [Russian](SECURITY.ru.md).

## Reporting a vulnerability

Send a private report to [creator@localzet.com](mailto:creator@localzet.com). Include the affected commit, the build command, and a minimal reproduction. Do not attach runtime keys, license secrets, or production credentials.

## Build inputs

- Run the builder only from a trusted, reviewed source checkout.
- Do not disable TLS certificate or hostname verification.
- Do not add runtime digests computed from the same download connection.
- Keep runtime artifacts out of source control; the repository ignores generated PHAR and micro-runtime files.
- Do not distribute output until the application stub, reviewed runtime manifest, and final binary assembly are complete.
