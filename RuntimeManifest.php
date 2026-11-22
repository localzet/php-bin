<?php
// Copyright © 2016-2026 Localzet Group. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

final class RuntimeManifest
{
    public function __construct(private string $path)
    {
    }

    public function sha256For(string $filename): string
    {
        $contents = @file_get_contents($this->path);
        if (!is_string($contents)) {
            throw new RuntimeException('The trusted runtime manifest is unavailable.');
        }

        try {
            $manifest = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException('The trusted runtime manifest is invalid JSON.', 0, $exception);
        }

        $sha256 = is_array($manifest)
            && ($manifest['schema_version'] ?? null) === 1
            && isset($manifest['runtimes'])
            && is_array($manifest['runtimes'])
            ? ($manifest['runtimes'][$filename] ?? null)
            : null;
        if (!is_string($sha256) || preg_match('/\A[a-f0-9]{64}\z/i', $sha256) !== 1) {
            throw new RuntimeException(sprintf(
                'No reviewed SHA-256 is configured for %s in the runtime manifest.',
                $filename,
            ));
        }

        return strtolower($sha256);
    }
}
