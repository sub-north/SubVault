# Sub Vault

Sub Vault is a local vault for passwords, authenticator codes, and backup codes. This source candidate is not a supported installer or upgrade. Use disposable data only until release review is complete.

## Build the frontend

From the source directory, run these commands with Bun:

    bun install --frozen-lockfile --ignore-scripts
    bun run lint
    bun run build

The build is written to dist/. To preview it locally, run:

    bun run preview -- --host 127.0.0.1

Do not use a preview server with real vault data.

## Windows source

The native Windows host uses WebView2. The source does not include WebView2 binaries, installation files, or a supported updater feed. The staging script expects the built frontend under site/ and WebView2 x64 loader/managed SDK files beside it in a reviewed staging folder; it exercises an offscreen startup probe with a temporary profile. Do not copy the resulting binaries over an existing Sub Vault installation or reuse its profile for testing.

Device-to-device and file sync are disabled. Windows native file export is unavailable, and a browser download request is not proof of a saved backup. See [Backup and transfer limits](BACKUP-LIMITS.md) for restore, undo, passphrase, and authenticator details. The bundled updater code has no feed configured and is inactive.
