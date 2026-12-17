# Backup and transfer limits

This source candidate has not been approved for use with real passwords. It is not an update for an existing installation.

- Native desktop: the host blocks downloads. The encrypted backup download button is disabled. An old timestamp is not proof that a backup exists.
- Browser: the backup button requests an encrypted file download. The app cannot confirm a save and does not reset backup counters. Check the file and verify it before relying on it.
- Existing unlocked vault: select a backup from the same vault, encrypted with the same underlying vault key. The app authenticates and validates it before asking to replace entries and folders. It preserves local keys, biometrics, trusted-device metadata, and local policy. The swap and encrypted rollback record are written in one IndexedDB transaction. After unlocking again, choose **Undo last restore** before the next vault edit. This is one-step rollback, not a permanent backup.
- First setup: select a backup and enter its original master passphrase. A valid file cannot overwrite an existing vault during setup. Device pairing, biometrics, hints, and device-local settings are not imported. Verify your recovery key separately: passphrase verification cannot test an independent recovery key. Recovery-key-only import during first setup is not supported.
- Backup files are limited to 32 MiB. Restores require the supported v1 fields, authenticated payload, bounded iteration counts and a compatible IndexedDB environment. The legacy Tauri wrapper is not shipped or supported.
- Device sync is unavailable. This candidate does not pair via WebRTC or exchange transfer files and does not generate or store sync private keys. It does not migrate or delete legacy key records. Authenticator QR text import remains available; native camera permission is not enabled.
- No private signing key, feed credential, prebuilt executable, runtime profile or hosted update service is included. Do not publish a private updater feed or point a public build at a private account.

- Newly generated word-based passphrases use nine independent random choices from 168 distinct words plus a two-digit suffix. Existing credentials are unchanged. Typed phrases show length only, not a strength guarantee.
- The updater has no repository identity or public signing key configured. Automatic updates and updater recovery are inactive in this source build.
