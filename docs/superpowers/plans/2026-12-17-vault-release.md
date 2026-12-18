# Sub Vault isolated public release candidate
1. Start from the hardened backup and restore candidate. Do not reuse private app storage, updater state, credentials, profile, or build outputs. Do not import live data.
2. Test the updater without sending requests: fixed public repository identity, no Authorization header, canonical download path, and signed package verification. Keep the existing trust checks and do not configure the live feed.
3. Fix the flagged build-time dependencies and validate the exact locked graph. Build an independent executable and worker; run disposable Windows import, crypto and startup tests.
4. Hold publication until supported encrypted export/import, public feed signature and rollback end-to-end, current autofill parity, branding/redistribution rights, and remote release assets are verified.
