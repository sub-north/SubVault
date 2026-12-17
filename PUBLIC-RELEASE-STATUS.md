# Sub Vault public release candidate (not published)

This is a separate test build. Its production profile, application directory, locks, and updater state are distinct from an existing Sub Vault install. This candidate does not migrate anything or copy an existing profile. Use fake credentials in all tests.

The public feed configuration requires a GitHub owner, repository name, pinned numeric repository ID and an RSA public verification key. No GitHub PAT is used. A GitHub release still requires a valid signed manifest and the exact matching package hash. Do not reuse the private feed or its configuration. The build without these inputs has automatic updates disabled.

Remaining public-release gates: audited encrypted native export and self-serve import, live token-free GitHub delivery (including rejecting a bad update), end-to-end rollback, current Sub Search pairing parity against this isolated build, rights clearance, and clean source/asset publication checks. Do not publish or import real passwords until these pass.