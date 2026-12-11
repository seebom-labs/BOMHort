# Cryptography inventory fixture

`declared-crypto.json` is a small, synthetic CycloneDX CBOM with one software
component, one classical algorithm, one post-quantum algorithm, and a
certificate referencing the classical algorithm. It is for parser and UI
demonstrations only; it does not describe a real project or deployment.

Copy it into the configured SBOM source directory to ingest it. The
`/cryptography` page shows declarations from ingested documents; it does not
infer runtime use or cryptographic readiness.
