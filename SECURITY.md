# Security notes

- Treat source archives, recipe files, toolchain manifests, provenance and upstream reports as untrusted data.
- Archive fingerprinting streams bytes only; it never extracts, imports, executes or installs archive contents.
- Build recipe commands are inventoried, never executed.
- No network calls, registry lookups, subprocess execution, signing or package installation are implemented.
- Require explicit tool versions and, where available, tool binary digests. An unpinned version is a nondeterminism warning.
- Compare all source, recipe, toolchain, input and output hashes before calling two builds reproducible.
- A supplied provenance document is not cryptographic attestation. BuildProof cannot prove who ran a build or which machine produced it.
- Nondeterminism checks are heuristic and must not be treated as proof of a hermetic build.
- Upstream ApkProof, SignProof and DependencyProof artifacts are parsed read-only. No upstream files are modified.
- Reports redact URLs, secrets and absolute paths; do not include private credentials in provenance metadata.
- SHA-256 report and audit chains provide integrity checks, not signatures or non-repudiation.
