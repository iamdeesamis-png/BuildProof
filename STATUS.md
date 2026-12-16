# BuildProof status — Repo 8

- Python standard library only; local/offline execution.
- Source archive SHA-256 fingerprinting; no archive extraction.
- Recipe/toolchain inventory and canonical fingerprints.
- Reproducibility comparison: source, recipe, toolchain, input manifest and output hashes.
- Input add/remove/content-change detection.
- Provenance schema validation and recipe/top-level input consistency gate.
- Nondeterminism indicators: timestamps, absolute paths, unstable input ordering, unpinned tools and declared network dependency.
- Read-only ApkProof, SignProof and DependencyProof correlation; DependencyProof report and SBOM digests verified.
- Redacted reports, SHA-256 report digest and hash-chained audit log.
- Synthetic fixtures only; no build commands executed.
- Limitations: caller-supplied provenance is not attested; no hermetic-build guarantee; nondeterminism checks are heuristic; no digital signatures or independent-builder orchestration.
- No network, phone, install, spend, secrets, signup, publication, GitHub, commit or push.
