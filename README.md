# BuildProof — Repo 8

Offline Python-standard-library verifier for source archive fingerprints, build recipe/toolchain inventory, reproducible output comparisons, build-input drift, provenance records, nondeterminism indicators, and related local evidence.

## Quick start

    python3 -m unittest -v
    python3 -m buildproof fingerprint fixtures/source-archive.txt
    python3 -m buildproof validate fixtures/provenance.json
    python3 -m buildproof compare build-a.json build-b.json
    python3 -m buildproof inputs-diff fixtures/inputs-before.json fixtures/inputs-after.json
    python3 -m buildproof report fixtures/provenance.json --out build-report.json
    python3 -m buildproof verify-report build-report.json
    python3 -m buildproof audit-report build-report.json --audit audit.jsonl
    python3 -m buildproof verify-audit audit.jsonl

## Provenance and reproducibility model

BuildProofProvenance/1 binds a source SHA-256, builder identity, normalized recipe, pinned toolchain inventory, exact input-name/hash manifest, and output SHA-256. Recipe inputs must match the top-level provenance input manifest. BuildProof/1 reports contain validation results, nondeterminism flags, and optional related evidence references.

A reproducibility comparison passes only when source, normalized recipe, normalized toolchain, input names/content hashes, and output digest all match. BuildProof does not run the build or assert that a build was actually executed; it compares evidence supplied by the caller. Source archive hashing reads bytes locally and does not extract or execute archive contents.

## Nondeterminism checks

Flags include timestamps/time-dependent metadata, absolute host paths, non-lexically ordered input manifests, unpinned tool versions, and recipes declaring network access. These are evidence indicators, not a complete hermetic-build proof. Input order is normalized for equality comparisons while original order is separately examined for nondeterminism.

## Read-only evidence correlation

- ApkProof: checks and records the report's artifact SHA-256 and selected existing ZIP/signer fields. It does not infer a source-to-binary relationship.
- SignProof: checks the verdict schema and evidence SHA-256 and records the decision.
- DependencyProof: verifies both the report digest and embedded SBOM digest, then records component count and policy decision.
- All integrations are read-only references; no upstream project is changed.

## Security boundary and limitations

Local/offline only. No network, build execution, package installation, signing, account, secrets, or external service. Source archive fingerprinting does not extract files. Provenance is caller-supplied and not independently attested. Matching output hashes demonstrate byte equality only for the supplied records; they do not prove independent builders or hermetic execution. Nondeterminism detection is heuristic and cannot detect every timestamp, filesystem, locale, kernel, environment, or toolchain influence. Hash-chained reports detect edits relative to a retained head but do not authenticate an author or provide digital signatures.
