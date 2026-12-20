# Threat Model

## Security objective

Inspect untrusted dependency metadata and produce traceable, bounded, explainable evidence without executing project code or package-manager behavior. DTE informs review and policy decisions; it is not a complete software supply-chain attestation system.

## Assets and trust boundaries

- Project manifests and lockfiles are untrusted input. They may be malformed, oversized, deeply nested, or deliberately crafted to stress parser behavior.
- The local advisory and malicious-intelligence databases are operator-provided data. Their provenance is outside DTE's control.
- Online intelligence endpoints are external trust sources. Their responses are untrusted until size, encoding, JSON shape, and request/response correlation checks pass.
- The DTE cache is local, mutable state. Cache entries may be absent, stale, truncated, or corrupt.
- Artifact directories contain local package bytes supplied by the operator. DTE hashes files but does not extract or execute them.

## Adversary capabilities considered

An attacker may modify a manifest/lockfile, introduce an unpinned Git dependency, redirect a package source, omit or falsify integrity fields, introduce a known vulnerable or feed-listed package, supply malformed or duplicate-key JSON/TOML/YAML-like data, use symlinks to expose files outside the project, or attempt to trigger command execution, excessive recursion, or cache corruption. Registry and advisory data may be temporarily unavailable or inconsistent.

## Controls

1. **No package execution:** no package manager is invoked; no dependency is installed, built, imported, or executed; lifecycle scripts and setup hooks are not run.
2. **Bounded parsing:** individual project text inputs are capped at 16 MiB. Advisory and threat feeds are capped at 16 MiB. Intelligence responses are capped at 8 MiB and have request timeouts. Package-manager adapters cap parsed records at 100,000; the assembled scan caps dependencies at 100,000 and edges at 500,000.
3. **Conservative parsing:** standard-library JSON/TOML readers are used for those formats; pnpm/Yarn use narrow lockfile readers rather than general YAML object construction. Cargo and Poetry version/source ambiguity is not resolved by choosing the first candidate. npm prerelease admission is evaluated per OR branch. Malformed inputs surface as adapter warnings/errors.
4. **Project-root confinement:** dependency files are resolved before reading; symlinks that escape the selected project root and non-regular files are rejected. Requirements includes are root-confined, cycle-checked, and bounded by depth and file-count limits.
5. **Artifact confinement:** artifact paths are derived from package identity, must resolve under the supplied artifact directory, and are opened without following a final symlink. Hashing is streamed and bounded.
6. **Strict JSON:** duplicate object keys and NaN/Infinity constants are rejected for manifests, cache entries, and advisory data. OSV records and registry snapshots are shape-validated before use.
7. **Cache isolation:** cache namespaces are validated, namespace symlinks are refused, entries are opened without following symlinks, reads are size/age bounded, and writes use owner-only permissions plus atomic replacement.
8. **Explicit network:** offline mode is the default. Network lookups require `--online`; registry metadata requires the additional `--registry-intel` flag. HTTPS requests are restricted to official intelligence hosts and redirects must remain on the same HTTPS host.
9. **Output redaction:** credential-bearing URL userinfo and common secret query parameters are redacted from reports. Terminal control sequences and untrusted graph labels are escaped.
10. **Validated intelligence:** OSV batch response count and shape are checked; duplicate identical advisory IDs are collapsed and conflicting duplicate IDs are rejected; malformed cache entries are ignored.
11. **Evidence, not assertion:** an intelligence match is labeled as such; a custom registry or install script is a review signal; a missing hash is not called tampering; inactivity is not proof of abandonment.
12. **Separated scoring:** vulnerability severity is excluded from the trust-risk score. Scores are documented heuristics and do not claim probability or maliciousness.
13. **Immutable CI actions:** workflow actions are pinned to commit SHAs.
 
## Non-goals and residual risks

- DTE does not verify release signatures, SLSA provenance, Sigstore attestations, reproducible builds, publisher identity, registry account ownership, or binary behavior.
- Lockfile hash presence is not a byte-level verification. Byte-level verification occurs only when a corresponding local artifact is provided via `--artifact-dir`.
- Requirements-only Python and manifest-only npm/Cargo projects cannot establish transitive resolutions. Unsupported lockfile dialects may be incomplete; warnings must be read.
- A package install script indicator does not prove harmful behavior. DTE intentionally does not execute or fully statically analyze lifecycle scripts.
- The OSV API and operator feeds can be incomplete or incorrect. A clean scan means only that no finding was produced by currently enabled evidence sources and checks.
- Registry maintainer comparisons are based on cached observations, not a verified history of account ownership. PyPI author fields are not a maintainer roster.
- Cache data is not a signed trust root. Operators should protect cache directories and feed files according to local policy.
- Denial-of-service via inputs that remain below configured byte and record ceilings, and platform-specific path edge cases, remains a residual risk. Run untrusted scans under OS-level resource limits for high-assurance environments.

## Operational guidance

Use offline mode in deterministic CI when advisory snapshots are managed centrally. Refresh OSV and registry data in a controlled job, retain the source exports and their checksums, and pass the resulting local data into build scans. Review all parser/intelligence warnings. Treat policy failures as a reason for human investigation, not as a conclusion of compromise.
