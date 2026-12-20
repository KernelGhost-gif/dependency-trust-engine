# Architecture

## Pipeline

1. **Discovery** selects known adapters from files at the project root. If multiple JS lockfiles exist, the precedence is pnpm, npm, then Yarn to avoid merging competing resolutions.
2. **Parsing** converts the selected lockfile/manifest into `Dependency` nodes and `Edge` relationships. Adapter record ceilings and whole-scan dependency/edge ceilings bound work; Poetry and Cargo ambiguities are surfaced rather than guessed. Each adapter is read-only and receives a `Path`; it cannot invoke a package manager through the adapter contract.
3. **Graph assembly** merges package identities, normalizes each ecosystem's root to one synthetic root, then runs a breadth-first traversal to assign depth and direct/transitive status. Unreachable lock entries are marked as such rather than silently classified as direct.
4. **Evidence checks** inspect integrity field shape, supplied local artifact bytes, Git pinning, registry identity, package lifecycle-script declarations, and direct declarations without resolved versions.
5. **Intelligence enrichment** matches offline OSV records and (only in online mode) sends deduplicated batches of exact package/version queries to OSV. Optional registry intelligence is a separate flag.
6. **Scoring and policy** aggregate trust evidence independently from vulnerability severity. Policy evaluation consumes the evidence and configured thresholds; it does not change source evidence.
7. **Serialization** emits human reports, DTE JSON, SARIF 2.1.0, CycloneDX 1.5, DOT, or Mermaid output.

## Main modules

- `models.py`: dependency, edge, evidence, advisory, parsed-project, and scan models.
- `adapters/`: Cargo, npm, pnpm, Yarn, and Python parsers. `register_adapter` supports explicit in-process extension.
- `versioning.py`: conservative SemVer/PEP 440-like comparison primitives, OR-branch-aware npm prerelease admission, partial Cargo caret handling, and OSV event-boundary matching.
- `advisories.py`: OSV/offline feed loading, registry metadata, request validation, and threat-feed matching.
- `cache.py`: namespaced JSON cache with expiry and atomic writes.
- `engine.py`: graph construction, evidence generation, artifact hashing, diffing, and risk scores.
- `policy.py`: policy parsing and gate results.
- `report.py`: SARIF, CycloneDX, and Markdown exporters.
- `cli.py`: command line interface.

## Identity and graph model

A package identity is derived from ecosystem, package name, resolved version, and source. This preserves multiple versions and multiple registries in one dependency tree. Edges connect a synthetic project root or a dependency node to its child package. Depth is the shortest edge distance from the root; direct packages have depth one. Packages unreachable from the synthetic root are retained for inventory completeness and marked as unreachable.

## Evidence model

Each evidence record contains a package identity, kind, title, detail, source, confidence, severity, and a recommendation. Optional advisory ID and CVSS-like score are retained when supplied. Evidence is deliberately inspectable; reports avoid a single opaque verdict.

## Risk score

The score uses only trust/integrity/release/source evidence. It does not include vulnerability evidence. The implementation's signal weights and aggregation function are in `engine.py`. The score is intended for triage ranking and transparent policy thresholds, not as a probability of compromise.

## Extensibility

Adapters return `ParsedProject` with `Dependency` and `Edge` objects. `register_adapter` validates the minimal adapter interface; the scanner does not auto-load third-party Python entry points. A custom adapter can be injected through `scan_project(..., adapters=...)`.
