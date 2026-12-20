# Dependency Trust Engine (DTE)

Dependency Trust Engine is an offline-first, explainable dependency intelligence CLI. It parses dependency manifests and lockfiles, builds a graph, checks integrity metadata, evaluates OSV advisories, records package-source and release evidence, and emits JSON, SARIF, DOT/Mermaid graphs, Markdown reports, and CycloneDX inventories.

DTE is not just a CVE scanner. Vulnerability severity and package trust risk are reported independently. Evidence is attached to a package, includes a source and confidence, and carries a concrete review recommendation. Missing data is never treated as proof that a package is malicious.

## Install

Requirements: Python 3.11 or newer. The runtime uses the Python standard library only.

```bash
python -m pip install .
dte --help
```

For a source checkout without installation:

```bash
PYTHONPATH=src python -m dte --help
```

DTE does not install, resolve, build, import, or execute packages from the project being analyzed. It does not run `npm install`, Cargo, pip, Poetry, Yarn, pnpm, setup hooks, or package lifecycle scripts.

## Quick start

```bash
# Offline by default; reads the current project
 dte scan .

# JSON scan and SARIF report
 dte scan . --format json -o dte-scan.json
 dte report . --format sarif -o dte.sarif

# Graphs and an interoperable CycloneDX inventory
 dte graph . --format mermaid -o dependencies.mmd
 dte inventory . -o bom.json

# Package details, cross-release comparison, and policy gate
 dte inspect lodash --project .
 dte diff ./release-old ./release-new --format json -o dependency-diff.json
dte policy check . --policy examples/policy.toml
```

`scan`, `audit`, and `report` inspect the same project. `audit` is a full human-readable scan alias; `report` defaults to Markdown. `dte policy check` returns exit code 1 when a configured blocking condition is present and 2 for an input/runtime error.

### Explicit online intelligence

Network access is disabled by default. `--online` permits HTTPS requests to OSV for missing advisory-cache entries. Registry metadata checks require both `--online` and `--registry-intel`:

```bash
dte scan . --online
dte audit . --online --registry-intel
```

The OSV endpoint is `https://api.osv.dev/v1/querybatch`. npm release metadata is read from `https://registry.npmjs.org/`; PyPI metadata is read from `https://pypi.org/pypi/`. Responses are size-limited, parsed as JSON, checked for expected response shapes, and cached with atomic file replacement. Online queries are restricted to the official OSV, npm, and PyPI HTTPS hosts; redirects must remain on the same HTTPS host. Credential-bearing URL userinfo and common secret query parameters are redacted from machine and human output. Failed online lookups are reported as warnings; a network failure is not interpreted as a clean result.

Default cache location: `~/.cache/dte`. Override with `--cache-dir`. Cache entries expire after seven days; invalid or oversized entries are ignored with a warning. Cache file reads refuse symlinks, cache namespaces are validated, and newly written cache files use owner-only permissions.

### Offline advisory database

An offline OSV export may be supplied as an object with a `vulns` array or as an array of OSV advisory records:

```bash
dte scan . --advisories ./osv-export.json
```

DTE matches package ecosystem, normalized package name, resolved version, explicit affected versions, and OSV introduced/fixed/last-affected/limit ranges. Duplicate identical advisory IDs are collapsed; conflicting duplicate IDs are rejected. Fixed versions and affected ranges are included in vulnerability evidence when the advisory supplies them. References containing exploit/PoC indicators are surfaced as unvalidated exploit-related references, not as proof that exploitation occurred.

### Local malicious-package intelligence

No built-in malicious-package blacklist is shipped. Organizations can provide a provenance-controlled feed:

```bash
dte scan . --malicious-intel ./threat-feed.json
```

Schema:

```json
{
  "packages": [
    {
      "ecosystem": "npm",
      "name": "example-package",
      "versions": ["1.2.3"],
      "ranges": [">=1.2.0,<1.3.0"],
      "source": "Internal incident feed / ticket URL",
      "confidence": "medium",
      "severity": "high",
      "evidence": "Exact package/version match and the underlying reason."
    }
  ]
}
```

`versions` and `ranges` are optional. `versions` selects exact resolved versions; `ranges` accepts DTE's conservative common version-specifier subset. Omitting both matches all versions of that exact package and ecosystem. PyPI names use PEP 503 normalization. A match is reported as a threat-intelligence match with the supplied source and evidence. DTE does not independently validate feed provenance and does not convert a match into an unqualified claim that the package is malicious.

### Byte-level artifact verification

A lockfile hash can be structurally checked without downloading anything. To verify that a local archive actually matches its lockfile hash, supply an artifact directory:

```bash
dte scan . --artifact-dir ./artifacts
```

Expected paths are `npm/<package>/<version>.tgz`, `cargo/<name>-<version>.crate`, or `PyPI/<normalized-name>/<version>.artifact`. For scoped npm packages the path is `npm/@scope/name/<version>.tgz`. The artifact path is confined to the supplied artifact directory. Hashing is streamed; package contents are never extracted or executed. If no artifact is present, DTE reports that the recorded hash was not byte-verified rather than claiming successful verification.

## Supported dependency inputs

| Ecosystem / tool | Inputs | Graph coverage |
|---|---|---|
| Rust / Cargo | `Cargo.lock`, `Cargo.toml` | Lockfile package dependencies and manifest direct declarations; manifest-only projects are direct-only |
| npm | `package-lock.json` v1/v2/v3, `npm-shrinkwrap.json`, `package.json` | v2/v3 package paths and v1 nested dependency maps |
| pnpm | `pnpm-lock.yaml` | Common v6-v9 importer/package/snapshot structures |
| Yarn | `yarn.lock` Classic and common Berry records | Selectors, package versions, dependencies, resolutions/checksums |
| Python / Poetry | `poetry.lock`, `pyproject.toml` | Locked package records and dependency tables |
| Python / pip | `requirements*.txt`, `pyproject.toml` | Direct declarations and hashes; no transitive resolution without a supported lockfile |

The YAML readers for pnpm and Yarn intentionally parse the package-manager lockfile structures DTE needs; they are not general YAML interpreters. Unusual or newly introduced lockfile layouts may produce warnings or incomplete edges. DTE will not silently claim that an unparsed graph is complete.

For requirements files, direct references, common version specifiers, hashes, continuations, and recursive local `-r` / `--requirement` includes are recognized. Include traversal is confined to the project root, detects cycles, and is capped at eight nested levels and 128 files. Duplicate resolved declarations are collapsed with a warning. Environment markers are retained as declaration context but are not evaluated against every target platform. Pip requirements without a resolved lockfile cannot establish transitive dependencies.

### Extending ecosystems

Adapters expose `name`, `ecosystem`, `detect(root)`, and `parse(root) -> ParsedProject`. Register an adapter explicitly; DTE does not auto-import entry points or arbitrary plugin code:

```python
from dte.adapters import DEFAULT_ADAPTERS, register_adapter
from dte.engine import scan_project

register_adapter(DEFAULT_ADAPTERS, MyAdapter())
result = scan_project(".", adapters=DEFAULT_ADAPTERS)
```

The adapter interface and graph models are in `src/dte/adapters/base.py` and `src/dte/models.py`.

## CLI reference

```text
dte scan [path] [--online] [--registry-intel] [--advisories FILE]
         [--malicious-intel FILE] [--artifact-dir DIR] [--format human|json|sarif|inventory|markdown]
dte graph [path] [--format dot|mermaid|json]
dte inspect <package> [--project PATH] [--online] [--registry-intel] [--artifact-dir DIR] [--format human|json] [-o FILE]
dte diff <old-project> <new-project> [--online] [--registry-intel] [--artifact-dir DIR] [--malicious-intel FILE] [--format human|json] [-o FILE]
dte audit [path] [scan options]
dte policy check [path] [--policy FILE] [scan options]
dte report [path] [--format human|json|sarif|inventory|markdown]
dte inventory [path]
```

`dte diff` reports added/removed packages, version changes (including large major-version jumps), same-name/same-version source changes, integrity-hash changes, and direct/dev/optional/depth relationship changes. It does not assume that a version jump, hash change, relationship change, or registry change is malicious; each is a review signal.

JSON scan output includes the dependency inventory, edges, evidence, warnings, and per-package trust scores. SARIF is intended for code-scanning ingestion. `inventory` emits CycloneDX 1.5 JSON including component relationships, hashes when recorded, and known OSV vulnerability records.

## Scoring and interpretation

DTE keeps two dimensions separate:

- **Vulnerability severity** comes from OSV advisory scoring when supplied. It describes the advisory, not the trustworthiness of a package or maintainer.
- **Trust risk score** is a heuristic evidence score on a 0–100 scale. It excludes vulnerability findings. The score is the strongest trust signal plus 25% of the remaining signal weights, capped at 100. Current signal weights are defined in `src/dte/engine.py` and each result carries the contributing signals and an explanation.

Trust bands: 0 = none, 1–34 = low, 35–59 = medium, 60–79 = high, 80–100 = critical. Scores are not probabilities, do not measure exploitability, and must not replace review of the actual evidence. A custom registry is a low-weight identity check, not an assertion of maliciousness. An install hook is noted but never executed. A release gap of two years is an inactivity indicator, not proof that a project is abandoned.

Confidence describes the strength of the evidence source/observation, not certainty that an adverse event occurred. The policy gate is separately configurable in TOML; the default policy blocks critical/high vulnerabilities, integrity mismatches, local malicious-intelligence matches, unpinned Git dependencies, and scores above the configured trust-risk threshold.

## Data sources

- OSV advisories: online querybatch API or an operator-supplied offline OSV JSON export.
- npm registry metadata: package maintainers, version timestamps, and latest version when online registry intelligence is enabled.
- PyPI project metadata: author metadata, release timestamps, and latest version when online registry intelligence is enabled.
- Lockfile/manifest evidence: package identity, resolved version, source, checksums/integrity, graph edges, and direct/transitive status.
- Operator-supplied malicious-package intelligence: local JSON feed only.

Registry maintainer data is observational. DTE can compare the current npm maintainer roster/PyPI author field with a previous cached observation, but this is not an authoritative ownership-change history. Release signatures, Sigstore provenance, npm package attestation verification, maintainer identity authentication, and registry account compromise are not independently validated in this release.

## Security model and limitations

See [Threat Model](docs/THREAT_MODEL.md), [Architecture](docs/ARCHITECTURE.md), and [Supported Formats](docs/SUPPORTED_FORMATS.md). The scanner treats project files as untrusted input, confines symlink-resolved inputs to the scan root, limits file/feed/response sizes, rejects duplicate JSON keys and non-standard numeric constants, validates graph edges, avoids package-manager subprocesses, and never evaluates package scripts. Report files are written through an atomic same-directory replacement. Online mode is opt-in and HTTPS-only. A lockfile is evidence of a selected resolution; it is not proof that the publisher, build, registry, or binary artifact is trustworthy.

## Development and tests

```bash
PYTHONPATH=src python -m compileall -q src
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m dte scan fixtures/benign --format json
PYTHONPATH=src python -m dte scan fixtures/synthetic-risk --advisories fixtures/synthetic-risk/osv.json
```

The assurance suite adds 1,281 generated, separately named boundary cases and 22 focused parser, prerelease, graph-resolution, and resource-cap regressions. Generated cases span version ranges, OSV intervals, precedence, PURLs, URL redaction, cache namespaces, policy thresholds, artifact traversal, and digest verification. Existing tests also cover benign and synthetic-risk projects, direct/transitive relationships, all supported package-manager parsers, offline network isolation, malformed inputs, and a 10,000-node graph traversal. See [Assurance Matrix](docs/ASSURANCE.md). CI runs on Python 3.11–3.13 without installing target-project dependencies.

## License

GNU General Public License v3.0. The existing `LICENSE` file is retained unchanged.
