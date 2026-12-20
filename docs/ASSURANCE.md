# Assurance Matrix

This document describes the deterministic regression surface of the test suite. The generated suite installs **1,281 individually named unittest methods** from fixed, reproducible input vectors. It does not claim to validate external publisher identities, signatures, or every ecosystem's complete version-specifier grammar.

## Generated case inventory

| Family | Cases | Coverage |
|---|---:|---|
| npm wildcard ranges | 250 | Ten major versions across 25 minor versions; lower/upper boundaries and neighboring ranges |
| Caret ranges | 200 | Non-zero major ranges and zero-major/zero-minor bounds |
| Tilde ranges | 200 | Ten major versions across 20 minor versions; inclusive lower and exclusive upper bounds |
| Comparator sets | 160 | Whitespace-separated >= and < constraints with lower/interior/upper checks |
| OSV intervals | 120 | Introduced/fixed event intervals, exclusive fixed boundary and pre-introduction versions |
| npm prerelease admission | 50 | Stable ranges exclude prereleases; prerelease comparators admit the same release tuple |
| Version precedence | 30 | Numeric prerelease identifiers, alpha/beta/rc, SemVer -dev, PEP 440 .dev, epochs and build metadata |
| PURL encoding | 30 | Scoped names, slash namespaces, Unicode, reserved characters and encoded version metadata |
| URL redaction | 30 | Thirty sensitive query-key variants, userinfo removal and preservation of non-secret query fields |
| Cache namespaces | 60 | Thirty valid namespaces round-trip; thirty invalid namespaces fail closed |
| Policy score thresholds | 51 | Every integer score from 0 through 50 is accepted with its exact value |
| Artifact traversal | 50 | Twenty-five package-name and twenty-five version path-escape cases |
| SHA-256 integrity | 50 | Fifty exact digest matches and deliberate mismatches |
| **Total** | **1,281** | **Each case is a separate test method** |

## Focused correctness regressions

Twenty-two additional tests cover branch-specific npm prerelease range admission, SemVer/Python dev-release distinction, partial Cargo caret bounds, spaced comparator tokens, invalid PEP 440 compatible ranges, requirements extras/environment markers/direct references, Poetry version-aware graph edges and ambiguity, Cargo source ambiguity, npm package-record caps, and whole-scan dependency ceilings.

## Existing assurance coverage

The earlier suite retains tests for strict policy schemas, duplicate and malformed cache data, cache symlink handling, cache TTL, registry allowlists and snapshot validation, URL credential redaction, malicious-feed range matching, PEP 503 normalization, artifact symlink safety, strongest-SRI selection, PURL encoding, CycloneDX scope/hash fidelity, SARIF/Markdown escaping, terminal control sanitization, CLI diff output, advisory duplicate IDs, and source/integrity/relationship changes across releases.

## Execution model

CI runs the complete unittest suite and offline command-line smoke tests on Python 3.11, 3.12, and 3.13. The workflow does not install dependencies from scanned fixtures and does not enable network intelligence. Each matrix job compiles the source and tests, runs the full suite, parses JSON scan/inventory/SARIF/diff/inspect outputs, validates CycloneDX 1.5 and SARIF 2.1.0 markers, and checks DOT and Mermaid graph output.

## Interpreting results

A passing suite demonstrates that the covered deterministic cases behaved as expected on the tested Python versions. It does not establish that every parser handles every future lockfile dialect, that a package is safe, or that OSV/registry data is complete. Unrecognized or unsupported syntax should remain a warning or an explicit unknown rather than an inferred clean result.
