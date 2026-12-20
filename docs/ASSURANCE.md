# Assurance Matrix

This document describes the automated regression surface of the current test suite. The suite is intended to exercise deterministic local behavior; it does not claim to validate external publisher identities, signatures, or every ecosystem's complete version-specifier grammar.

## Generated boundary matrix

`tests/test_assurance_matrix.py` generates **117 separate unittest cases** from explicit vectors:

| Family | Cases | Covered behavior |
|---|---:|---|
| Range matching | 77 | npm caret/tilde/partial/wildcard/OR/hyphen/comparator sets; Python compatible and prefix ranges; Cargo-style exact/caret; unsupported range fail-closed behavior; prerelease boundaries |
| Version precedence | 20 | numeric prerelease identifiers, alpha/beta/rc ordering, dev/post releases, build metadata, epochs, and normal releases |
| OSV range matching | 20 | introduced/fixed/last-affected/limit boundaries, multiple affected windows, explicit versions, invalid ranges, and GIT-range handling |

Each vector is installed as its own test method so a failure identifies the exact input and expected result.

## Targeted security and correctness cases

The same module adds focused tests for strict policy schemas and exit criteria, duplicate and malformed cache data, cache symlink handling, cache TTL, registry allowlists and snapshot validation, URL credential redaction, malicious-feed range matching, PEP 503 package-name normalization, secure artifact opening, strongest-SRI selection, PURL encoding, CycloneDX scope/hash fidelity, SARIF/Markdown output escaping, terminal control sanitization, CLI diff output, advisory duplicate IDs, and source/integrity/relationship changes across releases.

## Execution model

CI runs the complete unittest suite and offline command-line smoke tests on Python 3.11, 3.12, and 3.13. The workflow does not install dependencies from the scanned fixtures and does not enable network intelligence. Every matrix job checks source compilation, tests, JSON output parsing, CycloneDX inventory shape, SARIF version, and DOT graph rendering.

## Interpreting the result

A passing suite demonstrates that the covered, deterministic cases behaved as expected on the tested Python versions. It does not establish that every parser handles every future lockfile dialect, that a package is safe, or that OSV/registry data is complete. Unrecognized or unsupported syntax should remain a warning or an explicit unknown rather than an inferred clean result.
