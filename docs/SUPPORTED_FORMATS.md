# Supported Formats and Parsing Notes

## Cargo

`Cargo.lock` TOML package entries are parsed for name, version, source, checksum, and dependency declarations. Git sources retain a full 40/64-hex commit fragment when present. `Cargo.toml` direct dependencies are matched to lock entries, including `package` aliases and common target-specific dependency tables. With no lockfile, only manifest direct dependencies are represented and versions remain unresolved.

## npm

`package-lock.json` and `npm-shrinkwrap.json` v2/v3 use the `packages` map, including nested `node_modules` package locations. v1 uses nested `dependencies` trees. Registry URL, resolved URL, integrity SRI, dev/optional/peer relationship and `hasInstallScript` are retained where available. A `package.json` without a lockfile contributes direct declarations only.

## pnpm

The reader handles common lockfile forms with `importers`, `packages`, and (v9) `snapshots`. It reads package versions, resolution URLs/integrity and dependency maps. Peer-suffix and workspace variations can differ by pnpm version; review warnings and graph edges for monorepos using uncommon importer layouts.

## Yarn

The reader handles Yarn Classic selector blocks and common Berry selector/resolution/checksum/dependency records. It deliberately ignores Berry's `__metadata` pseudo-record. It is not a general YAML parser and does not expand arbitrary YAML aliases/tags.

## Python

Poetry `poetry.lock` TOML package tables and dependency tables are parsed and joined to direct declarations in `pyproject.toml`. PEP 621 dependency strings and common Poetry dependency groups are supported. Without Poetry lock data, `requirements*.txt` and `pyproject.toml` declarations are direct-only. Requirements parsing supports common pins/ranges, direct references, hashes, continuations, and recursive local `-r` / `--requirement` includes. Include paths are confined to the project root; cycles are detected; nesting is capped at eight levels and traversal at 128 files. Exact duplicate resolved declarations are collapsed with a warning. It does not run pip's resolver or evaluate environment markers against multiple target platforms.

## Version matching

The current matcher supports exact versions, npm `^`/`~` ranges, wildcard major/minor selectors, and common `<`, `<=`, `>`, `>=`, `==`, `!=` comma-separated comparator sets used by requirements/Cargo/OSV events. Unsupported or ambiguous range syntax is not guessed. Registry-specific resolution remains authoritative for the selected lockfile version.

## Artifact paths

Artifacts are optional and supplied separately by the operator. Expected relative paths under `--artifact-dir`:

- npm: `npm/<package>/<version>.tgz` (scoped: `npm/@scope/name/<version>.tgz`)
- Cargo: `cargo/<name>-<version>.crate`
- PyPI: `PyPI/<normalized-name>/<version>.artifact`

DTE never downloads, unpacks, or executes these artifacts. The caller is responsible for ensuring the file corresponds to the lockfile package and for preserving evidence of how it was obtained.
