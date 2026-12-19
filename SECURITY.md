# Security Policy

## Reporting a vulnerability

Please report security issues privately to the repository maintainers using GitHub's private vulnerability reporting feature, where enabled. Do not open a public issue containing a working exploit, credentials, private package metadata, or an unpatched vulnerability chain.

Include the affected DTE version/commit, Python version, operating system, exact command, relevant sanitized input file, and a minimal reproduction. Do not attach proprietary lockfiles or package contents unless authorized.

## Supported versions

Security fixes target the latest `main` revision. This project is in early development; no long-term support release series is currently declared.

## Scope note

DTE is a dependency metadata analyzer, not a sandbox. It does not install or execute project dependencies. Run it with ordinary least-privilege filesystem permissions and use OS-level resource limits when analyzing hostile repositories.
