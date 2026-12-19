# Contributing

- Keep analysis read-only. Do not add dependency installation, project script execution, or package-manager subprocesses.
- Add parser fixtures for every new lockfile format or edge case.
- Every finding must retain its source, confidence, and explanation; do not infer maliciousness from missing metadata.
- Keep vulnerability severity separate from trust-risk scoring.
- Add tests for malformed and adversarial inputs, plus an offline test that proves no network call is made.
- Runtime dependencies are intentionally empty. CI should run using the standard library only.
- Run `python -m compileall -q src` and `PYTHONPATH=src python -m unittest discover -s tests -v` before submitting.
