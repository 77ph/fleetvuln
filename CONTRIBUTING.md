# Contributing

* Runtime code must stay **standard-library only** (the server must be installable by copying a
  directory into an air-gapped segment). Test-only helpers are fine.
* The collector must stay **POSIX sh** and read-only; test changes with `dash`, `bash` and `busybox sh`.
* Every behaviour change that affects a verdict needs a test with **fictitious** identifiers
  (`CVE-2099-*`) in `tests/`.
* Frame issues and pull requests against requirement IDs from `REQUIREMENTS.md` where possible.
* Run the tests: `cd tests && python3 -m unittest -v` (or `python3 -m pytest tests`).

New advisory sources, collectors, correlation strategies and notifiers are plugins — see
`docs/architecture.md#extension-points`. Distribution knowledge (EOL dates, codenames, ecosystem
names) lives in `fleetvuln/data/distros.json`; upstream identities in
`fleetvuln/data/known_components.json` (keep the collector's probe table in sync — a test checks it).
