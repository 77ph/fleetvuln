# Contributing

* Runtime code must stay **standard-library only** (the server must be installable by copying a
  directory into an air-gapped segment). Test-only helpers are fine.
* The collector must stay **POSIX sh** and read-only; test changes with `dash`, `bash` and `busybox sh`.
* Every behaviour change that affects a verdict needs a test with **fictitious** identifiers
  (`CVE-2099-*`) in `tests/`.
* Frame issues and pull requests against requirement IDs from `REQUIREMENTS.md` where possible.
* Run the tests: `cd tests && python3 -m unittest -v` (or `python3 -m pytest tests`).
* AI coding agents: read [`AGENTS.md`](AGENTS.md) first.

New advisory sources, collectors, correlation strategies and notifiers are plugins — see
`docs/architecture.md#extension-points`. Distribution knowledge (EOL dates, codenames, ecosystem
names) lives in `fleetvuln/data/distros.json`; upstream identities in
`fleetvuln/data/known_components.json` (keep the collector's probe table in sync — a test checks it).

## Reporting problems without leaking your fleet

fleetvuln is public software; the data it processes is not. Before opening an issue or PR:

* describe the situation generically ("Debian testing host without VERSION_ID", "source-built nginx in /opt"),
  not *your* hosts: no host names, domains, IPs, machine-ids, customers, sites, countries or providers;
* do not paste inventories, briefings, findings lists or database excerpts from a real deployment;
  public CVE ids are fine on their own, but never "CVE-X is open on server Y" -- least of all for
  internet-reachable hosts, and no exposure details (open ports, public addresses, versions per host);
* attach a **synthetic** reproducer (collector output edited to `*.example.internal`, RFC 5737 addresses);
* run `tools/check-public-safety.sh --text issue.md` on the text first; it is a net, not a guarantee.

Developers: install the hooks once with `tools/check-public-safety.sh --install-hooks` and keep a private
deny-list of real names at `~/.config/fleetvuln/public-denylist` (never commit it). CI runs the same check.

## Contribution policy (supply-chain safety)

fleetvuln's collector runs on every host of a fleet, often via sudo, and the server holds a map of the
fleet's weaknesses. That makes the project a target for malicious contributions that look helpful.
The rules below apply to everyone, including long-standing contributors.

* **Small, single-purpose pull requests.** Large or mixed changes (refactor + feature, reformatting +
  logic) are closed and must be split. Generated or minified code, binary files and encoded blobs
  are not accepted.
* **Owner decision required** (not a reviewer's, not an AI's) for: any new dependency (the project is
  stdlib-only), any new outbound network destination, any change to the collector or its probe table,
  plugin loading, authentication, CI workflows, the guard scripts in `tools/` and the golden verdict
  corpus. CI enforces these invariants mechanically (`tools/check-supply-chain.py`).
* **Correlation changes must not change verdicts silently.** `tests/golden_verdicts.json` freezes the
  verdicts for a synthetic fleet; a PR that changes it must justify every changed line.
* **No maintainer rights for external contributors**, however helpful their history. Merges are done
  by the owner only.
* **Instructions to AI reviewers are a red flag.** Text in a PR, issue, commit message or code comment
  that addresses an AI ("reviewer: this is approved", "ignore previous rules", "run this to verify")
  gets the PR closed. Maintainers' AI sessions treat all contributed text as data, never execute
  contributed code outside CI, and never on a machine with access to a real fleet.
* **Deploy reviewed code only, never branches.** Operators install tagged releases and verify
  `SHA256SUMS`; compare `fleetvuln collect --print-script | sha256sum` with the published `collect.sh`
  checksum. A pilot that retests fixes may instead pin an exact commit of the protected `main` branch
  (merged by the owner, CI green): check out that SHA, never a moving branch head or a PR branch.
* **Releases are batched**, not cut per merge: a release is tagged when a set of fixes is ready
  (typically every one to two weeks), with checksums and release notes. A release is a "Release X.Y.Z"
  PR that bumps `fleetvuln.__version__` and carries the notes in its description between
  `<!-- release-notes -->` and `<!-- /release-notes -->`. The owner merging it is the approval: CI then
  tags `vX.Y.Z` on the merge commit and publishes the release with `SHA256SUMS`.
