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
