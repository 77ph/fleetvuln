# Security policy

**Scope.** fleetvuln is early-stage (0.1 alpha) self-hosted software. It has **not** been audited by a third
party and is **not** designed to be operated as a public web platform or multi-tenant service: run it for your
own fleet, reachable only from trusted networks. This repository is software only; it is not a service and
holds no deployment data.

fleetvuln holds a detailed map of your fleet's weaknesses. Treat its data directory and tokens accordingly.

Hardened defaults:
* the API binds to `127.0.0.1`; expose it only through a TLS reverse proxy or `server.tls_cert`/`tls_key`;
* bearer tokens are 256-bit random values stored as SHA-256 hashes, with least-privilege scopes
  (`read`, `inventory`, `agent`, `admin`); push collectors get `inventory` only (write-only);
* the database file is created `0600`, the data directory `0700`;
* the UI uses HttpOnly + SameSite=Strict session cookies, CSRF tokens, CSP and `X-Frame-Options: DENY`;
* secrets in config can be indirect (`env:VAR`, `file:/path`) and are redacted from the audit trail and exports;
* the collector is read-only and only runs `--version`-style probes on binaries no package owns;
* no telemetry; feed plugins only GET public data from configured URLs (`feeds.offline = true` forbids even that).

Not built in (use the reverse proxy): rate limiting and login throttling.

Reporting a vulnerability in fleetvuln itself: please open a private security advisory on the project's repository
(GitHub "Report a vulnerability") rather than a public issue.

**Never publish deployment data.** Issues, pull requests, logs and test fixtures must not contain host names,
addresses, machine-ids, inventories, which vulnerabilities affect which of your machines, or names of
organisations and people. Reproduce problems with synthetic data (`*.example.internal`, RFC 5737 addresses,
fictitious `CVE-2099-*` fixtures). If a problem cannot be shown without real data, send it privately.

**Supply chain.** The project is stdlib-only (no third-party runtime dependencies). `main` is protected
(pull requests, required CI, no force-push, rules apply to administrators too); CI actions are pinned to
commit SHAs and run with read-only permissions; `tools/check-supply-chain.py` mechanically rejects new
dependencies, new network destinations, dynamic code execution, unsafe collector changes, Trojan-Source
characters and encoded blobs; a golden verdict corpus guards against silent false negatives. Releases
publish SHA256 checksums of the source archive and the collector. See CONTRIBUTING for the policy.
