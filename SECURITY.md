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
* the collector is read-only. It runs `--version`-style probes (a fixed table of names and arguments) on
  matching binaries in `$PATH`, `/opt`, `/usr/local` and `FV_EXTRA_DIRS`, package-owned ones included, with
  the privileges of the collecting user. Whoever can place an executable with a probed name in one of
  those directories gets it run at the next collection, so keep them writable by root only, and prefer
  collecting without sudo;
* host metadata, including `reachability` (ssh target, jump host, port), is readable by any `read`
  token and appears in exports. A `machine_id` is an identifier, not a secret, and never authorises
  anything. Secrets are redacted by key name only: keep them in `env:`/`file:` references rather than
  inline values (for example inside a notifier command line);
* `inventory` tokens should be bound to their host (`token create ... --host ID`). An unbound one binds
  itself to the first new or never-reported declared host it reports and cannot take over a host that
  has already reported;
* `fleetvuln mcp` (AI agents) works over stdio only and listens on no port. It acts with its token's scopes
  through the same route handlers as the API. It is read-only unless started with `--allow-write`, and it
  has no admin tools. Host identities are pseudonymised by default, because tool results reach the model
  provider. See `docs/mcp.md` for what pseudonyms do not cover;
* no telemetry; feed plugins only GET public data from configured URLs (`feeds.offline = true` forbids even that).
  Most feeds publish no signatures, so their data is trusted through TLS to the publisher's host. Redirects stay
  on that host and never downgrade to http. Truncated, replayed or rolled-back data is refused. See
  `docs/feed-authenticity.md` for each source, what it offers and what risk remains;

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
