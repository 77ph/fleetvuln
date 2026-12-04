# Security policy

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

Reporting a vulnerability: please open a private security advisory on the project's repository
(GitHub "Report a vulnerability") rather than a public issue.
