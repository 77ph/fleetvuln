# Security audit — fleetvuln

**Date:** 2026-12-04
**Scope:** full repository at commit `a0070a1cbfecd80b0a40fe2228b3ac5df23a4cf6` (`main`), which already
includes the API / ingest / collector hardening pass (PR #9) and its regression suite.
**Type:** internal security review (not a third-party audit).
**Method:** static review of the whole tree plus independent dynamic checks — a live NVD API 2.0
schema fetch, a Python `email` header-injection test, and firsthand RCE / SQL-injection / XSS /
authorization sweeps. Every finding below was read end-to-end at the cited line, and the two
higher-severity candidates were decided against live evidence rather than assumption.

## Executive summary

**No Critical or High-severity vulnerabilities were found.** The codebase is unusually well
hardened for its size (~8,500 LOC, Python stdlib + SQLite, zero third-party runtime dependencies):
parameterized SQL throughout, no `eval`/`exec`/`pickle`/`shell=True`/`os.system`, subprocess calls
use argument lists with strict validation, all UI output is HTML-escaped, and there is CSRF +
`SameSite=Strict` + CSP, an append-only audit trail enforced by DB triggers, body-after-auth DoS
hardening, and a mechanical supply-chain guard that blocks new dependencies.

The items below are **Low / Informational / defense-in-depth**. The one candidate that would have
mattered most for a vulnerability scanner — a false-negative gap in NVD CNA parsing — was checked
against live NVD data and **does not hold** (see F-1).

| ID  | Title                                                             | Severity | Verdict               |
|-----|-------------------------------------------------------------------|----------|-----------------------|
| F-1 | NVD CNA fallback suspected inert against API 2.0 data             | —        | **Not a defect** (refuted live) |
| F-2 | Unbound `inventory` token can rebind a host via its machine-id    | Low      | Confirmed (defense-in-depth) |
| F-3 | Escalation `Subject` not control-char sanitized                   | Info     | Refuted as injection on supported Python |
| F-4 | Unbounded background threads from async cycle / feed-sync         | Low      | Confirmed (self-DoS) |
| F-5 | `ValueError` on a non-integer id returns 500, not 400             | Info     | Confirmed (correctness) |
| F-6 | Minor info-exposure / documentation mismatches (bundle)           | Info     | Confirmed |

## Findings

### F-1 — NVD CNA fallback suspected inert against API 2.0 data — NOT A DEFECT

- **Location:** `fleetvuln/feeds/nvd.py:80-110` (`_cna_rows`).
- **Concern raised during review:** `_cna_rows` reads `cve["affected"][].affectedData[]`, and it was
  suspected that the NVD API 2.0 CVE object exposes applicability only via `cve.configurations` (CPE)
  and does not carry a CNA `affected[].affectedData[]` array — which would make the CNA fallback
  return `[]` for real data and silently under-report not-yet-CPE-analyzed CVEs. For a vulnerability
  scanner, a silent false-negative is the one failure that matters most, so this was checked against
  live data rather than left as an assumption.
- **Result — refuted.** A live fetch of `services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094`
  shows the 2.0 CVE object **does** contain a top-level `affected` array, and each element contains
  exactly `source` + `affectedData[]`, with each entry carrying `packageName` / `vendor` / `product`
  and `versions[]` (`version`, `lessThan`, `lessThanOrEqual`, `status`, `versionType`) — precisely the
  shape `_cna_rows` parses. On that record the function correctly extracts `xz` versions `5.6.0` and
  `5.6.1` as affected and correctly skips the `Red Hat` entries (a distro vendor, handled by the distro
  feeds). The CNA fallback is working as designed and does cover the pre-analysis window.
- **Optional hardening (not a fix):** add a golden fixture exercising a CNA-only (unanalyzed) CVE so a
  future NVD schema change that moves or renames `affectedData` is caught by CI rather than silently
  degrading coverage.

### F-2 — Unbound `inventory` token can rebind a reporting host via its (non-secret) machine-id — LOW

- **Location:** `fleetvuln/api/server.py:411-424` (`h_inventory`, unbound branch) and
  `fleetvuln/inventory.py:467-480` (`resolve_host_id`).
- **Detail (confirmed, path read end-to-end):** an *unbound* `inventory`-scope token submitting a push
  manifest resolves its target host by machine-id / hostname. The guard at `server.py:419` lets it
  claim a host that has already reported only when it presents that host's recorded `machine_id`
  (`old["machine_id"] and mid == old["machine_id"]`). `machine_id` is **not a secret**: any `read`
  token can read it via `GET /api/v1/hosts`, and on the host it is `/etc/machine-id` / the DMI UUID. So
  an attacker holding a *stolen unbound inventory token* who learns a target's machine-id can rebind to
  that host and submit poisoned inventory — e.g. report every package as patched to hide real findings,
  inject fake components, or suppress the running-kernel component by asserting the single allowed fact
  `container=1` (`inventory.py:484`). Separately, because the guard only fires once `last_inventory_at`
  is set, an unbound token can claim **any operator-declared host that has not yet reported** with no
  machine-id check at all (trust-on-first-use).
- **Scope / mitigation:** only *unbound* inventory tokens are affected; **host-bound tokens
  (`--host`) are fully constrained** (verified at `server.py:407-410`; covered by
  `test_bound_inventory_token_cannot_overwrite_other_host`). The action is audited, and the error text
  already steers operators toward bound tokens. Under the stated threat model (internal/localhost,
  least-privilege tokens, trusted collectors) this is defense-in-depth, not a break — hence Low.
- **Recommendation:** bind inventory tokens to a host at creation by default and deprecate unbound
  tokens; or require a server-issued secret (not the machine-id) to rebind a reporting host; and
  document explicitly that `machine_id` is an identifier, not an authenticator. Add a regression test
  for the *matching*-machine-id rebind (the existing test only covers the mismatch).

### F-3 — Escalation `Subject` is not run through the control-character sanitizer — INFO

- **Location:** `fleetvuln/notify.py:28-33` (`email`); the `title` comes from an `agent`-scope
  escalation subject, which — unlike inventory strings (`inventory._CTRL`, `inventory.py:621`) — is not
  stripped of control characters.
- **Result — not exploitable as header injection on supported Python.** A direct test
  (`EmailMessage()["Subject"] = "a\nBcc: ..."; msg.as_bytes()`) raises
  `ValueError: Header values may not contain linefeed or carriage return characters` on the stdlib
  `email` policy (verified on 3.12; the same guard applies on the supported 3.9+). So a CR/LF in the
  subject causes the *notification send to fail* (caught and logged by `notify.dispatch`), not an SMTP
  header injection. No recipient/header spoofing is possible.
- **Recommendation (hygiene):** strip CR/LF from `subject`/`reason` (any value used as an email header)
  explicitly, so delivery fails cleanly and independently of the stdlib policy version.

### F-4 — Unbounded background threads from async cycle / feed-sync — LOW (self-DoS)

- **Location:** `fleetvuln/api/server.py:249` (`h_cycle_run` spawns a daemon thread per call), `:799`
  (`h_feed_sync` same); `App.bg_lock` (`:185`) is defined but never used.
- **Detail (confirmed):** an `agent`-scope caller can repeatedly `POST /api/v1/cycles` (without `wait`)
  or `POST /api/v1/feeds/{name}/sync` to spawn unbounded daemon threads and background `Database`
  connections. The cycle `flock` (`cycle.py`) bounds concurrent *cycles* (extra ones return quickly as
  "skipped"), but per-feed sync has no such single-flight and concurrent syncs of one feed race on
  `feed_state`. This is self-DoS by a semi-trusted agent, not privilege escalation.
- **Recommendation:** single-flight per background job (reject or 202-dedupe when one is already
  running) and/or cap concurrent background workers — the already-present `bg_lock` is the intended
  mechanism.

### F-5 — `ValueError` on a non-integer id returns 500 instead of 400 — INFO (correctness)

- **Location:** `fleetvuln/api/server.py:939` (dispatcher `except` set) and the bulk-transition handler
  (`h_bulk_transition`, ~`:650-665`).
- **Detail (confirmed):** the dispatcher maps `sqlite3.InterfaceError/ProgrammingError`, `TypeError`,
  `KeyError`, `AttributeError`, `OverflowError` to a clean `400 invalid_value`, but **not**
  `ValueError`. A handler that does `int(user_value)` on a non-integer (e.g. a non-numeric id in a bulk
  transition, whose loop catches only `LifecycleError`) raises `ValueError`, which falls through to the
  generic handler and returns `500 internal_error`. In the bulk case, ids processed earlier in the
  batch have already been committed (partial apply). Not a security issue; an inconsistent error
  contract plus a partial write.
- **Recommendation:** validate/catch per-id in the bulk loop and report bad ids in the `failed` map
  like `LifecycleError`s; and/or add `ValueError` to the dispatcher's 400 set.

### F-6 — Minor info-exposure / documentation mismatches (bundle) — INFO

- `GET /api/v1/export` (`read` scope) and `GET /api/v1/hosts/{id}` return host `reachability` (SSH
  target, jump host, port, sudo flag) in cleartext to any `read` token; `redact()` masks the config
  `identity` key but not top-level `hosts[].reachability` (`fleetvuln/portability.py`, `db.py:384-395`).
  This is largely by design (`read` = "query everything"; reachability is connection metadata, not a
  credential), but worth a one-line doc note.
- `redact()` masks only by key name, so a literal secret placed in a non-matching key (e.g. an
  `Authorization: Bearer …` embedded in a notifier `argv`) is exported in clear (`db.py:388`). The
  design nudges operators toward `env:` / `file:` secret indirection; acceptable, worth documenting.
- `SECURITY.md` says the collector "only runs `--version`-style probes on binaries no package owns",
  but `collectors/collect.sh` probes **all** matching binaries across `$PATH`, `/opt/*`,
  `/usr/local/*`, `$FV_EXTRA_DIRS`, including package-owned ones. This runs with the collecting user's
  privileges on the host (sudo optional); an attacker who can drop an executable named like a known
  probe into a probed directory gets it run on the next collect. Inherent to the probe design and
  host-local, but the documentation understates the scope.
- Dead/confusing expression: `fleetvuln/correlate/engine.py:275` ternary
  `comp["version"] if … else comp["version"]` is a no-op.

## Coverage log (checked firsthand → result)

- **Remote code execution:** CHECKED — no `shell=True`, `eval`, `exec`, `os.system`, `__import__`,
  `pickle`, `yaml.load`, `marshal` anywhere. The only `subprocess` uses are `collect.py` (argument
  list + script on stdin, no shell) and `notify.py` (argv from admin config, event JSON on stdin).
  CLEAN.
- **SQL injection:** CHECKED every dynamic-SQL site. All values are bound with `?`. The only
  interpolated identifiers are (a) fixed code column literals (`inventory.py:568-574`,
  `findings.py:278`, `feeds/base.py`), (b) allowlist-filtered keys on import
  (`portability.py` `_HOST_COLS`/`_COMP_COLS`/`_MIT_COLS`/`_FIND_COLS`), and (c) `ORDER BY {key}` where
  `key` is only ever one of `{id, seq, f.id, f.seq}` chosen in code (`server.py:124-144`, `:573-584`) —
  never user input. The untrusted-inventory ingest path controls values, not column names. CLEAN.
- **AuthN:** 256-bit `secrets.token_urlsafe(32)` tokens stored as SHA-256; high-entropy lookup (no
  timing concern); UI sessions are HMAC-signed cookies verified with `hmac.compare_digest` plus
  server-side revocation. CLEAN.
- **AuthZ / privilege escalation:** central scope enforcement in the dispatcher
  (`server.py:910-917`); `IMPLIES` correct (`inventory`/`read` cannot reach writes; `agent` cannot
  reach `admin`); forced transitions require `admin` (`findings.py:314`); AI risk-acceptance is
  policy-gated (`findings.py:321-325`). CLEAN.
- **Command injection:** ssh/docker via `subprocess.run(list)`, no shell; targets/identities validated
  by strict regexes with a `--` option terminator; reachability changes require `admin`. CLEAN.
- **SSRF / outbound targets:** feed / webhook / SMTP / collect destinations are admin-config only; a
  lower-privilege caller can trigger but not retarget them. CLEAN by trust model.
- **Path traversal:** no request/inventory value reaches a filesystem path; `resolve_secret` `file:`
  and feed local paths are admin-config. CLEAN.
- **Archive handling (zip-slip / bomb):** OSV zip entries are read in memory (no FS extraction), with a
  per-record size cap and a gzip bound. CLEAN.
- **Deserialization:** JSON only, with size/recursion guards; no `pickle`/`yaml`/`marshal`. CLEAN.
- **XSS:** UI output escaped via `escape()` / `quote()`; the one raw-HTML interpolation
  (`ui/views.py:292`) emits only hardcoded filter options, never user input; CSP + `X-Frame-Options:
  DENY` + `nosniff`. CLEAN.
- **CSRF:** `SameSite=Strict` HttpOnly cookie + HMAC token (`compare_digest`) + Origin check. CLEAN.
- **HTTP DoS hardening:** body is read only after authentication; body caps; chunked rejected; socket
  timeout; connection semaphore. CLEAN.
- **Dependency CVEs:** zero third-party runtime dependencies; `tools/check-supply-chain.py` blocks new
  deps / network destinations / dynamic exec. N/A.
- **Prior public issues:** the repository has 0 open bug-report issues; issues #1-#10 are all merged
  PRs. No earlier external finding to re-check.

## Residual verify-item (out of scope for a static pass)

The correlation engine's core property — "never a silent *not-affected*" — was reasoned through
(`_cpe_rows`, `_cna_rows`, candidate selection) and the parsing is correct, but end-to-end assurance is
best obtained by a **golden-corpus differential run against a known-vulnerable fixture fleet** (e.g.
extend `tests/golden_verdicts.json`). Recommended as a standing CI check rather than a one-time review.

---

*Prepared as an internal security review. No Critical/High issues; the findings above are Low and
Informational.*

— Session Auditor review
