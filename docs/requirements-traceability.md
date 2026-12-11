# Requirements traceability

Maps every requirement in [REQUIREMENTS.md](../REQUIREMENTS.md) to where it is implemented and how
it is verified. Status: **done** (implemented and tested), **partial** (works, with a stated gap).

| ID | Status | Implementation | Verified by |
|---|---|---|---|
| R-INV-1 | done | `hosts` table; no shared-distro/network assumptions | `test_api`, real mixed run (Ubuntu, Alpine, Debian testing, Ubuntu 14.04) |
| R-INV-2 | done | `inventory.ingest`: OS, EOL, arch, reachability, `last_inventory_at` | `test_correlation.TestLegacy` |
| R-INV-3 | done | component classes `package` / `source-build` (+ path, detection) | `TestFalseNegativeGuard` |
| R-INV-4 | done | labels, groups; policy `match` on labels/groups/hosts/os/eol | `TestLifecycle.test_policy_priority_and_escalation` |
| R-INV-5 | done | collect.sh (push/ssh/docker/file), JSON manifests, declared components, collector plugins | `CollectorTest`, `test_1_headless_routine` |
| R-INV-6 | done | `known_components.json` + `[aliases]`; host id ≠ address; aliases resolve in API | `test_1_headless_routine` (explain by address) |
| R-INV-7 | done | `last_inventory_at`, stale ⇒ `unknown`, coverage gaps | `test_stale_inventory_is_unknown` |
| R-INV-8 | done | `GET /export`, `POST /import`, `fleetvuln export/import` | `test_5_export_roundtrip` |
| R-FEED-1 | done | OSV (distro trackers + ecosystems), NVD, KEV, EPSS, local OSV advisories; `fleetvuln.sources` plugins | `CycleTest`, fixtures |
| R-FEED-2 | done | no keys required; NVD key optional | — |
| R-FEED-3 | done | `vulns` + `affected` common model; fix status per source | `test_correlation` |
| R-FEED-4 | done | OSV `modified_id.csv` cursor, NVD `lastModStartDate` windows, global `seq` | `test_osv_mirror_delta_and_lock` |
| R-FEED-5 | done | `Store.merge_vuln`: one record per CVE, `sources` attribution | — |
| R-CORR-1 | done | `correlate/runner.py` | all correlation tests |
| R-CORR-2 | done | four verdicts; `unknown` stored and surfaced | `TestLegacy` |
| R-CORR-3 | done | distro fixed-in comparison | `test_backport_and_source_build` |
| R-CORR-4 | done | upstream strategy; explicit "distribution patches cannot remediate" | `test_backport_and_source_build` |
| R-CORR-5 | done | strategies per class + plugin strategies | — |
| R-CORR-6 | done | `explanation` (rule, checks, evidence, notes); deterministic | `test_deterministic` |
| R-CORR-7 | done | scoped mitigations → effective severity / `mitigated` | `test_mitigation_interim_then_remediation` |
| R-TRI-1 | done | state machine in `findings.py` | `test_state_machine` |
| R-TRI-2 | done | structured rationale required for not-applicable | `test_triage_requires_rationale` |
| R-TRI-3 | done | policy-driven priority/threshold; AI risk-acceptance limited | `test_ai_cannot_accept_risk_on_high_priority` |
| R-TRI-4 | done | `mitigated` interim; closed only after remediation/acceptance | `test_mitigation_interim_then_remediation` |
| R-TRI-5 | done | `reopen` with `miss`, original rationale kept in audit | `test_triage_requires_rationale` |
| R-TRI-6 | done | `coverage_gaps`, `unknown` category | `test_stale_inventory_is_unknown` |
| R-API-1..5 | done | `api/server.py`, OpenAPI 3.1 at `/api/v1/openapi.json` | `APITest` |
| R-API-6 | done | scopes read / inventory / agent / admin; hashed tokens | `test_2_auth_and_errors` |
| R-API-7 | done | `GET /briefing` with remediation units | `test_1_headless_routine` |
| R-SCHED-1/2 | done | `fleetvuln cycle`, `POST /cycles`, contrib timers | `test_osv_mirror_delta_and_lock` |
| R-SCHED-3 | done | webhook / email / command / plugins; escalation & cycle events | `test_notifications_dedupe` |
| R-SCHED-4 | done | flock guard, idempotent writes, notification dedupe | `test_osv_mirror_delta_and_lock` |
| R-UI-1..5 | done | `ui/views.py`; UI can be disabled (`--no-ui`, `server.ui=false`) | `test_4_ui_oversight` |
| R-CFG-1..5 | done | config-as-data apply/export/drift; plugins; group/host overrides | `ConfigTest` |
| R-NFR-1 | done | stdlib + SQLite only | — |
| R-NFR-2 | done | no organization data; fixtures use fictitious IDs | — |
| R-NFR-3 | done | POSIX collector, per-host/per-source degradation | `CollectorTest` (sh, dash, busybox) |
| R-NFR-4 | done | only configured GETs of public data; offline mode; no telemetry | — |
| R-NFR-5 | partial | hashed tokens, least privilege, loopback default, CSRF/CSP/HttpOnly, secret redaction, `env:`/`file:` secret refs. Gap: no built-in rate limiting / login throttling (use the reverse proxy) | `test_2_auth_and_errors`, `test_4_ui_oversight` |
| R-NFR-6 | done | append-only `audit` with actor kind | `test_audit_is_append_only` |
| R-NFR-7 | done | JSON export/import | `test_5_export_roundtrip` |
| R-NFR-8 | done | explanation + `explain` endpoint + audit | `test_1_headless_routine` |

## Acceptance criteria (§8)

1. Headless routine — `APITest.test_1_headless_routine` (push inventory → cycle → briefing → idempotent triage → explain → declare component).
2. False-negative guard — `TestFalseNegativeGuard.test_backport_and_source_build`.
3. Human oversight — `APITest.test_4_ui_oversight` (login, posture, monitored hosts, coverage, policy, audit; CSRF-protected overrides).
4. Open-source, self-hosted, generic — zero dependencies, example config only, Apache-2.0.
5. Explainability and audit — `test_1_headless_routine` (history with actor kinds), `test_audit_is_append_only`.

## Known gaps (scheduled work)

* Language-ecosystem collection covers Python packages (`FV_ECOSYSTEMS=1`), global tool installs (npm -g, pipx, pip --user, cargo install), the crates compiled into Rust programs built with cargo auditable, and Packagist/npm/crates.io lock files
  under site roots and inside running containers (with pip-installed Python packages there); Maven/Go binaries and
  jar scanning are not collected yet
  (the correlation side already supports OSV ecosystems).
* Debian's security tracker JSON (explicit `not-affected` statements for a release) is not a source
  yet; until it is, a Debian release with *no* OSV row for a package falls back to the graded
  upstream comparison.
* No PostgreSQL backend; SQLite is sufficient for thousands of hosts, not tested beyond.
* UI is deliberately minimal (no charts).
