# Architecture

```
            ┌──────────── hosts ────────────┐
 collect.sh │ push (curl) · ssh · docker ·  │   JSON manifests / declared components
 (POSIX sh) │ file (air-gapped)             │   (operator, AI agent, config)
            └──────────────┬────────────────┘
                           ▼
 feeds ──► normalized store ──► correlation ──► findings ──► briefing ──► agent (API) / human (UI)
 OSV, NVD,   vulns, advisories,  strategies per   lifecycle,    remediation     notifications
 KEV, EPSS,  affected rows,      component class  mitigations,  units, gaps     (optional)
 local OSV   presence index      graded verdicts  escalations,
                                                  audit trail
```

Single process, Python standard library only, one SQLite file (WAL). Modules:

| module | role |
|---|---|
| `collectors/collect.sh` | read-only POSIX inventory script |
| `inventory.py` | parse collector output / manifests, distro resolution, running-kernel derivation, ingestion with per-origin replace |
| `feeds/` | `osv.py`, `debian_tracker.py`, `redhat_vex.py` (+ `openpgp.py`, stdlib signature check), `nvd.py`, `extra.py` (KEV, EPSS, local); `base.py` = fetcher + normalized store with per-CVE merge |
| `versions.py` | dpkg, rpm (incl. `~`/`^`), apk, generic-upstream comparison with confidence |
| `correlate/engine.py` | candidate lookup + strategies (`distro-package`, `upstream`, `ecosystem`, plugins) → `Evaluation` |
| `correlate/runner.py` | full per-host passes after inventory changes, delta passes for changed vulns |
| `findings.py` | lifecycle state machine, triage, reopen/miss, mitigations, escalations |
| `policy.py` | human policy: thresholds, priorities, escalation rules, watchlists, overrides |
| `briefing.py` | per-cycle briefing, remediation units, coverage gaps, feed health |
| `cycle.py` | flock-guarded cycle |
| `api/` | HTTP API, OpenAPI generation; `ui/` read-mostly HTML |
| `config.py`, `portability.py` | config-as-data apply/export/drift; JSON export/import |
| `auth.py` | hashed bearer tokens with scopes |
| `plugins.py` | entry points / `module:Object` references for every seam |

## Data model (SQLite)

* `hosts` (+ `host_aliases`) — identity, OS, EOL, distro ecosystems, labels, groups, reachability, facts, `last_inventory_at`
* `components` — `class` (package | source-build | kernel | ecosystem | firmware | image), name, version, source package, upstream identity, CPE, path, detection, origin
* `vulns` — one logical record per CVE (or source id when no CVE exists), merged across sources with attribution
* `advisories`, `advisory_vulns`, `affected` — per-source statements: ecosystem, package, scheme, ranges, explicit versions, status
* `distro_presence` — which distro releases a tracker lists a package for (rows for releases absent from the fleet are not stored in full)
* `distro_notes` — a distribution security team's per-release triage of a CVE for a source package (Debian tracker: `no-dsa`, `ignored`, `postponed`, `not-affected`, `end-of-life`, `undetermined`, urgency `unimportant`) with its reason
* `findings` — verdict, explanation (JSON), remediation, state, applicability, rationale, priority, severities, mitigations, miss
* `mitigations`, `escalations`, `notifications` (dedupe), `config`, `tokens`, `idempotency`, `cycles`
* `audit` — append-only (UPDATE/DELETE refused by triggers)

A global change counter (`seq`) stamps hosts, vulns, findings, mitigations and escalations; it is
the delta cursor for the API and for re-correlation.

## Correlation rules

```
component class        strategy           data used                              comparison
─────────────────────  ─────────────────  ─────────────────────────────────────  ──────────
package (deb/rpm/apk)  distro-package     distro rows for the host's releases     dpkg / rpm / apk
                         └─ no statement  ├─ listed for other releases → not-affected (supported OS)
                                          └─ upstream fallback (graded, EOL-aware)  generic
kernel (from package)  distro-package     as above, on the *running* kernel; reboot detection
kernel (custom)        upstream           NVD linux:linux_kernel                  generic
source-build/firmware  upstream           NVD CPE → CNA ranges → description      generic (+confidence)
ecosystem              ecosystem          OSV ecosystem rows                      per ecosystem
```

Distribution triage (`distro_notes`) grades a distro-package `affected` verdict and is always shown in the
explanation (`distro_note`): `not-affected` → `not-affected`; `undetermined` → `possibly-affected`;
`no-dsa`/`ignored`/`postponed` keep the verdict and cap the effective severity (`distro_no_dsa_cap`);
`end-of-life` is shown without a cap.

Vendor statements (`affected` rows of kind `vendor`, ecosystem `RHEL:<major>`, from Red Hat CSAF/VEX) apply to
RHEL-family hosts of that major release when the host's own distribution has no row for the package and CVE:
not affected → `not-affected`; under investigation → `possibly-affected`; affected, fix deferred, will not
fix, out of support scope → `affected` with `no-fix-available` (fix deferred and will not fix capped by
`distro_no_dsa_cap`). On a rebuild (Rocky, Alma, …) the confidence is `medium`.

Grading: in-range + confident + bounded → `affected`; unbounded range, platform-conditional CPE,
low-confidence ordering, description match, or no distro statement (pre-EOL) → `possibly-affected`;
missing version or stale inventory → `unknown` (with `basis_verdict`).

Findings exist for `affected`, `possibly-affected` and `unknown`. `not-affected` evaluations are not
stored (they would be millions of rows); `GET /explain` recomputes them on demand from stored
inputs, deterministically.

## Extension points

| seam | how |
|---|---|
| advisory source | subclass `feeds.base.Source`; register entry point `fleetvuln.sources` or `plugins.sources = ["pkg.mod:Class"]` |
| correlation strategy | callable `(correlator, ctx, comp, vuln_id, rows) -> Evaluation \| None` per component class: entry point `fleetvuln.strategies` or `plugins.strategies = { firmware = "pkg.mod:fn" }` |
| collector | callable `(host_row, collect_cfg) -> str`: entry point `fleetvuln.collectors` or `plugins.collectors`; select with `reachability.method` |
| notifier | callable `(channel_cfg, event)`: entry point `fleetvuln.notifiers` or `plugins.notifiers` |
| component identities | `[aliases.<name>]` in config (cpe, names, cna) |
| distro knowledge | `fleetvuln/data/distros.json` (ecosystem patterns, EOL dates, codenames) |
