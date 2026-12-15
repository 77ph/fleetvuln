# fleetvuln

[![tests](https://github.com/77ph/fleetvuln/actions/workflows/tests.yml/badge.svg)](https://github.com/77ph/fleetvuln/actions/workflows/tests.yml) · status: 0.1 alpha

> **Status and scope — read first**
> * **Early development (0.1 alpha).** Interfaces and the database schema may change without migration.
> * **No third-party security audit** has been performed.
> * **Self-hosted software, not a service.** There is no SaaS: this repository develops general-purpose
>   software and holds no one's fleet data. Run it inside your own infrastructure.
> * **Not designed to run as a public web platform.** Keep the API/UI on localhost or an internal network
>   behind a TLS reverse proxy; do not expose it to the internet or offer it to untrusted users.

**Self-hosted CVE monitoring and triage for heterogeneous, legacy-laden Linux fleets.**

fleetvuln turns the daily firehose of published CVEs into a small, explainable, per-fleet queue of
*things that actually matter here*. It is built for fleets as they really are: a mix of distributions
and releases, end-of-life systems that cannot be upgraded this quarter, hosts reachable only over
SSH, appliances without a shell, air-gapped segments, and software that was **built from source**
into `/usr/local` or `/opt` years ago and that no package manager knows about.

It is *not* tied to a cloud, an orchestrator, a CMDB or a single distribution, and it does not
assume that a provider keeps everything patched for you.

The design follows one rule: **the human manages the AI; the AI operates the software.**
An AI agent (or a cron job) runs headless cycles through a machine-first API; the human sets policy
and looks at a read-mostly web UI now and then. Requirements: [REQUIREMENTS.md](REQUIREMENTS.md).

## What makes it different

| Reality of a mixed fleet | What fleetvuln does |
|---|---|
| Distros backport fixes, so `openssl 3.0.7` may be patched | Packages are compared with the **distribution's own fixed-in version** (Debian, Ubuntu incl. Pro/ESM, Alpine, Rocky, AlmaLinux, RHEL, SUSE via OSV). A backport-patched package is *not* flagged. |
| Hand-built OpenSSL/nginx/PHP in `/opt` is invisible to `dpkg`/`rpm` | The collector finds binaries **no package owns**, records path + how it was detected, and correlates them against **upstream** ranges (NVD CPE, CNA data). It says explicitly that distro updates cannot fix them. |
| EOL releases (CentOS 6/7, Ubuntu 14.04, Debian 9…) stop getting tracker data | Falls back to upstream comparison with a **graded verdict**: `possibly-affected` (a vendor backport may exist) or `affected` (vulnerability published after EOL: no vendor fix can exist). Never a silent pass. |
| A patched kernel is installed but the box was not rebooted | Correlates the **running** kernel; remediation says `reboot` when the fix is already installed. Kernel headers/images are not reported as separate noise. |
| NVD analysis lags weeks behind | Uses CNA-supplied product/version data from the CVE record, and flags unanalyzed CVEs whose description names a source-built component as `possibly-affected`. |
| Inventory goes stale, hosts disappear, collectors fail | `unknown` is a first-class verdict and **coverage gaps** are a first-class report: stale/missing inventory, unidentified components, OSes no feed covers, collection errors, cloned machine-ids, pending reboots. |
| Old boxes have no Python, no agent, maybe no root | The collector is ~250 lines of **POSIX sh** (dash, bash 3, busybox; CentOS 5+). Read-only, no root required. Push (cron + curl), pull (SSH, jump hosts), inside container images, or JSON manifests. |
| The tool must run in the segment it watches | **Zero runtime dependencies**: Python stdlib + SQLite. Copy the directory and run it. Feeds can come from `file://` mirrors or offline imports. Nothing phones home. |

## Verdicts and lifecycle

Every (host, component, vulnerability) correlation yields a deterministic, explainable verdict:

* `affected` — version is inside a vulnerable range from an authoritative statement
* `possibly-affected` — evidence points that way but certainty is missing (no distro statement, unbounded range, platform-conditional CPE, version that cannot be ordered, description-only match)
* `not-affected` — shown on demand by `explain`; existing findings move to `remediated` with evidence
* `unknown` — insufficient inventory (stale host, missing version); the stale-data verdict is kept as `basis_verdict`

Findings move through `new → triaged → action-decided → mitigated (interim) → remediated → closed`,
plus `accepted-risk` and `deferred` (both with a reason and a review date). Exposure-modifying
**mitigations** (feature disabled, firewalled, input blocked) are scoped records that lower the
*effective* severity without deleting the finding. A wrongly closed finding can be **reopened as a
miss**; the original reasoning is kept. Every change records who (human / AI / system), when and why
in an **append-only audit trail** (enforced by database triggers).

Priorities, thresholds, watchlists and escalation rules are **the human's policy**, expressed as
configuration with per-group and per-host overrides. The agent applies it; by default it may not
accept risk above `P4`.

## Quick start

```sh
git clone https://github.com/77ph/fleetvuln && cd fleetvuln
export FLEETVULN_HOME=/var/lib/fleetvuln

python3 -m fleetvuln init --config examples/fleet.toml   # prints an admin (human) and an agent (AI) token once
python3 -m fleetvuln collect                              # pull inventory from hosts with ssh/local/docker reachability
python3 -m fleetvuln cycle                                # feeds -> correlate -> briefing -> notify
python3 -m fleetvuln briefing                             # what needs a decision, grouped by remediation
python3 -m fleetvuln explain web-01 CVE-2024-6387         # why (not) affected
python3 -m fleetvuln serve                                # API on 127.0.0.1:8470, UI at /ui
```

Requirements on the server: Python ≥ 3.9 (TOML config needs 3.11; JSON works everywhere), SQLite.
Nothing to `pip install`. Optional: `pip install .` for a `fleetvuln` command.

Push mode from a legacy host (only `sh` and `curl` needed):

```sh
sh collect.sh | curl -sf -H "Authorization: Bearer $INVENTORY_TOKEN" \
     --data-binary @- https://fleetvuln.example.internal/api/v1/inventory
```

The first full NVD sync without an API key takes 30–60 minutes (≈440k records, public rate limit;
much faster with the optional free key);
later cycles fetch deltas only. OSV bulk exports are downloaded only for the distributions your
inventory actually contains, and only the releases present in your fleet are stored in full.

## For the AI agent

Start with [docs/agent-guide.md](docs/agent-guide.md). In short:

```text
POST /api/v1/cycles {"wait": true}        run a cycle
GET  /api/v1/briefing                     needs_decision (remediation units), state changes, review due,
                                          escalations, coverage gaps, feed health, policy drift
POST /api/v1/findings/{id}/triage         applicability + rationale {checks:[{check,result,evidence}], conclusion}
POST /api/v1/findings/transition          bulk state change for a remediation unit
POST /api/v1/mitigations                  scoped, exposure-modifying mitigation
POST /api/v1/escalations                  hand a decision to the human
GET  /api/v1/openapi.json                 the full, machine-readable contract
```

Idempotent writes (`Idempotency-Key`), cursor pagination, `since_seq` deltas, structured errors,
least-privilege tokens (`read`, `inventory`, `agent`, `admin`).

## Documentation

* [docs/pilot.md](docs/pilot.md) — checklist for a first real deployment and how to report problems safely
* [docs/agent-guide.md](docs/agent-guide.md) — running fleetvuln as an AI operator
* [docs/mcp.md](docs/mcp.md) — `fleetvuln mcp`: typed tools for AI agents (MCP), pseudonymised by default
* [docs/sbom.md](docs/sbom.md) — importing CycloneDX SBOMs (images, Kubernetes workloads, any software with an SBOM)
* [docs/feed-authenticity.md](docs/feed-authenticity.md) — how genuine is downloaded feed data: per-source signatures, checks, residual risk
* [AGENTS.md](AGENTS.md) — rules for AI agents contributing code, tests or reviews
* [ROADMAP.md](ROADMAP.md) — where the project is going, and what is out of scope
* [docs/legacy-and-heterogeneous.md](docs/legacy-and-heterogeneous.md) — EOL systems, SSH-only hosts, appliances, source builds, air-gapped segments
* [docs/architecture.md](docs/architecture.md) — data model, correlation rules, extension points
* [docs/red-team-tooling-2026.md](docs/red-team-tooling-2026.md) — how agentic attack tools choose and reach targets, and the gaps that leaves for a host-side monitor
* [docs/requirements-traceability.md](docs/requirements-traceability.md) — every requirement ID → code → test
* [examples/fleet.toml](examples/fleet.toml) — a heterogeneous example fleet
* [contrib/](contrib/) — systemd units, cron entries

## Data sources (all free, no keys required)

OSV bulk exports (Debian, Ubuntu incl. Pro, Alpine, Rocky, AlmaLinux, Red Hat, SUSE/openSUSE and
language ecosystems), the Debian security tracker's per-release triage (why a release has no fix:
`no-dsa`, `ignored`, `undetermined`, … with the security team's reason), Ubuntu's per-release decisions from
Canonical's VEX archive (ignored, deferred, needs triage, not affected), Red Hat CSAF/VEX statements for
the RHEL family (affected, fix deferred, will not fix, not affected; every update signature-verified,
[docs](docs/feeds-redhat-vex.md)), NVD API 2.0 (CPE ranges and CNA data; key optional), CISA KEV, FIRST EPSS
(optional), public exploit availability (Metasploit modules, the Exploit Database index, nuclei
templates, PoC-in-GitHub: a weaponized or published exploit makes a reachable high-severity finding P1), and
your own OSV-format advisories from local directories (vendor bulletins,
appliances, in-house findings). New sources are plugins (`fleetvuln.sources` entry point).

## Relation to OpenCVE and CVE-Notifier

[OpenCVE](https://github.com/opencve/opencve) and
[CVE-Notifier](https://github.com/agent3137/CVE-Notifier) were studied as references. fleetvuln is
not a fork: OpenCVE is licensed under the Business Source License 1.1 (not an open-source license
until its change date) and its stack (Airflow, Django, PostgreSQL, Redis) conflicts with the
modest-footprint and air-gapped requirements; both projects are vendor/product-subscription
oriented rather than per-host inventory correlation. Ideas carried over: incremental feed cursors,
change detection, subscription-like watchlists, notification channels.

## Scope boundaries

fleetvuln decides *what matters* and tracks *state*. It is **not an auto-patcher** (remediation is
executed by the operator through separately governed tooling) and **not a network scanner**.

## License

[Apache License 2.0](LICENSE).
