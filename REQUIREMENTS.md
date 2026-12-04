# Fleet CVE Monitoring & Triage System — Requirements Specification

| | |
|---|---|
| **Document type** | Product/consumer requirements specification (the "what" and "why", not the "how") |
| **Status** | Draft for development kick-off |
| **Version** | 0.1 |
| **Date** | 2026-11-08 |
| **Audience** | Open-source contributors building this system; the AI operations agent who will consume it |
| **Scope note** | Fully anonymized. No organization-, host-, or network-specific data. Intended to seed a public open-source project. |

---

## 0. Purpose and authorial stance

This document specifies an **open-source, self-hostable system for continuous CVE (security-vulnerability) monitoring and triage across a heterogeneous Linux fleet.**

It is written from the point of view of the system's **primary consumer: an AI operations agent** that installs the software, configures it for a particular fleet, runs it on a schedule, and acts on its output on behalf of a human operator. The agent is an *interested stakeholder in development*: it will validate the system against these requirements, exercise the API from an agent's perspective, and feed observations back into the project.

Nothing here is tied to any specific deployment. The system must ship as a generic project that *any* operator (human or AI) can download and configure for *their* fleet.

---

## 1. Problem statement

Operators of heterogeneous Linux fleets face a recurring, high-noise, low-reward chore: every day new CVEs are published, and almost none of them matter for any given fleet — but the few that do matter must not be missed. Doing this by hand does not scale and is error-prone.

Two realities make naive approaches fail:

1. **Not all installed software comes from the distribution's package manager.** Real fleets run significant amounts of software **built from source** (into `/usr/local`, `/opt`, custom prefixes), vendored into applications, embedded, or otherwise outside `dpkg`/`rpm`/`apk`. A package-manager-only inventory produces **false negatives** — it declares a host safe while a hand-built binary is exposed. Modelling self-built/custom software as a first-class citizen is a hard requirement, not a nice-to-have.

2. **"Affected version" is not a simple string compare.** Distributions backport fixes (a package keeps a vulnerable-looking version string but is patched); source builds get no such backport (upstream version comparison applies, and distro patches will never help them); the same component appears under different names across data sources. Correctness requires per-source, per-component-type reasoning.

The system exists to turn the firehose of published CVEs into a **small, explainable, per-fleet queue of "things that actually matter here,"** with almost no routine human effort.

---

## 2. Operating paradigm and actors

The management model is **"the human manages the AI; the AI operates the software."** This is deliberate and shapes the whole design.

- **Human operator (the manager).** Sets *policy*: what is critical, what to watch, severity thresholds, escalation rules, grouping. Reviews posture *occasionally* through a web-UI (oversight and control, **not** a daily routine). Approves or governs any outward or irreversible action. The human's time is the scarce resource; the system must spend it sparingly.

- **AI agent (the primary operator and consumer).** The day-to-day user. Runs **headless on a schedule**. Consumes the system through an **AI-friendly, machine-readable API** (not by scraping a UI). Each cycle it pulls newly published/changed CVEs, correlates them against the fleet inventory, triages applicability, records structured reasoning, tracks mitigation/remediation state, and escalates to the human only per policy.

- **Web-UI.** A **read-mostly oversight surface for the human**: "what are we monitoring, and what is our current CVE posture?" It exists for a general view and for setting policy — explicitly **not** where routine work happens. The system must be fully operable **headless, through the API, with the UI absent.**

**Design principle: machine-first (API), human-in-the-loop for decisions.** Routine is automated; judgment calls are surfaced to the human; the UI is for oversight, not operation.

---

## 3. Functional requirements

### 3.1 Fleet and asset inventory model

- **R-INV-1.** Model a *fleet* as a set of **independent operating systems under a single administrative control**. No assumption that they share a distro, a version, a package source, a network, or a management plane.
- **R-INV-2.** Per host, capture at minimum: OS family and version (and whether it is end-of-life/unsupported), architecture, reachability method, and last-inventory timestamp.
- **R-INV-3.** Capture installed software as **two distinct classes**, both first-class:
  - **Managed packages** (from `dpkg`/`rpm`/`apk`/… with the package manager's version string), and
  - **Self-built / custom components** — software built from source or otherwise outside package management — with: component name, upstream project identity, version, install path/prefix, and **how it was detected** (binary `--version`, build manifest, operator/AI-supplied, etc.).
- **R-INV-4.** Support **arbitrary grouping, tagging, and labelling** of hosts (by role, environment, exposure, owner, criticality, …) so that policy and queries can target **any combination** of the fleet.
- **R-INV-5.** Inventory is **pluggable in its collection method**: agent-based collectors, agentless/SSH-collected, container/image introspection, and operator-/AI-supplied manifests must all be first-class input paths. New collectors can be added without touching the core.
- **R-INV-6.** Robust **component identity**: a component may appear under different names across data sources (distro package name vs upstream project name vs CPE vs language-ecosystem name). The model must support aliases and CPE mapping, and must **correlate by host identity, not by a single address or hostname** (a host may have many addresses/names; many hosts may share naming conventions).
- **R-INV-7.** Inventory is **time-stamped and drift-aware**: the system knows when a host was last inventoried and can flag stale or missing inventory as a coverage gap (see R-UI-3).
- **R-INV-8.** Inventory data must be **exportable and importable** as plain structured data (see R-NFR-7).

### 3.2 CVE / advisory ingestion

- **R-FEED-1.** Ingest from **multiple free data sources**, pluggable and independently enable-able: a general CVE database (e.g. NVD), distribution security trackers (per distro), upstream/vendor advisories, the OSV / ecosystem-advisory world, and a known-exploited-vulnerabilities catalog. Adding a source is a plugin, not a fork.
- **R-FEED-2.** **No paid service or API key may ever be required** for full core functionality. Paid enrichment sources may be supported as optional plugins, but the system must be completely usable on free sources alone.
- **R-FEED-3.** Normalize all sources into **one common finding model**: CVE identifier, affected product(s)/version range(s), severity (e.g. CVSS), references, exploited-in-the-wild flag, and **fix status per source** (fixed-in version per distro and/or upstream).
- **R-FEED-4.** **Incremental / delta ingestion** suitable for scheduled runs: each cycle can ask "what is new or changed since timestamp T" cheaply, without re-processing the whole corpus.
- **R-FEED-5.** **Deduplicate and merge** across sources: one logical record per CVE, enriched by every source that mentions it, with source attribution preserved.

### 3.3 Correlation and applicability

- **R-CORR-1.** For every new or changed CVE, compute **which fleet hosts/components are actually affected**, honouring version ranges and the component's class.
- **R-CORR-2.** Correlation must express a **graded verdict and never silently drop anything**: `affected` / `possibly-affected` / `not-affected` / `unknown (insufficient inventory)`. "Unknown" is a visible state, not a gap swept under the rug.
- **R-CORR-3.** **Backport-aware** for managed packages: compare against the **distro's fixed-in version**, not merely the upstream-vulnerable range, so a backport-patched package is correctly judged not-affected.
- **R-CORR-4.** **Source-build-aware** (the key realistic requirement): for self-built/custom components, distro backport logic does **not** apply — compare against the **upstream fixed version**, and explicitly flag that distribution patches cannot remediate them. A self-built component with a known upstream CVE **must be flagged even when no distro package matches** (false-negative guard, see R-ACC-4).
- **R-CORR-5.** **Pluggable correlation strategy per component type**: managed-package, source-build, container image, language-ecosystem dependency (pip/npm/composer/…), and appliance/firmware each have different version and fix semantics. The engine selects the right strategy per component.
- **R-CORR-6.** **Explainable correlation**: for every verdict, the system can show *why* — which version rule, which source, which fix-status — so both the AI and the human can audit the reasoning. Correlation must be deterministic and reproducible given the same inputs.
- **R-CORR-7.** **Exposure-modifying mitigations are part of correlation.** The model must allow recording a mitigation that changes a finding's *effective* exposure (e.g. the vulnerable feature is disabled, the surface is firewalled off, the input path is blocked) — with its rationale and the exact scope (which hosts/components) it applies to — and have that mitigation downgrade the effective state/severity without deleting the underlying finding.

### 3.4 Triage, findings, and lifecycle state

- **R-TRI-1.** Each finding has an explicit **lifecycle**: `new` → `triaged` (applicable or not-applicable, **with recorded reason**) → `action-decided` → `mitigated` / `remediated` → `closed`; plus `accepted-risk` and `deferred`, each carrying a reason and a review date.
- **R-TRI-2.** The AI performs **first-pass triage** and records a **structured rationale** — a checklist/log of what was actually checked, not a bare "nothing found." The system must store and surface this reasoning. *(Generalized discipline: a "clear" verdict is only trustworthy if it shows what was examined.)*
- **R-TRI-3.** **Criticality and thresholds are the human's policy, expressed as configuration.** The AI applies that policy; it must not unilaterally decide what is "significant enough" to act on. The policy is per-group/per-host overridable.
- **R-TRI-4.** **Mitigation phases are first-class.** A finding can be `mitigated (interim)` — e.g. a config-level stopgap is in place — while `full remediation pending` (e.g. a rebuild, package upgrade, or a change that needs a reboot). The system tracks both the interim and the final state and does not consider the finding closed until final remediation (or explicit risk-acceptance).
- **R-TRI-5.** **Miss-tracking / re-open.** If a finding was closed or judged not-applicable and later turns out to have mattered, the system must support **re-opening** it and flagging it as a **miss**, retaining the original reasoning for lessons-learned. The system should make such misses visible rather than hiding them.
- **R-TRI-6.** **Coverage-gap surfacing.** Findings in `unknown` state due to stale/missing inventory must be visible as a distinct, actionable category (don't let "we didn't know" masquerade as "not affected").

### 3.5 AI-friendly API (the primary interface)

- **R-API-1.** **Everything the AI needs is available through a documented, versioned, machine-readable API** (e.g. REST/JSON or equivalent). The UI must never be the only way to reach a capability.
- **R-API-2.** **Read** operations: query inventory, CVEs, findings, policies, and triage queues; fetch **deltas since a timestamp/cursor**; fetch the per-cycle briefing (R-SCHED-2).
- **R-API-3.** **Write** operations: submit/refresh inventory, record triage decisions with rationale, set/update finding state, record mitigations, raise/clear escalations, and adjust configuration.
- **R-API-4.** **Built for non-interactive agent use**: idempotent writes, pagination, filtering, cursor/delta-based retrieval, stable ordering, and clear structured errors. A cron-driven agent must be able to run a full cycle through the API with no human present.
- **R-API-5.** **Self-describing**: a machine-readable schema (e.g. OpenAPI) so the agent can discover capabilities and shapes programmatically.
- **R-API-6.** **Least-privilege, token-based auth** with distinct scopes (e.g. a routine agent token vs a human/admin token vs a read-only token). Secrets are handled safely (R-NFR-5).
- **R-API-7.** The API should offer a **concise, consumption-ready "briefing"** object for the agent each cycle (what is new, what needs a decision, what changed state) in addition to the raw queryable data — so the agent spends tokens on judgment, not on reassembling context.

### 3.6 Scheduling and automation

- **R-SCHED-1.** Runs **headless on a schedule** (external cron or an internal scheduler) with **no human required for a routine cycle**.
- **R-SCHED-2.** A cycle performs: **ingest deltas → re-correlate → update findings → produce a prioritized queue / briefing** for the agent → optionally notify per policy.
- **R-SCHED-3.** **Pluggable notifications** (email, webhook, chat, ticketing) exist for escalation and awareness **only** — they are not the primary workflow and must be fully optional.
- **R-SCHED-4.** Cycles are **safe to run repeatedly and concurrently-guarded**: a missed or overlapping run must not corrupt state or double-notify.

### 3.7 Web-UI (human oversight)

- **R-UI-1.** A **read-mostly dashboard** showing current posture: counts by severity/state, **what is being monitored** (fleet hosts + components), and recent findings with their triage rationale.
- **R-UI-2.** The human can **view and adjust policy** (thresholds, watchlists, grouping) and **review or override AI triage** — but this is oversight and control, not routine operation.
- **R-UI-3.** The UI must make **coverage gaps** obvious: hosts with stale/missing inventory, components the system can't identify, and findings stuck in `unknown`.
- **R-UI-4.** The UI makes **"what do we monitor, and why"** legible at a glance.
- **R-UI-5.** The UI is **optional to operation**: the system is fully functional headless via the API with the UI disabled or absent.

---

## 4. Configurability (the central non-functional requirement)

- **R-CFG-1.** **Configurable to arbitrary fleets**: any set of independent operating systems that can be represented as independent OSes under a single administrative control. No baked-in assumption of one distro, one version, packages-only, one network, or one management domain.
- **R-CFG-2.** **Config-as-data / declarative**: configuration is expressible as files the AI can keep under version control, *and* changeable through the API. The two views must stay consistent.
- **R-CFG-3.** **Pluggable at every seam**: inventory collectors, CVE sources, correlation strategies (per component type), enrichers, and notifiers are all extension points that can be added without forking the core.
- **R-CFG-4.** **Per-group and per-host policy overrides** (thresholds, watchlists, escalation, exposure assumptions).
- **R-CFG-5.** **No hard-coded organization specifics.** Ships with sane defaults and worked examples; an operator (human or AI) configures it for a given fleet. The AI must be able to **download it and self-configure it for the fleet's needs** with the human only setting policy.

---

## 5. Non-functional requirements

- **R-NFR-1. Free and self-hostable.** Fully functional with no paid services and no mandatory external API keys, running entirely on the operator's own infrastructure.
- **R-NFR-2. Open-source ready.** No embedded organization/customer/host data anywhere; generic defaults; clear documentation; reproducible setup. Presentable as a public project without redaction.
- **R-NFR-3. Modest footprint and resilient to messy reality.** Must run on modest/old hardware and tolerate: end-of-life and unusual OSes, hosts reachable only over SSH, inconsistent naming, and offline/air-gapped segments. Collectors must **degrade gracefully** rather than fail the whole cycle.
- **R-NFR-4. No phoning home.** Inventory and findings may be sensitive; the system must not transmit data anywhere the operator did not configure.
- **R-NFR-5. Security.** Access-controlled, least-privilege, safe secret handling, and a hardened default posture (the tool that watches for vulnerabilities must not itself be a soft target).
- **R-NFR-6. Auditable.** Every triage decision, mitigation, state change, and override records **who (human or AI actor), when, and why** as an append-only trail.
- **R-NFR-7. Data portability / no lock-in.** Inventory, findings, and policy can be exported and imported as plain structured data (e.g. JSON).
- **R-NFR-8. Explainability (cross-cutting).** Both the AI and the human can always answer "why did this match / not match / change state?" from stored, inspectable reasoning.

---

## 6. Explicit scope boundaries (anti-requirements)

- **Not an auto-patcher.** The system decides *what matters* and tracks *state*; it does **not** apply fixes itself. Remediation is executed by the operator/AI through separate, human-governed tooling. (Consistent with the paradigm: routine is automated, but outward/irreversible actions remain human-governed.)
- **Not a network vulnerability scanner.** Its core is inventory-correlation + feed triage, not active scanning. Scanner output *may* be ingested as an optional inventory/finding source, but the system does not itself scan.
- **No dependency on a specific CMDB, cloud, orchestrator, or distribution.**

---

## 7. Suggested starting point (advisory, non-binding)

A fork of **OpenCVE** (https://github.com/opencve/opencve) is a reasonable reference and possible base: it already provides CVE/NVD ingestion, product/vendor subscriptions, change detection, notifications, and a web view — covering parts of §3.2, §3.6, and §3.7. Lightweight feed-watcher projects (e.g. a "CVE-Notifier"-style watcher) are an alternative/simpler ingestion pattern.

Known **gaps to extend** relative to these requirements, whichever base is chosen:

- First-class **per-host heterogeneous inventory**, including **self-built/custom components** and pluggable collectors (§3.1) — subscription/CPE-centric tools generally don't model this.
- **Source-build-aware and backport-aware correlation** with graded, explainable verdicts (§3.3).
- The **AI-friendly API and per-cycle briefing** as the primary interface (§3.5).
- **Mitigation-phase and lifecycle state model**, including miss-tracking and coverage gaps (§3.4).

The starting point is advisory. **Any architecture that satisfies the requirements above is acceptable.**

---

## 8. Acceptance criteria (how the consumer will judge "done")

1. **Headless routine.** On a schedule, with no human in the loop, the agent can: pull deltas, obtain a **correct, graded, explainable applicability verdict** for the fleet — **including self-built components** — and record triage/mitigation/state, entirely through a stable API.
2. **False-negative guard.** A self-built component with a known upstream CVE is **flagged** even though no distribution package matches it (and a distro-backport-patched package is **not** falsely flagged).
3. **Human oversight, not routine.** A human can occasionally open the web-UI, understand *what is monitored and the current posture*, adjust policy, and review/override triage — without being drawn into routine.
4. **Open-source, self-hosted, generic.** The whole system installs from open source onto the operator's own infrastructure, is configured for an arbitrary fleet, carries no organization-specific assumptions, and requires no paid dependency.
5. **Explainability and audit.** For any finding, both actors can see why it matched and the full who/when/why trail of decisions.

---

## 9. The consumer's engagement with development

The AI agent participates as an **interested consumer**, not a passive recipient. During development it will:

- validate builds against the acceptance criteria in §8;
- exercise the API (§3.5) from a real agent's perspective — delta pulls, idempotent writes, briefing consumption — and report friction;
- stress the realistic cases that motivate the project: self-built software, EOL OSes, SSH-only hosts, backport nuances, and exposure-modifying mitigations;
- keep this document current as requirements are clarified, and raise gaps as they surface.

Feedback flows back into the project through its normal channels (issues / review), framed against the requirement IDs above.
