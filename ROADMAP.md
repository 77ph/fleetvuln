# Roadmap

This file says where fleetvuln is going and, just as important, where it is not going. It is a plan,
not a promise. Items move when pilots show they matter more or less than we thought. Requirement IDs
refer to [REQUIREMENTS.md](REQUIREMENTS.md).

## What fleetvuln is for

CVE monitoring and **triage** for fleets that the large tools serve poorly:
- heterogeneous and legacy Linux (EOL distributions, source builds, vendored libraries);
- SSH-only boxes, appliances without a shell, air-gapped segments.

fleetvuln is built so that an **AI agent can operate it**, under a human-owned policy and a full audit
trail. Its output is a short list of **decisions**, such as "upgrade openssh on these hosts", not tens
of thousands of finding rows.

It is not a scanner of everything. Where another tool already finds vulnerabilities well (cloud
consoles, container registries), fleetvuln should **import** that inventory and add correlation,
triage and the briefing on top.

## Principles that every item must keep

- **Standard library only, and no new outbound network destinations.** New sources come in as **files**
  that the admin produces with tools they already trust, such as an SBOM, `ansible-inventory --list`
  or `aws ec2 describe-instances`. fleetvuln does not call cloud or orchestrator APIs itself.
- **No silent verdict changes** (golden corpus), **fictitious data in the repository**, and owner
  decisions for guarded paths. See [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
- **Every new input is validated as hostile.** That includes size caps, types and control characters,
  and the same rules as collector output.

## Released

| Version | Main content |
|---|---|
| 0.1.0–0.1.2 | Core: collector, OSV/NVD/KEV/EPSS feeds, correlation, triage lifecycle, API, UI, briefing |
| 0.1.3 | Security hardening (fuzzing and review), kernel subsystem gating, incremental correlation, feed circuit breaker, reliability |
| 0.1.4 | `fleetvuln mcp` (MCP server, pseudonymised by default), compact output and `stats`, AGENTS.md |

## Next

### 1. SBOM import (CycloneDX)
Accept CycloneDX JSON, as produced by Syft, Trivy or a build pipeline, as the inventory of a host or
an image:
- **Packages:** deb, rpm and apk packages map to `package`, with the source package where the SBOM
  gives it.
- **Language dependencies:** PyPI, npm, Go, Maven, crates.io, RubyGems, NuGet and Packagist map to
  `ecosystem`.
- **Everything else:** other components map to `source-build` with a CPE where present.
- **The subject:** the SBOM's operating-system component sets the host's OS.

This opens container images, Kubernetes workloads and any software that ships an SBOM, without
fleetvuln scanning anything itself. It comes as a CLI command and through `POST /api/v1/inventory`.
Inventory tokens stay bound to one host.

### 2. Ansible
- **Inventory import:** `ansible-inventory --list` JSON becomes fleet config. Groups map to groups,
  selected host variables map to labels, and `ansible_host`/`ansible_user` map to reachability (that
  last part needs the admin scope).
- **Remediation export:** briefing decisions become Ansible groups or `--limit` lists, such as
  "upgrade openssh on these hosts", so that a playbook applies them. fleetvuln decides; Ansible acts.

### 3. Cloud inventory import (AWS, Azure)
Import the JSON that the admin's own CLI produces (`aws ec2 describe-instances`, `az vm list`):
- instance tags become labels;
- region and account become labels;
- a public address becomes `exposure=internet`.

Managed services (RDS, Lambda runtimes, the control plane of managed Kubernetes) are patched by the
provider and stay out of scope.

### 4. Kubernetes workload mapping
Import `kubectl get pods -A -o json` to learn which workloads run which image. Together with SBOMs for
those images (item 1), findings can be answered by workload ("these 3 deployments run the affected
image"). Nodes are ordinary Linux hosts and are already covered.

### 5. Scope statement in the README
A short "who this is for, and who it is not for" section, matching this file.

## Later, if pilots ask for it

- **FreeBSD and other BSDs:** read `pkg info` in the collector. This needs an advisory source with
  good coverage of the ports tree (VuXML), because OSV coverage there is thin.
- **VEX:** read vendor VEX statements (OpenVEX, CycloneDX VEX) as "not affected" evidence with a
  source, and export fleetvuln's own triage decisions as VEX.
- **Ticketing hand-off:** turn decision units into issues, through a notifier plugin, not a built-in
  integration.

## Out of scope

- **Windows.** Its patch model (KB updates, MSRC) needs a different collector and advisory source. It
  would be a second product.
- **A hosted service or SaaS.** fleetvuln holds a map of a fleet's weaknesses and is meant to run inside
  the operator's own network.
- **Replacing cloud-native scanners** inside a single cloud. Import their results or the inventory
  instead.
- **Active scanning or exploitation checks.** fleetvuln reasons from inventory and advisories; it does
  not probe hosts over the network.

## How items are validated

- **Synthetic tests:** every item comes with tests on fictitious data (`CVE-2099-*`,
  `*.example.internal`).
- **Public artifacts:** SBOMs are generated from public images, and public example files are used.
  Our verdicts are compared with those of established scanners on the same input (differential
  testing). The differences are explained or fixed.
- **Pilots:** a real fleet that uses the feature, retested on owner-merged commits, with private
  reports. Items 2–4 need a pilot with Ansible, a cloud account or a Kubernetes cluster. Until then
  they are checked in a local lab.
