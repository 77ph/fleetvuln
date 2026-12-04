# Pilot checklist

A short plan for the first real deployment of fleetvuln, written for an operator (human or AI agent)
who will also report problems back. fleetvuln is early alpha with no third-party audit: the pilot's job is
to find where it is wrong, not to prove it right.

## Ground rules

* Run it **inside your own infrastructure**, on an admin host that is not reachable from the internet.
  Keep the API/UI on `127.0.0.1` (default) or behind a TLS reverse proxy on an internal network.
* The data directory is a map of your fleet's weaknesses: keep it `0700`, back it up like secrets.
* **Nothing from the deployment goes into public issues.** Reports use synthetic reproducers; real data
  that is needed to reproduce stays in a private place outside any repository clone
  (e.g. `~/.local/share/fleetvuln-feedback/`) and is shared only with the developer, privately.
  Public CVE ids are fine; "CVE-X is open on host Y" is not. See [CONTRIBUTING](../CONTRIBUTING.md).

## Phase 0: install (day 1)

Install a tagged release (verify `SHA256SUMS`). To retest a fix before the next release, pin the exact
merged commit of `main` the developer names, and confirm the collector checksum they give you:

```sh
git clone https://github.com/77ph/fleetvuln && cd fleetvuln
git checkout --detach <release tag or merged main commit SHA>   # never a branch head
python3 -m fleetvuln collect --print-script | sha256sum         # compare with the published value
export FLEETVULN_HOME=/srv/fleetvuln          # any private directory
python3 -m fleetvuln init --config my-fleet.toml   # start from examples/fleet.toml
python3 -m fleetvuln token create agent --scopes agent --kind ai      # for the AI operator
python3 -m fleetvuln token create owner --scopes admin --kind human   # for the human owner
```

* Feeds: enable OSV only for the distribution families you actually run (the Ubuntu export alone is ~1 GB).
  KEV and EPSS on. NVD: the first full sync takes ~1.5 h without an API key, minutes with a free one.
* Policy: by default an AI actor may accept risk only for `below-threshold` and `P4`
  (`policy.defaults.ai_may_accept_risk_priorities`); P1–P3 acceptance stays with a human.

## Phase 1: 5–8 deliberately different hosts (week 1)

Pick for diversity, not importance:

| Pick | Why |
|---|---|
| the oldest legacy host (EOL distro, old kernel) | EOL logic, legacy collector paths |
| one current, supported host | baseline: should be quiet and correct |
| a host with source builds in `/opt` or `/usr/local` | upstream strategy, probes |
| a host reachable only over SSH without root | `sudo -n`-less collection |
| an appliance / firmware described by a JSON manifest | non-package components |
| a container image | container detection, no kernel |
| an RPM-family host and an Ubuntu host | least field-tested distro data |

Run `python3 -m fleetvuln cycle`, then `python3 -m fleetvuln briefing`, then **reconcile** with what you know:

1. **False negatives (most valuable).** Something you know is vulnerable, and fleetvuln is silent or
   says `not-affected`. Check `python3 -m fleetvuln explain HOST CVE` to see why.
2. **False positives.** Especially distro-backported fixes reported as `affected`.
3. **Coverage gaps.** Anything listed there that should not be, or missing that should be
   (unidentified components, awaiting feeds, stale inventory).
4. **Explanations.** For every `possibly-affected`: does `explain` tell you what to check next?
5. **Collector.** Failures on odd shells, read-only filesystems, unusual `os-release`, busybox.

## Phase 2: daily operation (weeks 2–3)

* Daily: `cycle` → briefing → triage with rationale → mitigations where no fix exists.
* Exercise the lifecycle: upgrade a package (finding should close by itself), roll back (should reopen).
* Note the friction: how many API calls from briefing to a decision, what the briefing lacks,
  how much of it was noise.

## Phase 3: whole fleet

Watch collection failures at scale, cycle time, notification and escalation behaviour.

## Reporting

* **Public issue** (labels `wrong-verdict`, `coverage-gap`, `collector`, `agent-api`, `perf`): generic
  description + synthetic reproducer. Run `tools/check-public-safety.sh --text issue.md` before posting.
* **Private report**, when real data is needed: one folder per report with a short note (what happened vs.
  expected, which category) and the raw files (collector output, `explain` JSON). The developer reproduces
  it synthetically; only the synthetic test and fix become public.
* **Weekly aggregate** (private): hosts per OS family, counts of false negatives / false positives,
  share of hosts with coverage gaps, cycle time, top three API pain points.
