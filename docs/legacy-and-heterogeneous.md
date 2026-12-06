# Legacy and heterogeneous fleets

fleetvuln assumes nothing about how your hosts are managed. This page collects the practical cases.

## Collecting inventory

| Situation | Method |
|---|---|
| Normal Linux host, SSH from the fleetvuln server | `reachability = { method = "ssh", target = "user@host" }` (+ `port`, `jump`, `identity`, `sudo`) |
| Host that may not be reached from the server (DMZ, other network) | **push**: cron on the host runs `collect.sh \| curl --data-binary @-` with an `inventory`-only token |
| Air-gapped island | run `sh collect.sh > host.inv`, carry the file over, `fleetvuln collect --file host.inv --host-id X` |
| Container image | `reachability = { method = "docker", image = "registry/app:tag" }` (runs with `--network none`; kernel and DMI identity of the build host are ignored) |
| Running containers on a host | found by that host's collector (root): each becomes `<host>/<name>` with its own packages; `FV_CONTAINERS=0` turns it off. See `docs/reachability.md#containers` |
| Appliance / firmware / no shell | declare components in `[[components]]` (class `firmware`, with `cpe`), or via `POST /hosts/{id}/components` |
| Vendored libraries, static builds | declare them (path + version + cpe); or drop `*.tsv` files in `/etc/fleetvuln/components.d/` on the host |

The collector (`fleetvuln/collectors/collect.sh`) is POSIX sh: tested with dash, bash and busybox
ash. It needs no root: package databases are world-readable, and binary probes run only for
executables **not owned by any package** (in `$PATH`, `/usr/local`, `/opt/*`, `/srv/*`,
`$FV_EXTRA_DIRS`) with `--version`-style arguments and stdin from `/dev/null`. Legacy release files
(`/etc/redhat-release`, `/etc/debian_version`, `/etc/alpine-release`, `/etc/SuSE-release`) are
understood when `/etc/os-release` does not exist (CentOS 5/6, Debian ≤ 6).

### Exposure: what listens, what runs, what the kernel can load

Since 0.1.6 the collector also reports, read-only (`FV_EXPOSURE=0` turns it off):

* **listening sockets** (`ss`, else `netstat`, else `/proc/net/*`): protocol, address, port, the executable
  behind it and the package that owns that executable. Without root only the collector user's own processes
  are named. An executable shown as `… (deleted)` was replaced on disk after the process started: the running
  code is the version from before the last upgrade, and a restart finishes it;
* **kernel modules that an unprivileged `socket()` autoloads** (`sctp`, `dccp`, `tipc`, `rds`): `loaded`,
  `builtin`, `blocked` (an `install <module> /bin/false` line, or module loading disabled), `loadable`, or
  `loadable-blacklisted` (a `blacklist` line does not stop autoloading), or `absent`;
* **nginx features** enabled anywhere in its configuration (`http2`, `http3`, `mail`, `mirror`, `ssi`), read
  from the configuration files with comments removed. `sites-available` and backup files are skipped, since
  nginx does not load them.

The briefing's coverage shows hosts listening on a public address (`public_listeners`; the derived exposure
is `internet` unless the host's `exposure` label says otherwise), services running replaced binaries, and
autoloadable modules. A host with private addresses only may still be reachable through NAT or port
forwarding, which the host cannot see. There the `exposure` label stays the operator's statement.

**Where nginx hands requests on.** The collector also reports `nginx.upstreams` (which of `fastcgi`, `proxy`,
`uwsgi`, `scgi`, `grpc` the configuration uses), `nginx.fastcgi` (the `fastcgi_pass` targets, an `upstream` name
resolved to its servers; `unresolved` or `variable` when it cannot be), and `php.fpm_pools` (`version|listen|up`
per php-fpm pool: Debian `/etc/php/<v>/fpm/pool.d`, RHEL `/etc/php-fpm.d`, Remi; `up` when the socket or port is
bound now). A PHP package behind nginx is then reachable only on the branch a `fastcgi_pass` reaches: on a host
running php8.3-fpm for its sites, PHP 7.4 or a vendor PHP 8.1 left installed is not reachable from the internet,
and on a pure reverse proxy (no `fastcgi_pass`) no PHP is. A branch whose only pools nginx passes to were not running when collected is not reachable either (the note says so; starting the pool makes it reachable on the next collection). The `-cli` packages are never reachable. When a target
cannot be mapped to a pool, another web server also listens publicly (Apache with mod_php), or the collector is
older, the previous rule applies (served through the public web listener).

**What the configuration rules out.** Two of these facts make a finding weak evidence. The verdict is kept,
and the policy caps the effective severity (default `low`). Such findings build no attack path:
- `module-not-loadable`: a kernel CVE whose description names `sctp`, `dccp`, `tipc` or `rds`, on a host where that
  module is `blocked` or `absent`. The cap is `module_not_loadable_cap`. `loadable-blacklisted` is not blocked,
  because a blacklist line does not stop autoloading.
- `feature-off`: an nginx CVE whose description names only optional modules (HTTP/2, HTTP/3/QUIC, mail,
  mirror, SSI) none of which is enabled in its configuration. The cap is `feature_off_cap`. Flaws in core code
  and collections without the facts are not affected, and neither are collections from before the collector read
  Debian's `sites-enabled` symlinks (no `nginx.conf_files` fact). A configuration that `include`s files from outside the
  reported `conf_dirs` can hide an enabled module: the note names the directories that were read.

Turning the module or feature on lifts the cap on the next collection.

Being in KEV does not override this. A known-exploited flaw that the host's own configuration rules out is
P2 by default, not P1, and raises no `known-exploited` escalation (policy condition `ruled_out_by_config`).
It stays listed with a note saying why, and it returns to P1 as soon as the feature or module is turned on. One
example: HTTP/2 Rapid Reset (KEV) on an nginx host where HTTP/2 is not enabled.

**Which addresses count as public.** The reference is the "Globally Reachable" column of the IANA IPv4 and
IPv6 Special-Purpose Address Registries (RFC 6890 and later updates). fleetvuln uses the standard library's
`ipaddress.is_global` plus one deliberate deviation: the documentation ranges (RFC 5737, RFC 3849) count as
public, because the tests may only use them and no real host has them. Checked against the registries on
CPython 3.9.25, 3.10.22, 3.11.18, 3.12.16, 3.13.18 and 3.14.10, and on older patch releases (3.9.2, 3.11.4,
3.12.3, plus a distribution's 3.12.3 with backports):

* everything a server's address is in practice (RFC 1918, CGNAT 100.64/10, loopback, link-local, unique-local
  fc00::/7, unspecified, IPv4-mapped, ordinary global unicast) is classified the same as the registry on every
  version;
* every version calls `5f00::/16` (SRv6 SIDs, RFC 9602, 2024) global; the registry says not;
* releases before the CVE-2024-4032 fix (3.9 < 3.9.20, 3.10 < 3.10.15, 3.11 < 3.11.10, 3.12 < 3.12.4) differ
  on IPv6 service blocks: anycast prefixes (PCP, TURN, AMT, AS112, ORCHIDv2) are not global, `64:ff9b:1::/48` and
  `2002::/16` (6to4) are, and so is `3fff::/20` (documentation, RFC 9637), which a distribution's backported
  3.12.3 also gets wrong;
* multicast is "global" in `ipaddress` and a separate registry for IANA. Nothing listens on it as a server.

None of these blocks is an address a host serves from, so the differences do not change a host's exposure. A
version-independent table would mean shipping the special-purpose blocks as literals, which the repository's
public-safety check forbids outside RFC 5737. That is an owner decision if the exotic blocks ever matter.

## Host identity

Identity is the configured host `id`, else the machine-id, else the hostname. Addresses and names
are stored as aliases (the API accepts them wherever a host id is expected) but never define
identity. Cloned VMs often share a machine-id: fleetvuln keeps them separate by host id and reports
the duplicate as a coverage gap.

## How packages on each OS are judged

| OS | Advisory data | Comparison |
|---|---|---|
| Debian 7+ (and 3.0–6.0 historical DSA) | OSV Debian (security tracker, DSA, DLA) | dpkg, by source package |
| Ubuntu (LTS, interim, **Pro/ESM**) | OSV Ubuntu (USN, UBUNTU-CVE; Pro ecosystems) | dpkg, by source package; a fix available only via ESM is labelled as such |
| Alpine | OSV Alpine (secdb) | apk, by origin |
| Rocky / AlmaLinux / RHEL | OSV Rocky, AlmaLinux, Red Hat | rpm (epoch:version-release), by binary package |
| CentOS, Oracle Linux, Scientific | **lineage**: Red Hat data for the same major release, confidence `medium` | rpm |
| SUSE / openSUSE | OSV SUSE / openSUSE | rpm |
| Anything else / release missing from the data | upstream fallback (below) | generic |

### End-of-life and uncovered releases

When the distribution has **no statement** for this release:

* if the tracker lists the package for *other* releases of the same distribution and this release is
  supported → `not-affected` (confidence `medium`);
* otherwise the package's upstream version (epoch and distro revision stripped) is compared with
  upstream ranges:
  * inside the range, vulnerability **published after the release's EOL** → `affected`
    ("no vendor fix can exist");
  * inside the range, published before EOL → `possibly-affected` (a vendor backport may exist);
* packages without a known upstream identity cannot be checked this way; the count is reported per
  host under `coverage_gaps.unchecked_packages_on_uncovered_hosts`. Extend identities with
  `[aliases.<name>]` in the config.

EOL dates ship in `fleetvuln/data/distros.json` (standard/LTS support) and can be overridden per host
(`eol = true|false`), e.g. for hosts under a paid extended-support contract.

Before a distribution's feed has synced for the first time, packages on that OS are **not**
upstream-checked (that would flood the queue with noise); the host appears under
`coverage_gaps.awaiting_distro_feed` instead.

Application dependencies (lock files, pip packages, extensions) are matched against OSV's language ecosystems
(Packagist, npm, PyPI, crates.io, ...). The `osv` feed fetches an ecosystem once the inventory has a component in
it (`ecosystems: ["auto"]`), so it starts at the next `fleetvuln feeds sync osv` after the first such inventory.
Until then those components are listed under `coverage_gaps.awaiting_ecosystem_feed`: zero findings there means
not checked yet, not clean.

### Packages the distribution did not build

A package installed from a vendor's own repository (for example `nodejs` from NodeSource, Docker, a PPA, an
rpm with another Vendor) can share its name with the distribution's package, but it is a different build,
often of a different upstream branch. The distribution's fixed-in data does not describe it, in either
direction. The collector reports each deb's `Maintainer` and each rpm's `Vendor`, and fleetvuln classifies
the origin with `fleetvuln/data/package_origins.json`:

* **rpm:** a Vendor that is set and is not the distribution's (e.g. not "Rocky Enterprise Software
  Foundation" on Rocky) means a third-party build;
* **deb:** only positive evidence counts, because Debian maintainers often use personal addresses: a
  known vendor address (`@nodesource.com`, `@docker.com`, …) or a vendor marker in the version
  (`nodesource`, `pgdg`, `~ppa`, `deb.sury.org`, …). Anything else is treated as the distribution's.

A third-party package is compared with **upstream** version ranges, like a source build, with confidence
`medium` and a note that names the origin. The remediation is an update from the vendor's repository. Each
such package is listed under `coverage_gaps.third_party_packages`, with `upstream_data: false` when no
upstream identity is known and so no vulnerability data applies to it.

Some repackagers keep older branches patched without changing the upstream version: `deb.sury.org` carries
security fixes into end-of-life PHP branches, and PPAs often do the same (`backporting_vendors` in the
table). On their builds an upstream range match is only `possibly-affected` (`weak_evidence:
vendor-backports`, confidence `low`), and the note says how to check: the CVE id in the package changelog
(`zgrep CVE-… /usr/share/doc/<package>/changelog.Debian.gz`) means this build has the fix. The default
`known-exploited` escalation needs `affected`, so these findings are not escalated. The KEV priority rule
still makes them P1 so that they are checked first. Vendors that ship upstream releases as they are
(NodeSource, Docker, PGDG, …) stay `affected` on a version match.

Ubuntu's transitional debs that only install a snap (version `1snap1`, e.g. `chromium-browser`, `firefox`)
carry no code: they are `not-affected`, with that reason in `explain`. The snap itself is not inventoried.

Inventory from a collector older than 0.1.5 has no Maintainer or Vendor: only the version markers apply.

## Source builds

A component of class `source-build` (or `firmware`) is compared with upstream applicability data
only: NVD CPE ranges first, CNA-supplied product/version ranges (from the CVE record) when NVD has
not analysed the CVE, and — for recent CVEs with no structured data at all — a whole-word match of
the component's name in the description (`possibly-affected`, confidence `low`). Remediation for
these is always `rebuild-or-upgrade-upstream`: distribution updates do not touch them.

Upstream identities for ~40 commonly hand-built projects ship in
`fleetvuln/data/known_components.json` (OpenSSL, OpenSSH, nginx, Apache httpd, PHP, Python, Node.js,
Redis, PostgreSQL, MySQL/MariaDB, BIND, curl, HAProxy, Squid, Exim, Postfix, Dovecot, Samba, sudo,
OpenVPN, Java, Tomcat, Asterisk, Kamailio, Zabbix agent, glibc, …). Components without an identity
are listed as `unidentified_components`.

## Kernels

The **running** kernel (`uname -r`) is what is exposed. If a distribution package provides it, it is
judged with the distribution's data; if the fixed kernel is installed but not running, the
remediation is `reboot` and the host is listed under `coverage_gaps.reboot_pending`. Installed
kernel images, headers and `linux-libc-dev` are not reported separately. A kernel no package
provides is a custom build and is compared with upstream (NVD `linux:linux_kernel`) ranges.

**Subsystems newer than the running kernel.** Distribution data often marks every kernel CVE of a
release "affected" without regard to the running kernel's feature set. On an old LTS kernel, that
includes flaws in subsystems the kernel does not contain at all, such as io_uring (5.1), ksmbd
(5.15) or bcachefs (6.7). When a CVE description unambiguously names a subsystem from
`fleetvuln/data/kernel_subsystems.json` that is newer than the running kernel's base version:

* the **verdict is kept**;
* the finding carries `weak_evidence: "subsystem-absent"` with the reason in its notes;
* its effective severity is capped by `policy.defaults.kernel_subsystem_absent_cap` (default `low`;
  `null` turns this off).

rpm-family kernels are not gated, because their vendors backport whole subsystems. Subsystems that
were widely backported to older distribution kernels (WireGuard, MPTCP) are not in the table.

### Live patches

The collector reports the kernel live patches loaded now (`fact.livepatch`: the enabled entries of
`/sys/kernel/livepatch/`, readable without root; Canonical Livepatch and kpatch use it). Which CVEs a
patch fixes is not visible there, so kernel verdicts stand. Kernel findings on such a host carry a note
("may already be fixed in memory"), and the host is listed under `coverage_gaps.livepatched_hosts`. Check
the provider's status (`canonical-livepatch status`, `kpatch list`) before scheduling a reboot, and record
what it covers as a mitigation. KernelCare does not use this interface and is not detected.

## Air-gapped operation

* `feeds.offline = true` refuses any network access by feed plugins.
* OSV: mirror `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/{all.zip,modified_id.csv,<ID>.json}`
  to a directory and set `feeds.osv.base_url = "file:///srv/mirror/osv"`, or import zips with
  `fleetvuln feeds import osv Debian-all.zip` (sets the delta cursor).
* Debian tracker: copy `data/CVE/list` from the security tracker's repository
  (`https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/CVE/list`) and set
  `feeds.debian-tracker.url = "file:///srv/mirror/debian-cve-list"`.
* Red Hat VEX: verify and import the archive once (`zstd -dc csaf_vex_<date>.tar.zst | fleetvuln feeds import
  redhat-vex -`), then mirror the documents with their `.asc` files and set `feeds.redhat-vex.base_url` and
  `key_file` ([details](feeds-redhat-vex.md)).
* Ubuntu VEX: copy `https://security-metadata.canonical.com/vex/vex-all.tar.xz` and set
  `feeds.ubuntu-vex.url = "file:///srv/mirror/vex-all.tar.xz"`.
* NVD: save API pages (JSON) and `fleetvuln feeds import nvd /srv/mirror/nvd/`.
* KEV: `fleetvuln feeds import kev known_exploited_vulnerabilities.json`.
* Local advisories (OSV format, any ecosystem, `cpe` for vendor:product) from `feeds.local.paths`.

## Binaries rebuilt in place and vendored libraries

Long-lived hosts often carry a package whose binary was later replaced by a local build: the package
database still says `nginx 1.x` while the binary on disk is a newer self-built release, frequently with
its own statically linked OpenSSL (`--with-openssl=<dir>`). Trusting the package database alone gives
both false positives (old package version) and false negatives (the vendored library is invisible).

The collector therefore runs the version probe on known binaries *even when a package owns them*
(`nginx -V` also prints build information) and the server compares the binary's self-reported version
with the owning package:

| Situation | Result |
|---|---|
| versions agree (incl. distro forms like `5.1` vs `5.1.16`, `+really` reverts) | nothing extra: the package is authoritative |
| same product, binary reports an older, incomparable or only patch-level-newer version (same major.minor) | **packaging, not a rebuild** (pre-release snapshots, patched builds keeping the original string, distributions shipping upstream patch levels such as a bash X.Y.N package whose binary reports X.Y.N+2): the package verdict and its backports stay authoritative; listed as informational `binary-version-differs-within-packaging` |
| same product, binary on a *newer major.minor release line* | **rebuilt in place**: a source-build component with the binary's version; the package component is marked superseded and no longer produces findings |
| owned by a different product's package (an app shipping its own interpreter) | **bundled copy**: an extra source-build component; the package is still evaluated |
| build string shows a statically vendored TLS library | **vendored library**: its own source-build component |

All of these appear under `coverage.package_binary_drift` in the briefing, with a hint that distribution
updates will not fix them.

A rebuild replaces the whole install, not one package: for products listed with `superseded_siblings` in
`fleetvuln/data/known_components.json` (nginx: the metapackage, `nginx-*`, `libnginx-mod-*`; Apache httpd), the
packages of the same source and version are superseded with the binary's owner, and their findings close
with that reason. Libraries other programs still load (`libssl*` next to a rebuilt `openssl`) are never
listed: the rebuilt tool does not replace them.

## Unbounded CPE matches

Some NVD records list a product without any version constraint (`cpe:...:php:php:*`). For a current
source build such a match carries almost no information, and old records of this kind accumulate as
`possibly-affected` noise. Findings whose *only* evidence is an unbounded CPE on a vulnerability older than
`policy.defaults.unbounded_match_min_age_years` (default 5) keep their verdict but have their effective
severity capped at `unbounded_match_cap` (default `low`), which puts them below threshold. They remain
queryable (`weak_evidence: unbounded` in the explanation); set the cap to `null` to disable.

## Why a Debian release has no fix

OSV says a Debian package is affected with no fix, but not *why*. The Debian security tracker says it,
per release, and fleetvuln keeps it (`feeds.debian-tracker`, on by default when the fleet has Debian-family
hosts; the file is fetched again only when it changed). Ubuntu: [below](#ubuntu).

| tracker status | what fleetvuln does |
|---|---|
| `not-affected` (e.g. "vulnerable code not present") | verdict `not-affected`, with the reason |
| `undetermined` | verdict `possibly-affected`: the team has not decided yet |
| `no-dsa`, `ignored`, `postponed` (e.g. "Minor issue", "minizip not built") | verdict kept; effective severity capped at `policy.defaults.distro_no_dsa_cap` (default `medium`, `null` to disable) |
| `end-of-life` | verdict kept, no cap: the package gets no more security support in that release |
| urgency `unimportant` | the existing `distro_negligible_cap` (default `low`) |

The status and the team's reason are in the finding's explanation (`distro_note`) and in its remediation
note, and `distro_status` works as a filter and group-by dimension:
`fleetvuln stats --by distro_status,priority`. The reason is third-party text: read it as data.

For the RHEL family the same role is played by Red Hat's VEX statements (fix deferred, will not fix, out of
support scope, not affected), used when the host's own distribution has no statement: see
[feeds-redhat-vex.md](feeds-redhat-vex.md).

### Ubuntu

For Ubuntu the same decisions come from Canonical's VEX archive (`feeds.ubuntu-vex`, on by default when the
fleet has Ubuntu hosts). It is one file of about 85 MB, read as a stream, about 3–4 minutes once a day. Only
the fleet's releases and installed package names are kept, and the archive is read again when the
fleet gains a release or a package. The Ubuntu Pro (ESM) statement of a release applies to hosts with Pro
enabled, the main archive's to the others.

| Ubuntu's statement | note | what fleetvuln does |
|---|---|---|
| not affected, with the team's reason | `not-affected` | verdict `not-affected` |
| under investigation (the tracker's `needs-triage`) | `undetermined` | verdict `possibly-affected` |
| deferred | `postponed` | verdict kept; capped at `distro_no_dsa_cap` |
| decided to not fix it (`ignored`) | `ignored` | verdict kept, **no cap**: Ubuntu also uses it for superseded HWE kernels and unmaintained packages, where the remedy is to move to another package |
| no longer supported | `end-of-life` | verdict kept, no cap |
| being actively worked on | `pending` | verdict kept; the note says a fix is coming |
| needs fixing, fixed, not in the archive | — | nothing to add to OSV |

The archive carries no signature: see [feed-authenticity.md](feed-authenticity.md).

## The distribution's own rating

CVSS rates a flaw in the abstract; the distribution rates it for its build and configuration. The two
often disagree: Ubuntu rates many CVEs `medium` that NVD scores `critical`. By default the effective
severity is at most **one step above** the distribution's rating
(`policy.defaults.distro_rating_max_steps`, `1`; `0` = never above it; `null` turns it off). The rating is
Ubuntu's priority, Debian's urgency or Red Hat's impact: `negligible`/`unimportant` count as `low`,
`moderate` as `medium`, `important` as `high`. A finding in KEV or on the watchlist is not capped. The
cap is noted in the explanation, and a finding the distribution has not rated keeps its CVSS severity.

Priority and escalation rules can also use the rating directly: `min_distro_priority` and
`max_distro_priority` (`low|medium|high|critical`), for example
`{"if": {"max_distro_priority": "low"}, "priority": "P4"}`. Neither holds when the distribution has not
rated the CVE.
