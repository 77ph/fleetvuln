# Reachability

How fleetvuln decides whether a vulnerability on a host can be reached by an attacker, and why the answer
comes in states rather than as yes or no. Code: `fleetvuln/exposure.py` (`reach_state`), data:
`fleetvuln/data/attack_paths.json`, policy conditions `reach` and `reachable`.

## The attacker's point of view

A vulnerability matters when an attacker can get from where they are to the vulnerable code. An attacker does not
follow the defender's component list. They follow paths: the internet → a listening socket → the process behind
it → whatever that process hands their input to → a local flaw once they run code on the host. Reachability is
therefore a question about a path through the host, not a property of a package.

Attack-graph work (MulVAL and its successors) puts this as monotonic rules over facts: the attacker can reach
`X` if they can reach something that hands input to `X`. fleetvuln follows the same shape with the facts the
collector reads:
1. **Entry.** The host faces the internet (an `exposure` label, or a listener on a public address), the flaw is
   network-exploitable, and the component either listens publicly or is reached through a public listener.
2. **Hand-off.** A web server hands requests on to an application server: nginx `fastcgi_pass` or an Apache
   `proxy:` handler to a php-fpm pool, mod_php inside Apache, `proxy_pass` to a backend. Only what a hand-off
   reaches is exposed: a PHP branch the web server never passes a request to is installed, not exposed.
3. **Input parsers.** Libraries that parse what the application gives them (images, XML, archives, fetched
   URLs) are reached only if the application routes attacker input to them.
4. **Foothold.** Once the attacker runs code on the host, every local flaw (`AV:L`) and every loopback service is
   reachable. Attack paths (`fleetvuln/attack_paths.py`) chain an entry with local escalations to root.

## Five states

| State | Meaning | Counts as reachable |
|---|---|---|
| `reachable` | the collected facts show a path from the internet | yes |
| `unverified` | it would be reachable, but a fact needed to show or refute it is missing (a collector without root cannot attribute a listener; an older collector does not report nginx wiring) | yes |
| `conditional` | a path exists only under a condition stated in the note: a foothold on the host (`AV:L`, `AV:P`), an adjacent network (`AV:A`), an application handing attacker input to a parser, a kernel flaw with no vector yet, or one in a kernel subsystem that takes no network input (below) | no, but chained after a foothold |
| `unreachable` | the facts show no path from the internet: nothing listens publicly, a client or tool package, no public web listener, a PHP branch no `fastcgi_pass` reaches or whose pool was not running, a PHP built from source while the running php-fpm is from another build | no |
| `not-exposed` | the host does not face the internet | no |

Each finding on an internet-facing host carries the state and its reason in `explanation.reachability` and in a
note. The default policy uses the boolean `reachable` (`reachable` or `unverified`). Rules can test states
directly: `{"if": {"reach": ["conditional"], "min_severity": "critical"}, "priority": "P2"}`.

## The kernel

An `AV:N` score on a kernel CVE does not tell you where the bug is. From the internet an attacker reaches the
kernel's network code, not its GPU driver, file systems, USB stack or KVM. The kernel CNA's descriptions name the
subsystem (`… has been resolved: drm/amd/display: …`). The lists in `data/attack_paths.json` classify it:
- `kernel_remote_subsystems` (the network stack, netfilter, NIC drivers, `sunrpc`, `nfsd`, `ksmbd`, NVMe over
  TCP): the vector stands, so the finding is `reachable`;
- `kernel_adjacent_subsystems` (Bluetooth, Wi-Fi, NFC, CAN, 802.15.4): `conditional`, because it needs an adjacent
  network;
- `kernel_local_subsystems` (DRM, file systems, memory management, the scheduler, BPF, io_uring, KVM, USB, SCSI, …):
  `conditional`, because it needs a foothold.

Network code that is a module loaded only when the host uses it also needs that module. Examples: SCTP, RDS,
the ceph client, RDMA, X.25, DRBD, NVMe over fabrics, usbip, OCFS2, VXLAN, IPVS, the NFS and SMB servers, the SMB
client (`cifs`) (`network_modules` in `data/kernel_subsystems.json`). The module is taken from the fix's subsystem path
(`smb: client:` is `cifs`, `smb: server:` is `ksmbd`). An RDMA target (`IB/isert`, `IB/srpt`, `RDMA/rxe`, `RDMA/siw`)
is its own module: a loaded `ib_core` stack does not make an iSER or SRP target listen. When the path names such a
module:
- **loaded or built in:** the rules above apply;
- **loadable but not loaded:** `conditional`. A packet from the internet cannot load it; a process on the host can;
- **blocked or absent:** `unreachable`;
- **not reported** (an older collector): the vector stands.

The remote list is checked first, so the SMB server under `fs/` stays remote. A prefix in no list, or a
description in another format, keeps the vector: `reachable`. A `conditional` kernel flaw is still an escalation
in attack paths, because after a foothold it is exactly what an attacker uses.

## Rules that keep it honest

- **Unknown is never unreachable.** A missing fact gives `unverified`, which counts as reachable. Only a collected
  fact can make a finding `unreachable`, for example a pool that nginx provably does not reach, or nothing
  listening publicly.
- **Configuration that rules a flaw out is evidence, not silence.** A disabled nginx module (`feature-off`) or a
  blocked kernel module (`module-not-loadable`) caps priority, including for KEV. The finding stays listed with
  the reason, and turning the feature on restores its priority on the next collection.
- **Malware is not a flaw.** A package listed by OpenSSF malicious-packages (OSV `MAL-*`, or a GHSA titled
  "Malicious code in …") ran its code when it was installed. Reachability does not apply: it is P1 on any host, raises
  a `malicious-package` escalation, and its note says to treat the host as possibly compromised (policy condition
  `malicious`).
- **KEV follows the evidence too.** A known-exploited flaw that the facts show no internet path to is P2 by default,
  not P1: a client or tool package, a PHP branch no `fastcgi_pass` reaches, nothing listening publicly. It raises no
  `known-exploited` escalation and keeps a note saying why. `unverified` and `conditional` KEV findings stay P1.
- **PHP built from source answers only if its php-fpm runs.** A host upgraded by building a new prefix often keeps
  the old one on disk, and both may name the same pool socket. The collector reports the php-fpm masters running
  (`php.fpm_masters`: the program, readable under root, and the configuration file from the command line, readable
  without root). A source build is `unreachable` behind nginx when masters are known and none is from its prefix
  (`/opt/php-a` for `/opt/php-a/bin/php`, `/opt/php-b/sbin/php-fpm` or `/opt/php-b/etc/php-fpm.conf`). A master
  whose prefix is not visible (`/etc/php-fpm.conf` without root) changes nothing.
- **Installed is not running: PHP is judged by the pool the web server hands requests to.** A host often has a PHP
  package left behind next to a php-fpm built from source that does the work. The collector reads the pools of each
  running master whose configuration is outside `/etc`: the pools in that file and in the files its `include=`
  names (a relative path is taken from the build's prefix). It reports them in `php.fpm_pools` as
  `@PREFIX|listen|state|user`. A FastCGI target that is such a pool's socket reaches that build, not a branch: a
  packaged PHP is then `unreachable` ("passes PHP requests only to the php-fpm built in /opt/php-b; this is PHP
  7.0"), and a source build is matched by its own prefix. Debian's `php5` packages are PHP branch `5`, and their
  pools in `/etc/php5/fpm/pool.d` are read.
- **Apache is traced like nginx.** The collector reports where Apache hands PHP requests (`apache.fastcgi`: a
  `proxy:unix:...|fcgi://` or `proxy:fcgi://` handler, `ProxyPassMatch` to `fcgi://`, mod_fastcgi's
  `FastCgiExternalServer`) and PHP loaded into Apache itself (`apache.php_modules`: the branch from `libphpX.Y.so`,
  the major version from `libphpX.so`, else `default`). It counts when Apache listens publicly, or runs on the
  host behind nginx. mod_php reaches its branch; a module that does not name it (`libphp.so`) leaves a specific
  branch unjudged. Apache handing no request to PHP makes every PHP branch `unreachable`. An older collector, or
  Apache's configuration not found, leaves PHP behind Apache unjudged, as before. Apache's configuration is read at
  most two levels down (`conf-enabled/x.conf`, `conf.d/x.conf`, `conf/extra/x.conf`): a tree copied or linked in
  deeper (a site backup) is not Apache's.
- **A list cut at a limit is said so.** When the collector finds more configuration files than it reads (nginx and
  Apache 500, HAProxy 100), it warns, records `collector.truncated`, and marks the facts drawn from them as not
  known: `unresolved` among the proxy and FastCGI targets, `variable` among nginx's roots, `incomplete` in
  `nginx.upstreams`. Nothing is then judged `unreachable` for lack of a route that may sit in the files not read.
  Every other list the collector caps does the same (`collector.truncated.SCOPE`), and so does a read that fails
  (`collector.failed.SCOPE`): configuration files the collector's user cannot read, a package query that lists
  nothing, `ss` failing (listeners are then read from `/proc/net`), a firewall that returns no filter table (left
  unknown, not "accepts everything"), no module tree for the running kernel (modules `unknown`, not `absent`). The
  server reads a cut or failed listener list as "cannot say": a service seen nowhere is `unverified`, not
  `unreachable`; likewise PHP when the lists that wire it were cut.
- **A client's flaw is not the server's.** A version range matches every binary package of a source, so a flaw in
  the OpenSSH client also lands on `openssh-server`. When the description names only the client (`ssh(1)`, `scp`,
  `sftp`, `ssh-agent`, "OpenSSH client") and nothing on the server side (`sshd`, "server", pre-authentication), the
  finding on the server package is `unreachable` with that reason and is never an attack-path entry: it is attacked
  when the host connects out to a malicious server. A description that does not say which side keeps the server
  reachable. The patterns are in `client_side` in `data/attack_paths.json`.
- **`unreachable` is about the internet path only.** After a foothold, local flaws and loopback services are
  reachable. That is why attack paths pair an entry with local escalations, and why `conditional` findings are
  kept visible instead of dropped.
- **Explain, don't hide.** No state removes a finding. States change priority according to policy, and the
  reason is always in the explanation.

## Containers

Each running Docker, Podman or Kubernetes container (containerd or CRI-O, read through `crictl`) is its own inventory, `<host>/<name>` (kind `image`): its distribution and
packages are its own, its kernel is the host's. The collector reads them from the container's root filesystem
through `/proc/<pid>/root`; nothing runs inside the container. Containers are found by the host's collector, so
they need no collection method of their own.
Rootless Podman containers of other users are read from `/proc`, without running anything as those users: each
container's `conmon` gives its id, name and pid; its OCI configuration its network namespace; pasta's `-t`
arguments, or the host sockets of the `rootlessport` holding that namespace open, its published ports (a
rootlessport's container port is not known: `?`); aardvark-dns's files its networks. Such a container is
`<user>.<name>`. A Kubernetes container is named `<namespace>.<pod>.<container>`; its pod's `hostPort` mappings are its published
ports, and a `hostNetwork` pod has the host's network.

The container is exposed as far as its host is. How input gets into it (`container.route`) is decided from the
host's side when it is collected:

| Route | When | State of what is inside |
|---|---|---|
| `published` | a port on a public address (any address when an operator label says the host is behind NAT) | as on a host, with the published ports as listeners whose process is not visible: a service on its port is `unverified` |
| `proxied` | no public port, but a web server on the host forwards to it: an nginx `proxy_pass` (or grpc, uwsgi, scgi) target, an Apache `ProxyPass`/`BalancerMember`/`proxy:` handler/`RewriteRule [P]` target or a HAProxy `server` is its address, its name, or a host port it publishes on loopback | services `unverified`, the rest `unreachable` |
| `via-container` | no public port, but a network shared with a published container (a reverse proxy may route to it) | as `proxied` |
| `via-host-proxy` | no public port, and a public web server on the host may forward to it: nginx, Apache or HAProxy with a target set at run time or not resolved, or a web server whose routes are not read (Caddy, lighttpd, Varnish, ..., or an older collector) | as `proxied` |
| `host-network` | the container uses the host's network | as `via-container` |
| `shared-netns` | it uses another container's network namespace | as that container, else as `via-container` |
| `cluster` | a Kubernetes pod with no `hostPort` on this node: a Service (NodePort, LoadBalancer) or an Ingress of the cluster may route to it, and those are in the cluster's API, not on the node | as `proxied` |
| `isolated` | none of the above | `unreachable` |
| `no-network` | network mode `none` | `unreachable` |

When the host's only public web server is nginx and every target it forwards to is known, a container none of them
reaches is `isolated`. `via-container` and `via-host-proxy` stay open where the routes of a proxy (one not read below,
or a web server other than nginx) are not known: a route that cannot be ruled out is not closed.

A published proxy container is read the same way. Traefik routes a container with `traefik.enable=true` or a router
label, and with its default `exposedByDefault` every container on its networks, whatever Host header the attacker
sends; `traefik.enable=false`, or `exposedByDefault=false` and no label, rules it out. caddy-docker-proxy routes only
containers with `caddy` labels, nginx-proxy only containers with `VIRTUAL_HOST`. A container one of them routes to is
`proxied`; one that none of its published neighbours can route to, and that nothing else reaches, is `isolated`.
Another proxy image keeps `via-container`. The collector sends only these markers, never a label's or a variable's
value.

Inside a container the collector also reads the application's own dependencies: lock files (as on the host, see
`docs/app-profiles.md#dependency-lock-files`) in its working directory and the usual application directories, and
Python packages pip installed (`/usr/local/lib/python3*`, virtualenvs under `/opt`, `/app`, `/usr/src/app`). A
dependency of the application a container runs is in the request path whenever input gets into the container: it is
`unverified` on any open route and `unreachable` when the container is `isolated` or has no network. At most 20 lock
files and 8 MB a container, 32 MB for all containers.

rpm databases are read without touching the container: querying a database can create lock files beside it, so the
collector copies the container's database (`/usr/lib/sysimage/rpm` or `/var/lib/rpm`, at most 256 MB) to a temporary
directory on the host, reads the copy with the host's `rpm` and removes it. A host without `rpm`, or whose `rpm`
cannot read the database's format, gets a warning; inventory such an image with `reachability = { method = "docker",
image = … }`.

## Exposed without authentication

Real intrusions mostly go through a service that answers whoever connects, not through a CVE in a library: a
datastore with no password, or a control API with no client certificate. No advisory describes these, so fleetvuln has
its own, one per service, in `fleetvuln/data/exposures.json`:

| Service | Finding | Open when |
|---|---|---|
| Redis | `FV-EXPOSURE-REDIS` | no `requirepass` and no ACL user with a password, and `protected-mode no` |
| memcached | `FV-EXPOSURE-MEMCACHED` | started without `-S` (SASL) |
| MongoDB | `FV-EXPOSURE-MONGODB` | no `--auth`, and `security.authorization` is not `enabled` (and no `keyFile`) |
| Elasticsearch | `FV-EXPOSURE-ELASTICSEARCH` | `xpack.security.enabled: false` |
| Docker API | `FV-EXPOSURE-DOCKER-API` | a `tcp://` host without `tlsverify` |
| Grafana | `FV-EXPOSURE-GRAFANA` | `[auth.anonymous] enabled = true`, or `[auth.proxy]` on with no whitelist (any client may claim a user) |
| Jenkins | `FV-EXPOSURE-JENKINS` | `useSecurity` false, the Unsecured strategy, or anonymous Administer; anonymous read is `unknown` |
| kubelet | `FV-EXPOSURE-KUBELET` | anonymous requests accepted and `AlwaysAllow` (the flags' defaults; a configuration file defaults to safe values) |
| Prometheus | `FV-EXPOSURE-PROMETHEUS` | no `--web.config.file` requiring `basic_auth_users` or client certificates |
| Jupyter | `FV-EXPOSURE-JUPYTER` | an empty token and no password, on the command line or in the user's `~/.jupyter` |
| Ollama | `FV-EXPOSURE-OLLAMA` | always: it has no authentication of its own (`ollama serve`) |
| vLLM | `FV-EXPOSURE-VLLM` | no `--api-key` and no `VLLM_API_KEY` in its environment |
| Open WebUI | `FV-EXPOSURE-OPEN-WEBUI` | `WEBUI_AUTH=False` in its environment: every visitor is an administrator |
| MCP bridge | `FV-EXPOSURE-MCP-BRIDGE` | `mcp-proxy` or `supergateway` serving on HTTP: `unknown`, since they have no login option and what guards them in front is not seen |
| Jolokia | `FV-EXPOSURE-JOLOKIA` | a JVM agent (`-javaagent:…jolokia…`) with no `user=`, in its options or its config file |
| etcd | `FV-EXPOSURE-ETCD` | `unknown` without `client-cert-auth`: role-based users are kept in its data, not its files |
| Kibana | `FV-EXPOSURE-KIBANA` | `xpack.security.enabled: false`, or no Elasticsearch credentials in `kibana.yml` (`unknown` when a keystore may hold them) |

The collector finds each running instance by its command line. It reads the configuration file there and sends one
record, `A <service> <on|off|unknown> <executable> <why>`, where `why` is a list of fixed words. A value from the file
(a password) is never sent. Some states cannot be read:
- the configuration file is not readable, as with a collector without root;
- users come from an ACL file;
- Redis has no password and relies on protected mode, which refuses clients from other addresses only on some versions
  and bind settings;
- `xpack.security.enabled` is not set: it is on by default since 8.0 and off before;
- the environment of a process (vLLM, Open WebUI) is readable only by its user and root.

Such an instance is `unknown`, and its finding is `possibly-affected`, not dropped.

Each finding carries the CVSS vector of what anyone who connects can do: read, write, and run code through the
service. It takes the usual path from there:
- reachability comes from the listener: `reachable` on a public address, `unreachable` on loopback or a private
  address only, `unverified` when a collector without root sees a public listener on the service's port but not
  whose it is;
- priority comes from policy: open and public is P1;
- the remediation unit is "configure redis on hosts ...";
- turning authentication on makes the finding `not-affected` at the next inventory.

A service run by a language runtime (Jenkins, Elasticsearch and Jolokia on `java`; Jupyter, vLLM,
Open WebUI and `mcp-proxy` on `python`; Kibana and `supergateway` on `node`) shares its
executable with other programs. Only the runtime's listeners on the service's usual ports count as that service. A
public listener of the same runtime on another port is `unverified`.

Containers are not checked yet: a process in a container reads its own files. Default passwords (Grafana's
admin/admin) need the collector to compare a secret with a constant on the host, so they are a separate decision.

## Files nobody meant to publish

The second way in that needs no CVE is a file left where the web server serves it: a git checkout, a `.env`, a
database dump, an editor's copy of `wp-config.php`. The collector looks two levels deep into every directory nginx
serves files from (`nginx.roots`, see below). It sends the path and fixed words only, and reads no file, except a phpinfo candidate for the
call:

| Finding | Found |
|---|---|
| `FV-EXPOSURE-WEBROOT-GIT` | `.git` with a `HEAD` |
| `FV-EXPOSURE-WEBROOT-ENV` | `.env`, `.env.local`, `.env.production` and similar (not `.env.example`) |
| `FV-EXPOSURE-WEBROOT-DUMP` | `*.sql`, `*.sql.gz` (and other compressed forms), `*.dump` |
| `FV-EXPOSURE-WEBROOT-BACKUP` | `*.bak`, `*.old`, `*.orig`, `*.save`, `*.swp`, `*~` |
| `FV-EXPOSURE-WEBROOT-ARCHIVE` | `*.zip`, `*.tar.gz` and the like at the top of the root (deeper ones are usually downloads) |
| `FV-EXPOSURE-WEBROOT-PHPINFO` | `info.php`, `phpinfo.php` and similar names that call `phpinfo()` |
| `FV-EXPOSURE-WEBROOT-ADMINER` | `adminer*.php` |
| `FV-EXPOSURE-WEBROOT-SVN` | `.svn` with a `wc.db` or `entries` |
| `FV-EXPOSURE-WEBROOT-HG` | `.hg` with a `requires` or a `store/` |
| `FV-EXPOSURE-WEBROOT-DSSTORE` | `.DS_Store` (lists the directory's file names) |
| `FV-EXPOSURE-WEBROOT-WEBCONFIG` | `web.config`, which nginx serves as a plain file (IIS refuses it) |

`node_modules/` and `vendor/` are skipped, and at most 50 files a root are reported.

A file in a served directory is not always handed out as itself: a location may answer its URL with a `return`, a
`deny all`, a proxy, or a different root. For each file the collector works out the URLs a server block maps it to
(from its roots and aliases) and picks the location as nginx does: an exact `=` match, else the longest prefix (`^~`
stops there), else the first regex that matches, else that prefix, else the server block itself. The file is
reported `off` only if that location serves files from the root or alias that leads back to the same file:
- a location that returns, denies all, proxies, is `internal`, or serves another directory makes it `on`
  (`refused-by-location`): the record is kept and says why, and there is no finding;
- a regex awk cannot read (`(?i)`, backreferences) makes it `unknown` (`location-unreadable`): possibly affected, low
  confidence. A lookahead (`(?!...)`) is dropped and the rest is matched: a match makes it `unknown`, no match lets
  the next location decide;
- a `try_files ... /index.html` fallback does not change it: nginx tries the file itself first.

A file handed out also carries the gate of the location that serves it (`gate-open`, `gate-basic`, `gate-request`,
`gate-allow`, `gate-allow-spoofable`; the weakest when several URLs serve it). That gate decides `conditional`, rather
than the directories in `nginx.gates`: `location /custom { auth_basic ...; }` guards `/custom/*` even though an
open `location /` serves the same directory. A record from an older collector, without these words, is judged from
`nginx.gates` as before.

For `.git`, `.env`, `.svn`, `.hg` and `.DS_Store` the collector also reads whether the server blocks that declare the root refuse names starting
with a dot:
- the rule counts when a location for `/.` or `/\.` alone, or followed by `(?!...)`, `*` or `.*`, denies all or
  returns 403 or 404 (`/\.ht` refuses only `.htaccess`, so it does not count);
- if every such block refuses them, the file is `on` and nothing is reported;
- if only some do, it is `unknown`.

Reachability comes from the web listener and the document roots, like an application's files:
- `reachable` when a public nginx serves the directory;
- `unreachable` when no root nginx serves contains it.

The remediation is `remove-file`.

Two more come from nginx's configuration, per server block, rather than from files:

| Finding | When |
|---|---|
| `FV-EXPOSURE-WEBROOT-AUTOINDEX` | `autoindex on` in the block, any of its locations, or `http`: anyone lists the directories |
| `FV-EXPOSURE-WEBROOT-STATUS` | a location answers `stub_status` with no `allow`/`deny all`, `auth_basic` or `auth_request` of its own or of the block |

Their path is the block's root (`-` when it declares none), so a block guarded as a whole (R5) makes them
`conditional` like the files under it.

### Writable where PHP runs

`FV-EXPOSURE-WEBROOT-WRITABLE-PHP` is a directory nginx serves that a running PHP pool's user can write, where nginx
hands `.php` files to PHP: a file put there runs as code. The collector looks four levels deep into each root nginx
serves (`.git` and `node_modules` skipped) and reports the highest such directories, at most five a root. A
directory counts when it is writable by the pool's user, one of its groups, or everyone. It is left out when a location
that denies all or returns 403/404 for a pattern naming `php` matches it (`location ~* /uploads/.*\.php$ { deny all; }`;
a location nested in a prefix location is read with that prefix). nginx must pass something to FastCGI at all. Which
locations do is not read, so a site that runs only `= /index.php` is still reported.

It is `conditional`: it needs a way to write the file first, an upload form or a flaw that writes. It is not an entry
in attack paths.

### Published through the web server

A service without authentication that listens on loopback only is `unreachable` on its own. If a public nginx,
Apache or HAProxy on the host forwards requests to that address and port (`proxy_pass http://127.0.0.1:3000`, read
into `nginx.proxy`, `apache.proxy`, `haproxy.proxy`), the service answers through the web server, so it is
`reachable`. It is `conditional` when every site nginx serves asks for a password or an allowed address first.
Which location forwards is not read: an admin interface published under one path of an otherwise open site counts as
open.

## After the entry: what a foothold gets

An entry gives the attacker the user that handles the service's requests. Often that alone is root, with no CVE
needed, or it opens the cloud account, the cluster or the next host. Attack paths (`fleetvuln/attack_paths.py`) now
add both to a host's path:
- **The user behind each public listener.** It is the owner of the socket. When a root master shares the socket with
  its workers, as nginx and Apache do, it is the workers' user. A PHP pool's user comes from its `user =` line.
- **What a foothold as that user gets.** For each such user the collector sends `U <user> <uid> <words>`, with fixed
  words only: never a file's content and never a file's name beyond the ones listed here.

| Word | Meaning | In the path |
|---|---|---|
| `root` | the service runs as root | way to root |
| `group-docker`, `docker-socket`, `podman-socket`, `containerd-socket`, `group-lxd` | starts a privileged container that mounts the host | way to root |
| `group-disk` | raw read and write of the filesystems | way to root |
| `sudo-nopasswd` | a `NOPASSWD` sudoers rule for the user, its group or ALL | way to root |
| `writable-root-cron` | the user can change a file root's cron runs: `/etc/crontab`, `/etc/cron.d/*`, root's crontab, `/etc/cron.{hourly,daily,weekly,monthly}/*`, or a program or script their root lines name | way to root |
| `writable-root-unit` | the user can change an enabled unit that runs as root, or a program its `Exec*=` lines name | way to root |
| `writable-auth-files` | the user can change `/etc/passwd`, `/etc/shadow` or sudoers | way to root |
| `cap-escalation` | the user can run an interpreter or shell escape (python, perl, vim, find, tar and the like) that carries `cap_setuid`, `cap_dac_override` or a similar capability | way to root |
| `writable-root-path` | the user can write a directory in root's `PATH` (cron's, or the default) | candidate |
| fact `privesc`: `suid-unpackaged`, `file-capabilities`, `nfs-no-root-squash` | host-wide: setuid-root programs no package installed; other programs with such capabilities; an NFS export with `no_root_squash` | candidate |
| `aws-credentials`, `gcloud-credentials`, `azure-credentials` | cloud credentials in its home | beyond the host |
| `kubeconfig`, `ssh-private-key`, `database-credentials`, `registry-credentials` | credentials for a cluster, other hosts, databases, a registry | beyond the host |
| `app-config-credentials` | an application's credential file the user can read: `wp-config.php`, Joomla's `configuration.php`, Drupal's `settings.php`, Magento's `env.php`, Rails' `database.yml`, `master.key` or `secrets.yml`, Symfony's `parameters.yml`, Django's `settings.py` or `local_settings.py`, `appsettings.json`, or a `.env` with a key named like a secret | beyond the host |
| `unit-environment-secrets` | a systemd unit in `/etc/systemd/system` with a secret in `Environment=`, or an `EnvironmentFile=` with one, that the user can read | beyond the host |
| fact `cloud` (from DMI) | an AWS, GCP, Azure, Oracle or Alibaba VM, whose metadata service hands out its role's credentials | beyond the host |

Credential files are looked for in the sites nginx serves and the two directories above each (a framework keeps
`.env` next to `public/`), and in `/var/www`, `/srv` and `/opt` two levels down. Whether the user can read one is
worked out from the file's and its directory's modes, owners and groups. ACLs and the directories further up are not
read. A secret's name or value never leaves the host: the collector only matches a key named like a secret
(`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `DATABASE_URL` and the like) with a value, and sends the word.

"Can change" means the user may write the file, or replace it in a directory it may write that has no sticky bit.
It is worked out from modes, owners and groups, after following links; ACLs are not read. A candidate is what a local
user commonly turns into root but that is not proven from here. Candidates are listed with the path
(`escalation_candidates`, "to root, not proven" in its story) only when nothing proves a way to root, and they do not
change its kind or priority.

A remote entry plus one of the ways to root is `remote-to-root`, the same as an entry plus a local privilege
escalation CVE. "Beyond the host" is added to the path's story; it does not change its priority. An entry is also a
service that answers without authentication (`FV-EXPOSURE-*`), not only a CVE.

## The host firewall

A service that listens on a public address but sits behind the host's own firewall is not reached from the
internet. As root, the collector sends the filter table as `iptables-save` and `ip6tables-save` print it. That covers
the legacy and nft back ends, so ufw and Docker rules are included. It reads the table only when the kernel already
has it loaded, because reading would otherwise load it. If no netfilter table is loaded for a family, nothing filters
that family (`firewall.v4` or `firewall.v6` is `none`).

`fleetvuln/firewall.py` follows the INPUT chain, including its jumps into user chains, for one packet: a new TCP or
UDP connection to the listening port, from an internet address, not on loopback. Each rule matches, may match or
cannot. The port is:
- **`filtered`** when every outcome is DROP, REJECT or a DROP policy. Such a listener's reach becomes `filtered`, and
  a finding on it is `unreachable` ("the host firewall drops new connections to it");
- **`open`** when any outcome accepts it. A rule limited to some sources still counts, because the attacker may be
  among them;
- **`unknown`** when the reader meets something it does not understand: an unknown target, a loop, a table cut short.
  The listener keeps its reach.

A dual-stack listener is `filtered` only if both families drop it.

**What is stored.** The table itself is not kept. At ingest it is evaluated once per collection, and the results are
stored:
- each listener's `firewall` state (`filtered`, `open` or `unknown`) in `exposure.listeners`;
- the outbound words in the users' `U` words and in `firewall.egress`.

`firewall.v4` and `firewall.v6` appear only as `none`. So a host whose firewall accepts every listening port has
`firewall: open` on its listeners and no `firewall.*` fact, and a host with only `firewall.v6: none` sent its IPv4
table and has no IPv6 one loaded. A table longer than 20,000 lines is cut short. Then the ingest warns "the IPv4 filter
table could not be read (cut short?)", and that family is not judged. Its listeners are `unknown`, or carry no
`firewall` state when no table was read at all, and they keep their reach.

Not judged:
- ports that Docker (`docker-proxy`) or kube-proxy publish, because that traffic is DNATed through FORWARD and never
  reaches INPUT;
- native nftables tables (firewalld, hand-written nft configurations), which are not read yet. A base chain there can
  only drop more, so it never makes a port read as `filtered` open.

### Outbound: what a foothold can reach

The same table's OUTPUT chain says whether the host lets its users connect out. A reverse shell, a second-stage
download and data theft all need that. For each user behind a public service (the `U` records), and for the host,
`firewall.py` follows OUTPUT for a new TCP connection from that user to an internet address. A rule for private
or special ranges only (an RFC 1918 network, say) cannot match such an address; `-o lo` cannot either. `-m owner --uid-owner`
is judged by the user's uid (a user name is not resolved, so it may match). It sends three words, added to the user's
`U` words at ingest (and the host's to fact `firewall.egress`):

| Word | When | In the attack path |
|---|---|---|
| `egress-filtered` | port 443 and any other port are both dropped | story: "outbound connections from the host are dropped by its firewall"; `egress: filtered` |
| `egress-web-only` | port 443 is allowed, other ports are dropped | story: "outbound only to port 443"; `egress: web-only` |
| `metadata-blocked` | a connection to the cloud metadata service (its link-local address, port 80) is dropped | the cloud pivot is left out; `metadata_blocked: true` |

A path's egress is `filtered` or `web-only` only when it holds for every entry user. Otherwise it is
`open-or-unknown`, as when no table was read. It changes no priority. IPv4 only, since a reverse shell and the
metadata service use it; the collector does not probe the metadata service.

## Versions shown to anyone

Scanners rank targets and match CVEs by the version a server names. nginx names it in the `Server` header and its
error pages unless `server_tokens off`. PHP names it in `X-Powered-By` unless `expose_php = Off`, and both are on by
default (`php.ini-production` included). The collector sends:
- `nginx.server_tokens`: `on`, `off`, or `some`. Each server block takes it from the block, else from `http`;
  `some` means a location sets it otherwise, or the blocks differ;
- `php.expose_php`: `BRANCH=on|off` per PHP-FPM branch. It is read from that branch's `php.ini` and then its
  `conf.d` in order, and the last setting wins. Pool-level `php_admin_flag` is not read.

A finding on nginx, or on the PHP branch that shows it, that is `reachable` or `unverified` gets a note and
`reachability.version_shown`: "scanners match this CVE from the banner, without probing". It changes no state or
priority. Hiding the version does not fix a flaw; it only removes the cheapest way to find it.

## Behind a login or an allow list

A site that nginx serves only after `auth_basic`, `auth_request` or an allow list is not open to anyone on the
internet. The attacker needs credentials, an allowed address, or a flaw in the check itself. Such a finding is
`conditional`, not `reachable`.

The collector reads every location as nginx resolves it and sends `nginx.roots` and `nginx.gates`, one `DIR=GATE`
entry per location that can serve files, plus a server block's own root when no `location /` takes every request:
- DIR is the location's `alias`, or its `root` (its own, or the nearest from an enclosing location, the server block
  or `http`) joined with the URL prefix of the location, or of the prefix location it sits in. A root set in
  `location ^~ /.well-known/ { root /srv/site; }` serves `/srv/site/.well-known`, not `/srv/site`, so files in
  `/srv/site` above the document root are not reported. A relative root is resolved against nginx's `--prefix`;
  a root set from a variable is `variable`, and then no site can be ruled out;
- locations that answer by themselves are left out: exact (`=`) and named (`@`) locations, those that `return`, proxy
  (`proxy_pass`, `uwsgi_pass`, `scgi_pass`, `grpc_pass`, `memcached_pass`) or `deny all`, and a server block that
  returns. A FastCGI location stays in, because the application behind it may read files under its root;
- GATE is `basic`, `request` and/or `allow`, joined with `+`, or `open`. Each is taken from the location itself, else
  from the nearest enclosing level that sets it: `auth_basic off` and `auth_request off` end it, and an `allow` or
  `deny` of the location's own replaces the outer list. `allow` counts when that list ends in `deny all` with no
  `allow all`.

Not read: a gate or root brought in by `include` from a snippet file. Where the snippet is included is not known, so
it does not count, and the site is judged without it (a wider trust in `set_real_ip_from` from a snippet does count).

An allow list does not count when nginx takes the client's address from a header that any client can set. That is
the case when `set_real_ip_from` trusts almost every address (`0.0.0.0/0`, `::/0`, or a prefix shorter than /8 for
IPv4 or /16 for IPv6), in the location, an enclosing one, the server block or `http`. Automated attack tools forge
`X-Forwarded-For` and `X-Real-IP` as soon as they get a 403 (`docs/red-team-tooling-2026.md`). Such a gate is sent
as `allow-spoofable`, and a finding behind it stays `reachable` with a note saying why. Trusting only your own
proxies (`set_real_ip_from 198.51.100.0/24`) keeps the list.

A gate set only in `location /` guards what that location serves. A `location ~ \.php$` beside it without a gate
of its own is not inside it, so the same root also appears as `open`, and an open entry wins.

On the server:
- **an application or a file in the web root** is `conditional` when every location whose directory covers it is
  gated. A directory in two locations or server blocks, one of them open, is open. A path served through an alias or a fixed script
  path that `nginx.gates` does not cover is not judged;
- **PHP itself** is `conditional` when it is wired to nginx and every site nginx serves is gated, because PHP runs
  only for requests nginx let through;
- **TLS libraries and nginx itself** are not affected, because they handle the request before the check.

## An external scan

From the host you cannot see a firewall in front of it, or a NAT that forwards a public port to a private address.
A scan from the internet shows both. The operator runs it, and fleetvuln imports it; fleetvuln itself never scans.

```sh
nmap -Pn -oX scan.xml 203.0.113.0/28              # from outside, as the attacker would
fleetvuln scan import scan.xml --correlate
fleetvuln scan import edge.xml --host syn-web      # a public address NAT forwards to a host with private addresses
curl -X POST -H "Authorization: Bearer $AGENT" --data-binary @scan.xml \
     "https://fleetvuln.example.internal/api/v1/scans?correlate=true"
```

`fleetvuln/scan.py` reads typed fields only: address, protocol, port, port state, the scan's start time and its
port ranges. Banners and script output are ignored. A file that defines XML entities is refused. A scan is placed on
the hosts whose reported addresses it covers, or entirely on the host named with `--host`. It is kept until a newer
scan replaces it, and it is used for 30 days.

For each listener, against the scanned addresses (its own address if that was scanned, otherwise all of the host's):
- **open**: its reach becomes `public`, whatever the host's own view. That covers NAT forwards and a firewall the
  server misread. The explanation says "seen open by an external scan on DATE";
- **closed or filtered** at every scanned address that covers the port: a public listener becomes `filtered`, and a
  finding on it is `unreachable` ("an external scan from the internet on DATE found it closed or filtered");
- **anything else** changes nothing: the port was outside the scanned range, the state was ambiguous (`open|filtered`,
  common for UDP), or the scan is stale.

A loopback listener is never judged.

## What the collector reads

| Fact | Used for |
|---|---|
| `exposure.listeners` (address, port, executable, process, package, user) | entry: who listens where, as whom |
| `nginx.gates` | does nginx ask for a login or an allowed address before it serves a directory, per location |
| `exposure.listeners[].firewall`, `firewall.v4`, `firewall.v6` | the host firewall: is a listening port dropped |
| `exposure.users` (`U` records), `cloud` | after the entry: what a foothold as that user gets |
| `nginx.upstreams`, `nginx.fastcgi`, `php.fpm_pools` | hand-off: which PHP branch or source build nginx reaches |
| `apache.fastcgi`, `apache.php_modules` | the same for Apache: its FastCGI targets for PHP, and mod_php |
| `collector.truncated.SCOPE` | a list the collector cut at its limit: `LIMIT/FOUND` (`500/2510`), or `LIMIT/more` where it stopped reading at the limit; each with a warning |
| `collector.failed.SCOPE` | something the collector could not read, and why (`packages`, `listeners`, `firewall.v4`, `kmod`, `nginx.conf`, `apache.conf`, `haproxy.conf`); each with a warning |
| `nginx.proxy` | hand-off: the addresses nginx forwards to (upstream names resolved; `variable` when set at run time) |
| `apache.proxy`, `haproxy.proxy` | the same for Apache (mod_proxy) and HAProxy (`server` lines); `unresolved` for a `server-template`, a server without a port, or an Apache `Include` from outside the directory read |
| `nginx.features`, `nginx.conf_files` | optional nginx modules switched on |
| `kmod.*` | network kernel modules: loaded, built in, loadable, blocked or absent |
| dependency lock files (`F` blocks) | Packagist and npm packages installed under site roots |
| running containers (`K` blocks) | each container's packages, published ports and networks |
| published files (`A webroot-*` records) | repositories, environment files, dumps, backups, archives, phpinfo and Adminer in what nginx serves |
| authentication checks (`A` records) | whether datastores (Redis, memcached, MongoDB, Elasticsearch), control APIs (Docker, kubelet) and admin interfaces (Grafana, Jenkins, Prometheus, Jupyter, Kibana, Jolokia), AI and MCP services (Ollama, vLLM, Open WebUI, MCP bridges) and etcd require authentication |

Run the collector as root (or through sudo) so listeners are attributed to processes. Without root, services are
matched by their usual ports and the result is `unverified`.

## What is next

- **The web application layer.** Applications and their extensions are found by profiles
  (`docs/app-profiles.md`). Next: tie each site root to the nginx `server` block that serves it.
- **Proxy routes** of other proxy containers (plain Caddy, nginx, HAProxy with their own files) and of Caddy,
  lighttpd, Varnish, Envoy or Traefik on the host (each still keeps the route open). Also: a Kubernetes cluster's Services and
  Ingresses (read from its API), which would close `cluster` routes.
- **Loaded PHP extensions** per fpm pool, so an extension that is installed but not loaded is not counted as
  reached.
- **Foothold chaining** across the whole host: one reachable entry makes the host's `conditional` local flaws and
  loopback services part of an attack path.
- **Per-host roll-up** of kernel findings: one reboot fixes them all, so they belong in one decision.
