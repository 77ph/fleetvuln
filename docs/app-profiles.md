# Application profiles

Web applications such as WordPress, Drupal or Nextcloud are files under a site root, not packages. fleetvuln does
not hard-code them. It reads **application profiles**: short declarative files that describe
- what an application looks like on disk;
- where it writes its version;
- where its extensions live;
- how vulnerability records name them.

The catalog ships in `fleetvuln/data/apps/*.app` and grows by adding a file. An administrator can add their own
profiles, and declare where their applications live, on the host in `/etc/fleetvuln/apps.d/*.app`.

## Where each part runs

- **The collector** executes the parts it needs: marker, subdirectories, version, component, extensions,
  instances. It runs only six fixed extractors, with paths relative to the site root that may not leave it.
  It is read-only and bounded: at most 50 sites per application, and at most 300 entries per extension
  directory.
- **The server** reads the same files for the rest: how NVD and CNA records name the extensions, and which runtime
  serves the application (for reachability).
- **Delivery:** on `ssh`, `local` and `docker` collection, the server sends the catalog with the collector
  (`FV_APPS=…` after its first line). `collect.sh` itself does not change when the catalog grows.
  `fleetvuln collect --print-script` prints the same thing for push hosts.

## Format

One directive per line, with fields separated by a TAB. `#` starts a comment. Quotes and control characters are
not allowed. `apps.parse()` validates a profile, and a test loads the whole catalog.

| Directive | Fields | Meaning |
|---|---|---|
| `app` | name | starts a profile (`[a-z0-9_-]`) |
| `title` | text | display name |
| `marker` | relative path | a file whose presence identifies a site root |
| `subdir` | relative path | also look in `<root>/<subdir>` (repeatable) |
| `search` | absolute glob | extra places to look (repeatable). nginx `root` directives and the usual web directories are always searched |
| `version` | extractor, relative file, field | where the application's version is written |
| `component` | `cpe` vendor:product, or `ecosystem` name [package] | how vulnerability records name the application itself |
| `runtime` | `php`, `proxy`, `static` or `unknown` | how a request reaches it (reachability) |
| `ext` | ecosystem, directory glob, extractor, file glob, version field [, title field] | extensions: each entry under the glob (a directory, or a single file matching the file glob) is one component of that ecosystem, named by its directory or file name (the slug) |
| `cna-collection` | ecosystem, text | a CNA record whose `collectionURL` contains the text names an extension of this ecosystem by its `packageName` |
| `cpe-target-sw` | value, ecosystem | an NVD CPE with this `target_sw` is an extension of this ecosystem |
| `ref-slug` | ecosystem, regex | a reference URL matching the regex names the extension's slug (group 1) |
| `text-kind` | ecosystem, regex | a description matching the regex is about an extension of this ecosystem |

The extractors read the version the way the application itself writes it:

| Extractor | Reads | Example |
|---|---|---|
| `php-assign` | `$field = '1.2.3';` | WordPress `wp-includes/version.php`, `wp_version` |
| `php-const` | `const FIELD = '1.2.3'` or `define('FIELD', '1.2.3')` | Drupal `VERSION`, MediaWiki `MW_VERSION` |
| `header` | `Field: 1.2.3` in the first 60 lines (comment markers allowed) | WordPress plugin `Version` |
| `json` | `"field": "1.2.3"` | `composer.json`, `package.json` |
| `xml-tag` | `<field>1.2.3</field>` | Joomla manifest `version` |
| `line` | the first line | a `VERSION` file |

## Declaring where an application lives

Searching finds the usual layouts. For anything else, the administrator (or the AI agent operating fleetvuln)
declares instances on the host:

```
# /etc/fleetvuln/apps.d/local.app
instance	wordpress	/srv/sites/shop
instance	mediawiki	/opt/wiki
```

A declared instance whose marker is missing is reported as a collector warning, so a stale declaration does not
pass silently. A profile for an application not in the catalog can go in the same directory. Better still,
contribute it to the catalog.

## Matching

- **The application itself** matches like any other upstream component: by its CPE (or its OSV ecosystem). The
  remediation is `upgrade-application`.
- **Extensions** have no CPE of their own that fleetvuln can predict. The NVD records it already holds are
  re-keyed by slug with the profile's rules (`apps.rekey`): a CNA `packageName` in the profile's collection, else
  the one slug the record's references name, else the CPE product with `_` read as `-`. Records stored before a
  catalog change are re-keyed once at the next NVD sync.
- **Editions.** A CPE for a paid edition (`sw_edition` `pro`, `premium`, …) is a separate product line with its own
  version numbers: it is keyed to its own directory name (`<slug>-pro`), never to the free slug. A CNA row that names
  no package is not given the free slug when the record names the free plugin elsewhere or the row's product is a
  paid edition.
- **No version bound.** An old NVD CPE with no version at all takes its bound from the description when it gives
  exactly one (`before 2.0.2`, `2.0.1 and earlier`, `through 2.0.1`, `up to, and including, 2.0.1`). With none, the
  match is `possibly-affected` with weak evidence `unbounded`, and policy caps it (`unbounded_match_cap` on records
  older than `unbounded_match_min_age_years`).

There is no new source and no new outbound destination. Some extension vulnerabilities have no NVD data yet
(NVD's backlog), and those are not matched. A slug-keyed feed would close that gap, and each such feed is an owner
decision.

## Reachability

From the attacker's side every file under a site root can be requested directly, so an installed extension counts
whether or not it is enabled. For `runtime php` the state is:
- `reachable` when a public web listener serves the host and nginx hands PHP requests to a running pool;
- `unreachable` when no public web listener serves it, nginx passes nothing to FastCGI, or every pool it passes
  to is down; and, for any runtime, when no document root nginx serves contains the site (fact `nginx.roots`:
  every `root`, `alias` and fixed `SCRIPT_FILENAME` directory; a site is served when a root is its directory, inside
  it such as `public/`, or above it). This needs nginx to be the only public web server and every root read: one
  set at run time (`root /var/www/$host`) or relative keeps the site open. The same holds for a dependency lock
  file's application;
- `unverified` when the wiring is unknown.

Other runtimes are `unverified` until their wiring is read.

## Dependency lock files

Next to a site, its dependencies are often locked: `composer.lock` (PHP, OSV ecosystem Packagist),
`package-lock.json`, `npm-shrinkwrap.json` and `yarn.lock` (npm), `Cargo.lock` (Rust, OSV ecosystem crates.io).
These need no profile. The collector looks in
the nginx `root`s and the usual web and application directories (and the directory above each, where a Drupal-style
`web/` root keeps its `composer.lock`) and sends each lock file as it is. The server parses it; JSON is not parsed
on the host. Limits: 4 MB a file, 16 MB and 50 files a host. `FV_LOCKFILES=0` turns it off.

A locked package counts only if it is installed beside the lock file (`vendor/<name>`, `node_modules/<name>`); the
others are not on disk, and a collector warning gives their number. Rust links its crates statically, so a
`Cargo.lock` counts when a `target/` directory beside it shows the project was built there; crates from a path or a
git repository have no crates.io data and are skipped. Installed development packages count like the
rest: a test runner left in `vendor/` under a site root can be requested like any other file.

**Developer and CI build trees** (`FV_DEVTREES=1`, off by default): lock files in projects under `/home` and
`/root` (three levels), GitHub Actions and GitLab runner workspaces and Jenkins workspaces, at most 100 files and
12 MB. A dependency there runs when the project is built, installed or tested, not on a request: an ordinary flaw in
it is `conditional`. A malicious package is P1 wherever it is (`docs/reachability.md`): on a build host it is a
compromise of the host and of what it builds.

A Packagist dependency is reached the way the PHP site is (nginx to a running PHP-FPM pool). How a Node application is
served is not read yet, so an npm dependency on an internet-facing host with a public web listener is `unverified`.

## Globally installed tools

Tools installed for the whole host or one user are listed with the dependencies they run with (`FV_GLOBALS=0`
turns this off):

| How installed | Read from | Ecosystem |
|---|---|---|
| `npm -g` | every package directory under `/usr/lib/node_modules`, `/usr/local/lib/node_modules` (scoped and nested; the manifest's own name, so an alias is the real package) | npm |
| pipx | each tool's environment and the shared one, under `~/.local/pipx`, `~/.local/share/pipx` and `/opt/pipx` | PyPI |
| `pip install --user` | `~/.local/lib/python3*/site-packages` | PyPI |
| `cargo install` | `~/.cargo/.crates2.json` or `.crates.toml` (registry crates; not their dependencies) | crates.io |

Homes are `/root` and `/home/*`. Such code runs when someone invokes it, so a finding in it is `conditional`, unless a
public listener runs from where it is installed, or runs its runtime (`node` for npm, `python` for pipx and pip),
which may have loaded it: then `unverified`.

## Rust programs built with cargo auditable

[cargo auditable](https://github.com/rust-secure-code/cargo-auditable) writes a program's dependency list into the
program itself: an ELF section `.dep-v0` holding zlib-compressed JSON. Alpine and NixOS, among others, build their Rust
packages this way, and so do some projects' release builds. The collector finds the section through the ELF headers
alone: `od` reads the 64-byte header, the section header table and the section name table, then the section (at most
512 KB). Nothing is run. It is sent as hex in a block of kind `cargo-auditable`, and the server decompresses it and
reads the crates (`FV_AUDITABLE=0` turns this off).

Programs looked at:
* the program of every running process (root sees all of them);
* every executable in `/usr/local/bin`, `/usr/local/sbin`, `/opt/*/bin`, `/srv/*/bin`, `~/.cargo/bin` and
  `FV_EXTRA_DIRS`;
* in a running container, the programs its processes run, under their paths there.

Only crates from crates.io become components, since a local or git crate has no advisory data. Each is matched like
any crates.io package, at the program's path:

| The crate | Reachability |
|---|---|
| compiled into a program that listens on a public address | `reachable` |
| compiled into a program that does not listen | `conditional`: its code runs when someone or something invokes the program |
| a build dependency (a build script or procedural macro) | `unreachable`: it ran when the program was built and is not in it |
| in a container | the container's route, like any application dependency there |

A Rust program built without cargo auditable carries no such list, so its crates are not seen.

## Adding a profile

1. Write `fleetvuln/data/apps/<name>.app`. Check the marker and the version file against a real release.
2. Add a test in `tests/test_app_profiles.py` with a synthetic site: the marker, the version file and one
   extension.
3. Run the collector against that site in a container under dash, bash and busybox sh.

A profile changes what the collector reads on every host and how findings are matched, so it needs the owner.
