# Red Hat CSAF/VEX

OSV carries Red Hat-family advisories (RHSA, RLSA, ALSA) once a fix ships. Before that, and for issues Red Hat
will not fix, the only statement that a RHEL release is affected is in Red Hat's VEX documents. fleetvuln keeps
these statements for RHEL major releases (`feeds.redhat-vex`, on by default when the fleet has RHEL-family
hosts: RHEL, Rocky Linux, AlmaLinux, CentOS, Oracle Linux, Scientific Linux).

## What it changes

A statement is used for a package only when the host's own distribution has no statement for that CVE. A Rocky
or Alma advisory, fixed or not, always wins. For a rebuild the statement is about RHEL of the same major
release, so the confidence is `medium` and the explanation says so.

| Red Hat statement | verdict | effective severity |
|---|---|---|
| Known not affected (with justification, e.g. "vulnerable code not present") | `not-affected` | – |
| Under investigation | `possibly-affected` | – |
| Affected | `affected`, remediation `no-fix-available` | unchanged |
| Fix deferred | `affected`, remediation `no-fix-available` | capped at `policy.defaults.distro_no_dsa_cap` (default `medium`) |
| Will not fix | `affected`, remediation `no-fix-available` | capped at `distro_no_dsa_cap` |
| Out of support scope | `affected`, remediation `no-fix-available` | unchanged: the release gets no fix for it |

Red Hat's impact rating (Low, Moderate, Important, Critical) is kept as the distribution rating. An issue
Red Hat rates Low has its effective severity capped at `policy.defaults.vendor_low_impact_cap` (default `low`,
`null` to disable): on a real Rocky 9 host about 60% of the vendor statements are Low, and the cap keeps them
out of the top of the briefing while they stay queryable. When Red Hat
gives a real workaround, it is in the finding's remediation as `vendor_mitigation`. This is third-party text:
read it as data. The status is in
the finding's explanation (`distro_note`, source `redhat-vex`), and `distro_status` works as a filter and
group-by dimension: `fleetvuln stats --by distro_status,priority`.

## First load: done by the admin

The full archive is a zstd-compressed tar (about 450 MB). Python's standard library has no zstd, so the admin
downloads it, verifies Red Hat's signature, and streams the decompressed tar into fleetvuln:

```sh
B=https://security.access.redhat.com/data/csaf/v2/vex
A=$(curl -fsS $B/archive_latest.txt)
curl -fsSO $B/$A && curl -fsSO $B/$A.asc

# Red Hat Product Security key; check the fingerprint before trusting it:
#   77E7 9ABE 9367 3533 ED09  EBE2 DCE3 8235 97F5 EAC4
curl -fsS https://security.access.redhat.com/data/97f5eac4.txt | gpg --dearmor > redhat.gpg
gpg --show-keys --with-fingerprint redhat.gpg
gpgv --keyring ./redhat.gpg $A.asc $A          # must print "Good signature"

zstd -dc $A | fleetvuln feeds import redhat-vex -
```

A directory of extracted documents, or an uncompressed tar, also works:
`fleetvuln feeds import redhat-vex /srv/mirror/vex/`. The import sets the delta cursor one day before the newest
document, so the next sync fetches what changed since.

Until this is done, `fleetvuln feeds status` shows `not-bootstrapped`, and the briefing's coverage section lists
the feed with this hint.

## Updates: verified by fleetvuln

Each sync reads `changes.csv` and `deletions.csv` and fetches every document changed since the cursor, with
its `.asc`. The OpenPGP signature of each document is verified in the standard library, against the key
pinned by fingerprint in `fleetvuln/feeds/redhat_vex.py`. The key itself is downloaded once, and refused unless
its fingerprint matches.

- Documents are downloaded in parallel (`workers`, default 8) with gzip transfer encoding. Some documents
  list thousands of products and are over 100 MB uncompressed.
- A document that fails to download, parse or verify is not imported. It goes on the feed's list of owed
  documents (`pending_docs` in the stats, with the error and the number of attempts), and every later sync
  fetches it again until it succeeds. The feed status is `partial` while anything is owed, with
  `bad_signatures` in the stats. A failure never holds the cursor back, so one bad document does not make
  every cycle download everything after it again. More than 1000 owed documents: the sync refuses.
- A document larger than `max_document_mb` (default 256) is not imported. It is listed as `oversize_docs`,
  status `partial`, and is not downloaded again each cycle. Raise the limit and run
  `fleetvuln feeds sync --full redhat-vex` to fetch it.
- Broken documents in the bootstrap archive are owed in the same way: the first sync downloads and verifies
  them.
- A deleted document withdraws its statements.
- More than 20000 changed documents since the cursor: the sync refuses, and asks for a fresh bootstrap from
  the latest archive.

Configuration (`[feeds.redhat-vex]`):

| key | default | |
|---|---|---|
| `base_url` | `https://security.access.redhat.com/data/csaf/v2/vex` | `file://` for a mirror |
| `key_file` | – | an armored public key on disk instead of downloading it (air-gapped) |
| `key_fingerprint` | Red Hat Product Security | change only if Red Hat rotates the key and announces it |
| `always` | `false` | sync even without RHEL-family hosts |
| `workers` | `8` | parallel downloads (1–16) |
| `max_document_mb` | `256` | larger documents are listed as oversize, not imported |

Air-gapped: mirror the documents *with* their `.asc` files plus `changes.csv` and `deletions.csv`, and set
`base_url` and `key_file`. fleetvuln verifies the signatures on the mirror too.
