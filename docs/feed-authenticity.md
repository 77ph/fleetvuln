# Authenticity of downloaded feed data

fleetvuln decides what is reported from data it downloads. If an attacker can change that data, they can hide
a vulnerability: for example, a fake "fixed in" version closes findings, and a shortened KEV catalog demotes
known-exploited issues. This page covers what each source offers to prove that its data is genuine, what
fleetvuln checks, and what risk remains.

Checked on 2026-12-05. Publishers change their distribution, so re-check this when adding or changing a source.

## Sources

| Source | Default endpoint | Publisher signature | What fleetvuln checks |
|---|---|---|---|
| OSV bulk export | `osv-vulnerabilities.storage.googleapis.com` | none. The storage service sends MD5/CRC32C headers, which guard against corruption in transit, not against forgery | TLS; host allow-list; no rollback; export size against the last one |
| NVD API 2.0 | `services.nvd.nist.gov` | none | TLS; no rollback; full-sync size against stored data |
| CISA KEV | `www.cisa.gov` | none | TLS; `count` matches the list; catalog date not older than the applied one; bounded removals |
| FIRST EPSS | `epss.empiricalsecurity.com` | none. The URL redirects on the same host to a dated file | TLS; `score_date` not older than the applied one; values in 0–1; row count against the last file |
| Debian security tracker | `salsa.debian.org` (`data/CVE/list`) | none: the file is served from git, and the commits are not signed | TLS; ETag; notes count against the stored notes |
| Red Hat CSAF/VEX | `security.access.redhat.com` | **OpenPGP**: a detached `.asc` per document and per archive, plus `.sha256`. Key: Red Hat Product Security, RSA 4096, fingerprint `77E7 9ABE 9367 3533 ED09 EBE2 DCE3 8235 97F5 EAC4`, listed in `provider-metadata.json` | signature of every downloaded document against the pinned key (`fleetvuln/feeds/openpgp.py`, standard library); unverified documents are not imported and are retried. The admin verifies the bootstrap archive with `gpgv` ([details](feeds-redhat-vex.md)) |
| Exploit indexes: Metasploit, nuclei-templates, PoC-in-GitHub | `raw.githubusercontent.com` (`rapid7/metasploit-framework` `db/modules_metadata_base.json`, `projectdiscovery/nuclei-templates` `cves.json`, `nomi-sec/PoC-in-GitHub` `README.md`; owner, 2026-12-06) | none: files served from git | TLS; size bound; only CVE ids, names and links are kept; signals only raise priority and never change a verdict; the signal count against the last import |
| Exploit Database index | `gitlab.com` (`exploit-database/exploitdb` `files_exploits.csv`; owner, 2026-12-06) | none | as above; only the index is read, never exploit code |
| Ubuntu VEX | `security-metadata.canonical.com` (`vex/vex-all.tar.xz`) | none: no signature or checksum file is published next to the archive (checked 2026-12-06; owner accepted, 2026-12-06) | TLS; ETag; notes count against the stored notes (for the same releases and packages); document size and count bounds |
| Local advisories | operator directories | n/a: operator-controlled | parsing bounds only |

## Threats and controls

**Network attacker between fleetvuln and the publisher.**
- Downloads use HTTPS with certificate verification. This is the Python default, and fleetvuln never turns it off.
- Proxies from the environment are honoured. HTTPS through a proxy stays end-to-end TLS, unless the
  machine trusts a TLS-intercepting proxy's CA, which is a site decision.
- Redirects are followed only to the same host, or to hosts listed in `feeds.allow_redirect_hosts`. A
  redirect from https to http is refused. So a redirect cannot take requests, or headers such as the NVD API
  key, outside the allow-list, and cannot downgrade TLS.

**Hostile content**, from a compromised publisher, a compromised mirror or a forged file.
- Every feed is parsed as untrusted input: size limits, bounded decompression, strict names and
  identifiers, and control characters stripped from text shown to people and agents.
- Third-party text, such as advisory summaries and tracker reasons, is data. The agent guide and the MCP
  server say so.

**Truncated or emptied data** (an interrupted download, a broken mirror, a deliberate cut).

Advisory data grows. A sync that would replace stored data with far less of it is refused, and the error
shows in `fleetvuln feeds status`:

| Source | Refused when |
|---|---|
| OSV | the full export has less than half the records of the last full export |
| NVD | a full sync reports less than half of the stored CVEs |
| KEV | the catalog would remove more than 10 entries, or more than 5% of them; its `count` does not match its list; it is empty |
| EPSS | the file has less than half the rows of the last file |
| Debian tracker | the file has less than half the stored notes |
| metasploit, exploitdb, nuclei, poc-github | the file would cut the source's signals by more than half |

`fleetvuln feeds sync --full <name>` applies such data deliberately, when the change is real.

**Replay and rollback** (an old copy served as new, such as a stale mirror or an old export).
- An advisory is never replaced by a version with an older modification time. The skipped records are
  counted in the feed stats as `stale_skipped`. Local advisories are exempt, because the operator owns them.
- KEV and EPSS refuse a file dated before the one already applied.

**Forged data that looks plausible.** For sources without signatures, nothing in the data itself can prove
where it came from. A change that keeps the size and dates but alters content (one "fixed" version, one
removed entry) passes these checks. The remaining defences are:
- TLS to the publisher's own host. The trust anchors are the system CA store and the publisher's own
  infrastructure.
- Several independent sources for the same fact: OSV against the Debian tracker for Debian, OSV against
  Red Hat VEX for the RHEL family, and NVD for upstream. The explanation shows each source's statement.

## Air-gapped mirrors

With `file://` mirrors and offline imports, the mirror operator is responsible for authenticity. Recommended:
- fetch over HTTPS on the connected side and keep the publisher's signatures where they exist (Red Hat);
- verify those signatures before copying (`gpgv` for Red Hat);
- keep the copies read-only for the fleetvuln user.

The plausibility, replay and rollback checks above also apply to mirrored data.

## Open items

- **Mass-change alarm:** a cycle in which an unusual share of open findings is closed or downgraded at once
  should be flagged in the briefing. This catches forged data that passes the size checks.
- **New sources:** prefer sources with publisher signatures. Record the mechanism in the table above in the
  same PR that adds the source.
