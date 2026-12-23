# Agentic red-team tooling, late 2026: what it does and what fleetvuln should see

A study, as of 2026-12-15, of how automated, agent-driven attack tools choose and reach their targets, and what a
host-side monitor should therefore report. It comes in two parts:

- **First study** (November 2026): AntiFox and ARTEX. It produced R1–R5, now in `main` (#100–#106).
- **Second study** (this document's main subject): Cybermes, a deeper look at ARTEX, and seven more frameworks.

Every tool here was **read, never run**: source code from shallow clones, no installs, no builds, no contact with
any host. Exploit recipes and payloads are left out; only weakness classes and decision logic are recorded.

Tags: **[code]** verified in the source; **[prompt]** only in prompt or skill text, so behaviour depends on the
model; **[article]** from [Arctic Wolf](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) or
[GitGuardian](https://blog.gitguardian.com/ai-pentesting-tools-beyond-artex/).

## Tools read

| Tool | Repository @ commit | What matters for a defender |
|---|---|---|
| Cybermes | `Zyrexnn/Cybermes` @657b5b2 | A wrapper: Hermes-Agent loop, ~200 copied skills, an MCP server with 18 tools. No planner of its own; approvals off. Narrow scan (top 100 ports). Secrets found by regex, never validated [code] |
| ARTEX | `BaaRai/ARTEX` @310b9cd | "Kali" only in wording: Debian images, and by default a stand-in nmap (TCP connect only, no versions). Proves an entry, then stops: no post-foothold code [code] |
| PentAGI | `vxcontrol/pentagi` @bfe9bf1 | A team of agents shares one terminal in a Kali container. Raw text output, loop limits, exploit search via searchsploit and Sploitus [code]. Seen in intrusions [article] |
| Cairn | `oritera/Cairn` @8e7e0ea | Claude Code, Codex and Pi workers with permission checks off, over a graph of facts and goals. Kali image with cloud CLIs [code]. A fork was used in a campaign [article] |
| HexStrike AI | `0x4m4/hexstrike-ai` @d689933 | 151 Kali tools behind an unauthenticated MCP and Flask API. Fixed order: nmap, httpx, katana, nuclei, directory brute-force [code] |
| RedAmon | `samugit83/redamon` @29bce24 | Search engines, then nuclei and a CVE lookup. The only one using KEV and EPSS. The most explicit Linux privilege-escalation order in code [code] |
| CyberStrikeAI | Sycun fork @7776e1d | 92 tool wrappers. A component and version always trigger a public-exploit search; credential files in home directories are reused on other services [code]. The upstream repository is gone |
| Strix | `usestrix/strix` @394a652 | Web and API. After a foothold it goes straight for cloud keys, IMDS, kubeconfig and service-account tokens [code] |
| Xalgorix | `xalgorix/xalgorix` @f4ec46f | 22-phase web methodology. Exposed secrets, files and backups come first; cloud metadata and Kubernetes in phase 16 [code] |

## What they actually do

**One playbook, everywhere.** For these tools "exploitable" means "a public exploit or a nuclei template exists",
not "in KEV".
1. Map the surface: nmap `-sV -sC`, httpx, Shodan, FOFA, Censys.
2. Turn the banner version into a public-exploit search: searchsploit, exploit-db, GitHub, Sploitus.
3. nuclei critical/high on exposure classes: actuator, Jolokia, `.git`, `.env`, backups, admin panels.
4. Brute-force content paths with wordlists such as SecLists `common.txt`.
5. Web flaws: file upload to web shell, SQL injection, SSRF to cloud metadata.
6. Default credentials on exposed services.
7. After a foothold: `id` and writable paths; application configs and environment for credentials, reused on nearby
   databases and services; privilege escalation; cloud keys and the instance role.
8. Move to other hosts and persist.

**The logic lives in prompts.** Deterministic code is limited to loop limits, repeat guards and scanner parsers.
Approvals are usually off (Cybermes `approvals: off`), and Cairn and PentAGI explicitly forbid the agent to refuse
[code].

**A 403 is an invitation** [prompt: Cybermes, ARTEX]. They try `X-Forwarded-For`, `X-Real-IP` and
`X-Original-URL` set to 127.0.0.1, and path variants (`..;/`, `/API/` for `/api/`, `/v1/admin` for `/v2/admin`).

**After the foothold** the playbook is mostly prompt text. ARTEX does nothing [code, verified by absence]. RedAmon
is the exception, with an ordered list in code: sudo, SUID, capabilities, writable cron and PATH, docker.sock, NFS,
kernel.

**Speed** [article, Arctic Wolf]:
- the median time to reach the next host is 63–80 s;
- one intrusion ran 90 commands in 2 hours;
- one went from a web shell to AWS secrets in about 2 hours;
- after an access-denied error, the attacker switched to the instance role within 7 s.

Knowing in advance what a foothold would gain is worth more than detecting it afterwards.

**Their blind spots are not ours to rely on.** Default scans are narrow. Cybermes's no-nmap port list misses 2375,
10250, 6443, 2379, 3000 and 9200, and it reports an empty 45-second nuclei run as "Target is secured" [code].
Humans and other modes of the same tools go further, so a service on an unusual port keeps its priority.

## What fleetvuln already covers

| Item | What fleetvuln reports |
|---|---|
| R1 (#100, #101) | Redis, memcached, MongoDB, Elasticsearch, Docker API, Grafana, Jenkins, kubelet, Prometheus and Jupyter without authentication |
| R2 (#102) | `.git`, `.env`, dumps, backups, archives, phpinfo and Adminer in what nginx serves |
| R3 (#103) | What a foothold as the serving user gets: root; groups docker, lxd and disk; NOPASSWD sudo; container runtime sockets; cloud keys; kubeconfig; SSH keys; `.pgpass` and `.my.cnf`; registry credentials; a cloud VM |
| R4 (#104, #105) | The host firewall (INPUT chain) and imported nmap scans |
| R5 (#106) | auth_basic, auth_request and allow lists in front of a site |
| Exploit signals (`feeds/exploits.py`) | Whether a public exploit exists: the signal attackers pick targets by |

## Gaps, by value

All of these are visible from the host's own configuration. Each item that changes the collector is an owner
decision.

| ID | Gap | Why (evidence) | Where | Size |
|---|---|---|---|---|
| S1 | A spoofable client IP defeats nginx allow lists: `real_ip_header` together with a broad `set_real_ip_from` | Cybermes and ARTEX both forge `X-Forwarded-For` / `X-Real-IP` on a 403 [prompt] | collector (nginx pass), server (R5) | small |
| S2 | Secrets the serving user can read outside the web root: the application's config next to the site (`.env`, `wp-config.php`, `config/*.yml`, `settings.py`, `appsettings.json`) and `Environment=` / `EnvironmentFile=` in its unit. Fixed words only, no values | The first post-foothold step in every Arctic Wolf intrusion [article]. ARTEX stops at file read [code], which is exactly what reads these files | collector, attack paths | medium |
| S3 | More unauthenticated services: Ollama (:11434), vLLM and other OpenAI-compatible servers, Open WebUI, HTTP/SSE MCP servers off loopback, Jolokia, etcd (:2379), Kibana | ARTEX added AI and MCP endpoint discovery [code]. In the Chainstack incident, an MCP server without authentication was the pivot [article] | collector, `exposures.json` | small |
| S4 | Publishing in nginx: `autoindex on`, unprotected `stub_status`, a `proxy_pass` that exposes a loopback admin UI from R1. Also add `.svn`, `.hg`, `web.config` and `.DS_Store` to the web-root list | Cybermes ranks directory listings high [prompt]; the ARTEX wordlist includes these names [code] | collector (nginx pass) | medium |
| S5 | Privilege escalation beyond R3: SUID/SGID binaries not from packages, file capabilities, writable scripts in root cron and systemd units, writable directories in root's PATH, writable `/etc/passwd`, NFS `no_root_squash`, sudo rules on binaries that can escape to a shell (GTFOBins), even with a password | RedAmon implements this order in code [code]; the other tools carry it in prompts | collector, attack paths | large |
| S6 | Writable code paths: a root from `nginx.roots`, or a directory under it, that the PHP pool's user can write and where PHP runs | A web shell needs only an upload, no CVE; file upload is a leading entry in the intrusions [article] | collector (join with existing data) | medium |
| S7 | Egress: the OUTPUT chain already in `iptables-save`, parsed for whether the serving user can reach the internet and the cloud metadata service (its link-local address) | Reverse shells and SSRF proofs need egress [code: all frameworks] | server only. Probing IMDS itself would be a new network action, so it is not proposed | medium |
| S8 | Version exposure: `server_tokens on` (nginx default) and `expose_php = On`, noted in the explanation of version-matched CVEs | Attackers rank targets by banner [prompt: Cybermes] | collector, explanation | small |

**Out of scope.**
- Detecting attacks in logs (for example, a `Cybermes/…` User-Agent): fleetvuln is not a log analyser.
- Business logic, IDOR, password guessing, leaked repositories, cloud IAM: these remain outside a host-side
  monitor. Results from outside tools can only be imported (R4 part 2).

## Proposed order

S1 → S3 → S2 → S4 → S5 → S6 → S7 → S8, one PR each. S1 and S3 are small and close techniques verified in code;
S2 and S5 are worth the most but need the largest collector changes. Implementation starts after the owner's
decision on each item.

Status (2026-12-23): the owner approved all eight, and all are implemented in that order: S1 #108, S3 #109, S2 #110,
S4 #111, S5 #112, S6 #113 (with a bound on S5's scans), S7 #114, S8 in the PR after it. What each does and what it
leaves out is in [reachability.md](reachability.md).
