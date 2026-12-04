# fleetvuln as an MCP server

`fleetvuln mcp` serves fleetvuln to an AI agent as typed tools over the
[Model Context Protocol](https://modelcontextprotocol.io). It uses the stdio transport and has no
dependencies. The agent sees tools such as "briefing", "findings_stats", "explain" and "triage". It
doesn't have to discover CLI flags, read 100 KB documents or write SQL.

## How it works

- **The same API, in-process.** Each tool calls an HTTP API route inside the MCP process, so it gets:
  - the same validation;
  - the same scopes (those of the token you give it);
  - the same audit trail, where actions are attributed to that token.

  The MCP server adds no capability that the API lacks.
- **Read-only by default.** Write tools appear only with `--allow-write`, and the token also needs the
  `agent` scope. They are: triage, transition, bulk transition, reopen, add or retire a mitigation,
  raise or clear an escalation, run a cycle, and sync a feed.
- **No admin tools, ever.** The following stay with the human, through the CLI, API or UI: policy,
  configuration, host deletion, reachability (ssh targets), and import. This holds even with an admin token.
- **Pseudonyms by default.** Everything a tool returns goes into the model's context, which means it goes
  to the model provider. So by default:
  - host ids, names and aliases become stable pseudonyms such as `host-1a2b3c4d`;
  - addresses become `addr-…` and machine-ids become `mid-…`;
  - local account names, such as the account the collector ran as, become `user-…`;
  - reachability details are withheld.

  Pseudonyms are keyed with the server's secret. They are stable across calls and sessions, so the agent
  can correlate results, but they can't be reversed without the database. The agent may pass pseudonyms
  as arguments. You can resolve one locally:

  ```sh
  fleetvuln mcp --resolve host-1a2b3c4d
  ```

  `--real-names` turns pseudonyms off. Use it only when the model runs locally.
- **Third-party text is data.** Some text comes from outside: advisory summaries, descriptions and
  references, and values collected from hosts. It can contain wording meant to steer a model. The
  server's instructions tell the model to treat such text as data, and results are always JSON. Triage is
  recorded with the agent's own structured rationale, under the same lifecycle rules as the API.

## Setup

Create a token for the agent. Use `read` only, or add `agent` if it should also triage:

```sh
umask 077
fleetvuln token create mcp-agent --scopes read,agent --kind ai --json \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])' > /etc/fleetvuln/mcp.token
```

Run the MCP server where the database is, and let the client start it over SSH. Nothing listens on
the network. An example client configuration (`mcpServers` format):

```json
{
  "mcpServers": {
    "fleetvuln": {
      "command": "ssh",
      "args": ["-T", "ops@fleetvuln.example.internal",
               "FLEETVULN_HOME=/var/lib/fleetvuln", "fleetvuln", "mcp",
               "--token-file", "/etc/fleetvuln/mcp.token", "--allow-write"]
    }
  }
}
```

On the same machine, use `"command": "fleetvuln"` with `"args": ["mcp", "--token-file", "…"]`.
Alternatively, set `FLEETVULN_TOKEN` in the client's `env`.

## Tools

| Tool | What | Scope |
|---|---|---|
| `briefing` | decisions needed (remediation units), coverage, feed health; compact by default | read |
| `findings_stats` | grouped counts, e.g. `by=class,verdict`, with the same filters as below | read |
| `list_findings` | filters (verdict, state, priority, class, weak_evidence, host, vuln, kev, …), `fields`, paging | read |
| `get_finding` | explanation, rationale, mitigations, history, allowed transitions | read |
| `explain` | why a host is or isn't affected by a CVE, computed now | read |
| `list_hosts`, `get_host`, `host_components` | inventory | read |
| `get_vuln` | one CVE with every source's statement | read |
| `coverage`, `feeds_status`, `list_cycles` | health | read |
| `list_mitigations`, `list_escalations`, `get_policy`, `audit` | context | read |
| `triage`, `transition`, `bulk_transition`, `reopen` | lifecycle | agent, `--allow-write` |
| `add_mitigation`, `retire_mitigation` | exposure modifiers | agent, `--allow-write` |
| `raise_escalation`, `clear_escalation` | hand-off to the human | agent, `--allow-write` |
| `run_cycle`, `sync_feed` | operations | agent, `--allow-write` |

A result larger than 200,000 characters is refused with a hint to narrow the query.

## Limits of pseudonymisation

- Pseudonyms replace the identities fleetvuln knows: host id, name, collected hostnames and FQDNs,
  addresses, machine-id, and account names in host facts (`user`, `username` and `login` keys). They do not cover identities it doesn't know about. Examples: a customer
  name inside a label value, a path that contains an organisation name, or a banner.
- Labels are kept, because policy reasoning needs them. Don't put personal or customer names in labels if
  the model must not see them.
- A host id that is also a common word, such as `web` or `db`, is replaced wherever that word stands
  alone in a result.
