---
name: orchestrator-environment
description: Operator environment facts for delegated subagents — hosts, ports, code root, memory protocol, fragile-host rules. Ships as a blank template; operators override it with their own skill of the same name.
---

## How this skill is supplied

> **This plugin copy is a TEMPLATE.** Operators: do not edit it in place —
> `claude plugin update` replaces the plugin's files. Copy it to a skill with
> the exact name `orchestrator-environment` at user scope
> (`~/.claude/skills/orchestrator-environment/SKILL.md`, every project) or
> project scope (`.claude/skills/orchestrator-environment/SKILL.md`), keep the
> `name:` line, and replace every `<placeholder>`. Your copy replaces this
> template **as a whole** in the subagents, so keep every section you want.
> The return contract lives in `orchestrator-context`, which you leave alone,
> so contract updates keep reaching you. Never commit real hostnames, ports or
> credentials to a public repository.

Subagent: if the values below are still `<placeholders>`, no environment was
supplied. Treat environment facts as unknown; do not guess them.

## Hot infrastructure facts

> **TEMPLATE — fill this in for your own environment.**
> Subagents may or may not receive your `CLAUDE.md`, memory index or
> `SessionStart` hook output, depending on your setup; this table is the channel
> the plugin guarantees. Put the environment facts subagents need here.

| Fact | Value |
|---|---|
| SSH port | `<port>` — state it if non-default |
| Host aliases | `<alias>` … — as defined in `~/.ssh/config` |
| Host roles | `<alias>` → `<what runs there, and what is fragile about it>` |
| Code root | `<path>` — and any path that must **never** be used |
| Local services | `<service>` → `<how it is actually installed>` |
| Docs destination | `<where readable docs must land>` |

Anything not listed here (credentials, API keys, container inventory) must be
retrieved — see below. Do not guess it and do not invent it.

## Memory protocol

> **TEMPLATE — fill this in for your own environment.** This plugin ships no
> memory server and no memory hook. If your environment provides a memory MCP
> server (subagents inherit MCP tools), name its recall and store tools here and
> say when to use them; otherwise delete this paragraph.

- Before acting on an infrastructure fact, past decision, procedure, or error
  pattern that is not in the table above, call `<your recall tool>` first.
  Search before assuming; assume nothing you can look up.
- Durable memory is written only through `<your store tool>`.

## Fragile-host rules

> **TEMPLATE — replace with your own.** These are the rules that are expensive
> to learn the hard way: the host that must not be restarted, the service whose
> failure strands a peer, the check that must come first during an outage.

- **`<destructive action>` on `<host>`** — `<precondition that must hold first>`.
- **No `<class of infrastructure>` on `<host>`** — `<why the blast radius matters>`.
- When `<symptom>`, **check `<the cheap thing>` first**, before deeper diagnosis.
