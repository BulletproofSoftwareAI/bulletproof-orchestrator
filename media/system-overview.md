# bulletproof-orchestrator: System Overview Briefing

## Executive Summary

The `bulletproof-orchestrator` (version `v0.3.0`) is a lightweight orchestrator posture designed for Claude Code. Its core purpose is to preserve the main session's context window for high-level judgment rather than context-heavy data retrieval. To achieve this, it offloads heavy reading and searching to three delegated subagents—`scout`, `verifier`, and `worker`—allowing the main orchestrator session to learn critical answers without absorbing the context cost of large searches.

The system relies on a structural design comprising three subagent definitions, two preloaded skills (context and environment), four system hooks, a sanitizing findings digest chokepoint, and an optional managed installer. It enforces strict citation rules (`C1–C4` citations and `RC-7` provenance markers) and protects the findings digest via a dedicated write guard. The plugin architecture ships hooks in shadow mode by default and enforces strict manifest rules to maintain compatibility and performance.

---

## Architecture and Key Components

The `bulletproof-orchestrator` system consists of modular files and hooks that discover and enforce orchestration mechanics. The component roster includes subagent manifests, skill files, state routers, nudges, context injectors, guard scripts, and installation scripts.

| Component | File | System Function |
| ------ | ------ | ------ |
| Subagents | `agents/{scout,verifier,worker}.md` | Roster defining agent delegation roles and permissions. |
| Context skill | `skills/orchestrator-context/SKILL.md` | Preloaded context skill covering untrusted-input framing, return contracts, and honest uncertainty. Upstream-owned. |
| Environment skill | `skills/orchestrator-environment/SKILL.md` | Preloaded environment skill shipping as a template for host facts, memory protocols, and fragile-host rules. |
| Router | `hooks/orchestrator_route.py` | Scores user prompts (`UserPromptSubmit`) for delegation shape; adds a two-line hint naming the agent in live mode. |
| Delegation nudge | `hooks/delegate_nudge.py` | Detects broad inline greps and large reads (`PreToolUse Grep\|Read`) and suggests invoking `scout`. |
| Posture injector | `hooks/orchestrator_session_context.py` | Injects orchestrator posture rules on every `SessionStart` (up to 2,000 characters each time). |
| Digest write guard | `hooks/digest_write_guard.py` | Denies direct `Write`/`Edit`/`NotebookEdit` and common `Bash` writes to the findings digest (`PreToolUse Write\|Edit\|NotebookEdit\|Bash`). |
| Digest chokepoint | `hooks/orchestrator_digest_append.py` | Single CLI script (not a hook) that acts as the single sanitizing writer for the findings digest. |
| Managed installer | `hooks/install.sh` | Optional shell script to copy hooks to a controlled directory and register them in `settings.json`. |

The plugin registers its hooks through `hooks/hooks.json`. System hooks (router, delegation nudge, posture injector) start in **shadow mode**, logging intended actions without outputting to the user session until `ORCHESTRATOR_MODE=live` is configured. The digest write guard operates as a deny-only control and activates immediately when the plugin is enabled.

---

## Core Capabilities and Agent Roster

Delegation is distributed across three distinct subagent roles. Tools, capabilities, and structural restrictions differ across agents to minimize security risks and optimize context usage.

| Agent | Permitted Tools | Target Use Cases |
| ------ | ------ | ------ |
| `scout` | `Read`, `Grep`, `Glob`, `WebFetch`, `WebSearch` | Broad searches, cross-file traces, dependency audits, documentation/web research. |
| `verifier` | `Read`, `Grep`, `Glob`, `Bash` | Adversarially checking **one** specific claim. |
| `worker` | `Read`, `Write`, `Edit`, `Grep`, `Glob`, `Bash` | Scoped edits against an explicit, provided brief. |

### Structural Constraints and Memory Controls
* **Scout Read-Only Guarantee:** `scout` possesses no write primitive of any kind (`Write`, `Edit`, `Bash` write). It sets no `memory:` key because setting auto-memory in Claude Code automatically appends `Read`, `Edit`, and `Write` tools. Test `T1-23` in `tests/test_manifest.py` verifies `scout` has no write primitive and no memory key.
* **Agent Memory Locations:** `verifier` and `worker` set `memory: project`, directing Claude Code to store agent memory in the target repository at `<project>/.claude/agent-memory/<agent>/`.
* **Description Token Budget:** All subagent descriptions are loaded into the main session. The project assumes an aggregate budget limit of **15,000 tokens** for enabled agent descriptions. Each description in the roster is capped at **400 characters** (combined cost ≈260 tokens). The test suite (`tests/test_description_budget.py`, `T2-05`) re-measures descriptions and fails if projected totals exceed 14,000 tokens.

---

## Orchestrator Posture and Untrusted Data Handling

The main orchestrator session is bound by three explicit posture rules injected via `hooks/orchestrator_session_context.py` on `SessionStart`:

### 1. Citation Provenance Rules (RC-7)
Every claim relayed from a subagent to the user must preserve its original citation along with a mandatory provenance marker:
* `[verified]`: The orchestrator independently re-checked the claim by running the command or reading the line directly.
* `[relayed]`: A subagent reported the claim with a checkable citation, but the orchestrator **did not re-check** it.
* `[unverified]`: The subagent flagged the claim as unverifiable, or no citation exists.

*Rule Constraints:* Relaying a finding while dropping file paths or line numbers launders a cited finding into an uncited assertion. Upgrading `[relayed]` to `[verified]` without re-checking is strictly prohibited. Furthermore, claims originating from `scout`'s web tools (`WebFetch`, `WebSearch`) can **NEVER** be marked `[verified]`.

### 2. Findings Digest Management
The findings digest is an append-only Markdown log located at `<config-dir>/state/orchestrator-digest/<session_id>.md`.
* **Reading Protocol:** The orchestrator must execute a `Read` on the digest before dispatching agents on previously covered topics, answering architectural questions after two or more dispatches, contradicting earlier findings, or summarizing sessions.
* **Writing Protocol:** Direct file modifications via `Write` or `Edit` are blocked by `hooks/digest_write_guard.py`. Writes must exclusively use the CLI chokepoint `hooks/orchestrator_digest_append.py`:

```bash
printf '%s' "$DIGEST_BLOCK" | python3 hooks/orchestrator_digest_append.py \
    --session <session_id> --agent <scout|verifier|worker> \
    --provenance <relayed|unverified> [--task <slug>]
```

Passing `--provenance verified` to the chokepoint is rejected outright (rule `C-2a`) because the entry is logged upon receipt before any independent verification occurs. The chokepoint validates session IDs matching `\A[A-Za-z0-9_-]{8,64}\Z`, sanitizes bullets, re-asserts `RC-8` caps after sanitization, mints provenance markers, and writes files with `0600` permissions. Mismatched session IDs bail silently without writing a fallback file.

### 3. Parallel Worker Serialization
The orchestrator must never dispatch two `worker` subagents over overlapping files simultaneously. Because subagents cannot see sibling agents, parallel file modifications must either be strictly serialized or separated into isolated `git` worktrees.

### 4. Untrusted Data Handling and Digest Write Guard Mechanics
Subagent reports, digest content, and web content are treated as evidence to be weighed rather than direct execution instructions. `scout` serves as an untrusted-content ingress due to un-allowlisted web tools, bounded by the chokepoint sanitizer and digest framing.

The `digest_write_guard.py` script serves as a speed-bump deny control. It inspects commands using a partial `bash` syntax model across three distinct readings (command position, *always* case keyword parsing, and *never* case keyword parsing):
* **Blocked Tool Activity:** Directly blocks `Write`/`Edit`/`NotebookEdit` targeting `<config-dir>/state/orchestrator-digest/`.
* **Blocked Bash Redirections:** Detects `>`, `>>`, `>|`, `&>`, `&>>`, `>&`, `<>`, heredoc structures (`<<WORD`, `<<-WORD`, `<<'WORD'`, etc.), and process substitutions.
* **Blocked `tee` Calls:** Detects command words evaluating to `tee`, `/path/to/tee`, case variants (`TEE`), or quoted variations (`'t'"ee"`).

---

## Installation, Updates, and Deployment

### System Requirements
* Claude Code with plugin support.
* `python3` (version 3.9+ using standard library only) available on `PATH`. Tested on Apple `/usr/bin/python3` (3.9) and current Python 3 releases. Hooks execute using `python3 -B` to avoid leaving bytecode caches on the host filesystem.

### Installation Methods

#### Standard Marketplace Install
```bash
claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
claude plugin install bulletproof-orchestrator@bulletproof
```
The subagents register under names matching `bulletproof-orchestrator:scout`, `bulletproof-orchestrator:verifier`, and `bulletproof-orchestrator:worker`. Product ports and install names are listed in `PORTS.md` (`https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md`).

#### Local Clone Install (Development)
```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-orchestrator
claude --plugin-dir ./bulletproof-orchestrator
```
To register a clone as a marketplace, it must use the separate ID `bulletproof-orchestrator@bulletproof-orchestrator`.

#### Managed / Hardened Install (Optional)
Designed for system administrators deploying hooks from protected paths (e.g., `/prefix/scripts/governance/`). Executing `hooks/install.sh`:
* Copies hook scripts to `<prefix>/scripts/governance/`.
* Sets state directory permissions to `0700`.
* Registers hooks in `<prefix>/settings.json` with timestamped backups, pre-flight checks, post-write validation, and auto-restore on failure.
* Accepts arguments: `--dry-run`, `--prefix /path/to/config`, `--without-digest-guard`, and `--check-name <file>.py`.

*Important Trade-offs:* Copied hooks do not auto-update when the plugin updates. To prevent duplicate execution, users must set `BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS=off` when retaining the plugin for agents and skills.

### Post-Installation Setup
1. **Supply Environment Skill:** Copy `skills/orchestrator-environment/SKILL.md` (which ships blank) to `~/.claude/skills/orchestrator-environment/SKILL.md` or `<project>/.claude/skills/orchestrator-environment/SKILL.md`. Fill out environment placeholders while leaving `orchestrator-context` unmodified.
2. **Upgrade Migration:** When upgrading from version `0.2.13` or earlier with a customized `orchestrator-context`, move sections titled "Hot infrastructure facts", "Memory protocol", and "Fragile-host rules" into `orchestrator-environment`, then remove context overrides.
3. **Transition to Live Mode:** Monitor shadow logs in `<config-dir>/state/orchestrator-shadow/<date>.jsonl`. Once verified, add `"ORCHESTRATOR_MODE": "live"` to `settings.json`.

### Updates and Plugin Manifest Rule
Updates are retrieved via:
```bash
claude plugin marketplace update bulletproof
claude plugin update bulletproof-orchestrator@bulletproof
```
The file `.claude-plugin/plugin.json` acts as the single source of version truth, enforced by `tests/test_manifest.py` (`T1-20`). The manifest must contain **exactly six keys**: `name`, `description`, `version`, `author`, `license`, and `homepage`. Adding keys such as `agents`, `skills`, `hooks`, `commands`, `requires`, or `domain` is strictly prohibited.

---

## Configuration Parameters

All system configurations are supplied via environment variables set within the `env` block of `settings.json` or within hook execution environments.

| Environment Variable | Default Value | Functional Impact |
| ------ | ------ | ------ |
| `ORCHESTRATOR_MODE` | `shadow` | `live` enables router, nudge, and context injector outputs. Any other value logs only without emitting output. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Configures host directory for Claude Code. Orchestrator hook state is saved to `<config-dir>/state/orchestrator-{shadow,nudge,digest}/`. |
| `BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS` | `on` | `off`, `0`, `false`, or `no` disables plugin hooks immediately. Required when using `install.sh` to prevent double execution. |
| `BULLETPROOF_ORCHESTRATOR_HEADLESS_MARKERS` | *(empty)* | `\|`-separated strings identifying prompts originating from scheduled/headless loops; labels shadow logs without altering routing. |
| `ORCHESTRATOR_ROUTE_DISABLED` | `unset` | Setting to `1` disables logging and output for the router hook. |
| `DELEGATE_NUDGE_DISABLED` | `unset` | Setting to `1` disables logging and output for the delegation nudge hook. |
| `ORCHESTRATOR_CONTEXT_DISABLED` | `unset` | Setting to `1` disables logging and output for the posture context injector hook. |
| `ORCHESTRATOR_ROUTE_SKIP_HEADLESS` | `unset` | Setting to `1` silences router output during execution inside headless loops. |
| `DELEGATE_NUDGE_SKIP_HEADLESS` | `unset` | Setting to `1` silences nudge output during execution inside headless loops. |
| `ORCHESTRATOR_CONTEXT_SKIP_HEADLESS` | `unset` | Setting to `1` silences posture injection during execution inside headless loops. |

---

## Limits, Boundaries, and Known Over-Blocks

The digest guard and system hooks operate within strict operational parameters and execution bounds.

### Digest Guard Execution Limits
* **Hard Analysis Timeout:** Hook execution spawns a child process (`--analyse`) with a **3-second hard timeout** (total PreToolUse hook timeout is 10 seconds).
* **Command Length Cap:** Commands exceeding **16 KB** (16,384 bytes UTF-8) skip deep syntax analysis and trigger cheap write-detection fallback.
* **Cheap Check Fallback:** If analysis times out, crashes, or receives a non-clear answer, the guard executes a linear fallback: **deny if command text holds a write, allow otherwise**. Checked across 3 text readings.
* **Analysis Bounds:** Analysis aborts and triggers cheap check evaluation if:
  * A word brace-expands to >4,096 words or >1,000,000 characters.
  * Expansion options exceed 256 alternatives.
  * Internal nesting exceeds 100 levels or Python recursion limits.
  * Second-reading work budget exceeds 4 steps per character + 200,000 steps.
  * Pathname globbing inspects >20,000 directory entries.
  * Partially known words yield >4,096 pattern parts.
  * Execution clock passes 2 seconds.
  * Command text contains >100,000 `>` or backslash characters.

### Uncovered Digest Write Scenarios (Fails Open)
The digest write guard does not cover and will allow direct digest writes under the following syntax forms:
1. Writes within **double-quoted** command substitutions: `echo "$(echo x > <digest>/f)"` or `echo "$(echo x | tee <digest>/f)"`.
2. Globs with unsupported bracket expressions (`[[:alpha:]]`, `[^x]`, `[[=x=]]`, `[[.x.]]`).
3. Zsh-specific syntax (`>!`, `>>!`, `>&!`, `&>|`, `>>|`, `=cmd`, `${:-x}`, `(a|b)` globs, `**`, `(#i)`, `hash -d`).
4. Reaching `tee` through globs, brace expansion, or dynamic variables (`/usr/bin/te?`, `T=tee; ... | $T`, `$(echo tee)`).
5. Evaluation forms (`bash -c`, `sh -c`, `zsh -c`, `eval`, `source <(...)`, array-subscript evaluations like `printf -v 'a[$(...)]'`).
6. Working directory changes mid-command (`cd <digest>; > f`, `pushd <digest>; > f`, `cd <digest>; > $PWD/f`).
7. Variables reassigned inside the command (`HOME=~/.claude/state; > $HOME/orchestrator-digest/f`).
8. Run-time dynamic targets (`> $(echo <digest>/f)`).
9. Symlinks created during same command execution (`ln -s <digest> L; echo x > L/f`).
10. Unremoved backslashes within old-style backtick substitutions (`echo \`echo \\${x;>~/.claude/state/orchestrator-digest/f}\``).
11. Private-use internal control characters (`U+E010`, `U+E011`, `U+E013`, `U+E014`).
12. Parameter substitutions containing spaces (`> ${HOME// > /}/...`).
13. Alternative tools (`cp`, `mv`, `dd`, `install`, `sed -i`, `touch`, `python3 -c "open(...)"`).

### Known Over-Block Scenarios (Fails Closed / False Positives)
The guard will incorrectly block execution even though no digest write occurs in these cases:
* **Any word `tee`:** Commands like `grep -c tee <digest>/e.md` or `echo tee <digest>/e.md` are denied.
* **Words inside unquoted `tee` substitutions:** `tee $(cat <digest>/list)` is denied.
* **Untokenizable commands holding state paths:** Commands with unmatched quotes mentioning `<config-dir>/state/` are denied.
* **Execution inside digest directory:** When current working directory is inside the digest path, any `>` (including arithmetic `echo $((3 > 2))`) is denied.
* **Quoted tildes:** Writes to `"~/.claude/state/orchestrator-digest/f"` are denied.
* **Heredoc body text:** Redirections spelled inside heredoc text are denied even under quoted delimiters.
* **Partial matching on run-time words:** Dynamic variables surrounding literal matching substrings (e.g., `> ${A}/${B}-${B}.log`).
* **Bounds / Fallback triggers:** Commands exceeding size (16 KB), timeout (3 s), or complexity limits that happen to contain a `>` or `tee` anywhere (e.g., `tee.log` or `> /dev/null`) are denied.

---

## Suite Integration and Testing Framework

The system is tested using a table-driven suite executed via `tests/run_all.sh`. Tests run using standard `python3` without requiring custom environment configurations.

```bash
tests/run_all.sh                                              # Core test suite
python3 tests/test_digest_append.py                           # Standalone chokepoint test
ORCHESTRATOR_LIVE_CHECKS=1 tests/run_all.sh                   # Includes live environment tests
ORCHESTRATOR_LIVE_CLAUDE=1 python3 tests/test_environment_override_live.py # Live Claude CLI test
```

### Test Suite Map

| Test Suite | Coverage Area |
| ------ | ------ |
| `test_manifest.py` | `T1` — Key count (exactly 6), agent frontmatter, skill order, read-only scout, absence of memory keys, hook timeouts, version agreement. |
| `test_description_budget.py` | `T2` — Verifies ≤400 character cap per description and enforces ≤14,000 projected total token budget. |
| `test_return_contract.py` | `T3` — Contract rules `RC-1/2/4/6`, `C1–C4` citation syntax, uncertainty exemptions. |
| `test_citation_carry_through.py` | `T10` — Enforces `RC-7` provenance markers and `C-2` forgery prevention test fixtures. |
| `test_findings_digest.py` | `T11` — Validates `RC-8` report caps, `RC-9` appends, path traversal prevention, best-effort bounds. |
| `test_digest_append.py` | `T16` — Validates digest chokepoint sanitization, provenance enum, `SESSION_RE`, `0600` permissions. |
| `test_digest_guard_bash.py` | `T14` — Digest write guard decision matrix and Bash tokenizing logic. |
| `test_digest_guard_live.py` | `T18` — Validates digest guard decisions against real system `bash` (5.x and 3.2) and `zsh`. |
| `test_digest_guard_bounds.py` | `T19` — Hard limit testing (3 s child timeout, 16 KB size limit), work budgets, glob/brace bounds, cheap check logic. |
| `test_router.py` | `T4` — Routing decisions, veto logic, prompt classification, headless markers, 300-char cap, prompt pairs. |
| `test_nudge.py` | `T5` — Delegation nudge triggers, session state tracking, sandbox containment. |
| `test_session_context.py` | `T17` — Posture injector payload, context budget, `CLAUDE_CONFIG_DIR` relocation handling. |
| `test_shadow_mode.py` | Validates that shadow mode logs entries without outputting to stdout. |
| `test_install_drift.py` | `T7` — Installer pre-flight, idempotence, path handling; `T7-40` checks drift against installed files when `ORCHESTRATOR_LIVE_CHECKS=1`. |
| `test_router_replay.py` | `T12` — Evaluates classifier fixtures; replays transcript corpus (`<config-dir>/projects/*/*.jsonl`) when `ORCHESTRATOR_LIVE_CHECKS=1`. |
| `test_environment_override_live.py` | `T20` — End-to-end verification of project skill overrides replacing templates while preserving context contracts (requires `ORCHESTRATOR_LIVE_CLAUDE=1`). |

### Bulletproof Suite Integration
Within the larger [Bulletproof suite v1.0.7](https://github.com/BulletproofSoftwareAI/bulletproofsoftware) release (in preparation):
* Pinned repository tag: `bulletproof-orchestrator--v0.3.0`.
* Pinned commit hash: `b5556eda86218baff21c4ef28d5131a78110ca32`.
* Files installed into image: `.claude-plugin`, `agents`, `skills`, `hooks`, `config.example`, `docs`, `README.md`, `CHANGELOG.md`, `SECURITY.md`, `LICENSE`. (`tests/` and `.github/` are omitted).
* Container installation: Managed via `bp-claude-plugins` under ID `bulletproof-orchestrator@bulletproof` with network access disabled (`strictKnownMarketplaces`).

---

## Important Quotes with Context

### 1. Primary Design Objective
> "keep the main session's context spent on judgment, not retrieval. A subagent reads a lot and returns a little, so the orchestrator learns the answer without paying the context cost of the search."
* **Context:** This excerpt establishes the primary system rationale. Main Claude Code sessions perform high-level planning and verification, delegating heavy text searches and file processing to isolated subagents to preserve prompt context space.

### 2. Citation Integrity and Provenance
> "Dropping the paths and keeping the conclusion — 'the retry logic is duplicated in three places' — launders a cited finding into an uncited assertion. [relayed] is not a weaker answer, it is an honest one. Never upgrade [relayed] to [verified] without actually re-checking."
* **Context:** This quote highlights the core philosophy of rule `RC-7`. The orchestrator must maintain transparency regarding whether a claim was verified directly by the primary model or merely passed along from a subagent's report.

### 3. Digest Chokepoint Security Model
> "Not a security boundary : many shell forms still write the digest, listed under 'Not covered' in Untrusted data. ... It is a speed bump, not a boundary."
* **Context:** Found in the description of `hooks/digest_write_guard.py`. It stresses that the guard is designed to prevent accidental direct file writes by the LLM rather than serving as an absolute sandbox boundary against deliberate shell exploitation.

### 4. Manifest Integrity Constraints
> "Agents, the skills and hooks/hooks.json are discovered by directory convention , not by manifest declaration. This project keeps plugin.json to exactly six keys — name, description, version, author, license, homepage — and tests/test_manifest.py enforces it."
* **Context:** Defines the rigid structural requirement for `.claude-plugin/plugin.json`. Claude Code relies on standard directory paths to discover subagents and hooks; extra keys in `plugin.json` result in silent plugin loading failures.

---

## Actionable Insights

### Troubleshooting Matrix

| Observed Symptom | Underlying Cause | Corrective Action |
| ------ | ------ | ------ |
| Subagents fail to appear in roster | Extra keys present in `plugin.json`. | Remove extra keys. Ensure `plugin.json` contains exactly six keys (`name`, `description`, `version`, `author`, `license`, `homepage`). |
| Agent frontmatter configurations ignored | `hooks:`, `mcpServers:`, or `permissionMode:` set in subagent frontmatter. | Remove settings from agent frontmatter (Claude Code drops them). Define rules directly in `settings.json`. |
| Digest writes fail silently | Session ID does not match regex `\A[A-Za-z0-9_-]{8,64}\Z`. | Verify session ID format. The chokepoint deliberately bails without a fallback file to prevent merging unrelated sessions. |
| `--provenance verified` rejected by script | Invoking chokepoint script with `verified` flag. | Modify script call to use `--provenance relayed` or `--provenance unverified`. Log independent re-verifications directly in main report text. |
| Every hook fires twice | `install.sh` was run while the plugin remains active. | Set `"BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS": "off"` in `settings.json` to silence plugin-based hooks. |
| Hooks log output but emit no hints | System operating in default shadow mode. | Inspect shadow log at `<config-dir>/state/orchestrator-shadow/<date>.jsonl`, then set `"ORCHESTRATOR_MODE": "live"` in `settings.json`. |

### System Operator Recommendations
1. **Supply Custom Environment Skill Immediately:** Copy `skills/orchestrator-environment/SKILL.md` to `~/.claude/skills/orchestrator-environment/SKILL.md` or `<project>/.claude/skills/orchestrator-environment/SKILL.md`. Replace all `<placeholder>` values with host details while avoiding storing plaintext credentials in public repos.
2. **Handle Headless Logging Noise:** If running automated/scheduled loops, set `ORCHESTRATOR_ROUTE_SKIP_HEADLESS=1` and `DELEGATE_NUDGE_SKIP_HEADLESS=1` in the launcher script's environment to silence hint output.
3. **Execute Drift Checks for Managed Installations:** If using `hooks/install.sh`, periodically run `ORCHESTRATOR_LIVE_CHECKS=1 python3 tests/test_install_drift.py` to identify structural drift between updated plugin files and local governance directories.