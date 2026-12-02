#!/usr/bin/env python3
"""T1 — manifest and structure (architecture.md §12.1).

Deterministic. Asserts the plugin.json key set is EXACTLY the six
allowed keys (a custom key causes silent loader rejection, constraint #2), that
each agent file carries the required frontmatter and none of the silently
ignored keys (constraint #1), and that the two preloaded skills fit their budget
and carry the seven §4.2 headings between them: the contract in
`orchestrator-context`, the operator-environment template in
`orchestrator-environment`, and neither part in the other skill.

Why two skills: a user- or project-scope skill with the same bare name replaces
a plugin skill as a whole. Kept apart, an operator overrides the environment and
the upstream contract still reaches the subagents.

Run with no env overrides.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MANIFEST = REPO / ".claude-plugin" / "plugin.json"
MARKETPLACE = REPO / ".claude-plugin" / "marketplace.json"
HOOKS_JSON = REPO / "hooks" / "hooks.json"
SKILL = REPO / "skills" / "orchestrator-context" / "SKILL.md"
ENV_SKILL = REPO / "skills" / "orchestrator-environment" / "SKILL.md"
AGENT_DIR = REPO / "agents"

ALLOWED_MANIFEST_KEYS = {"name", "description", "version", "author", "license", "homepage"}
# Declaring any of these in plugin.json causes silent loader rejection.
FORBIDDEN_MANIFEST_KEYS = {"agents", "skills", "hooks", "commands", "requires", "domain"}
# Plugin subagents silently ignore these in frontmatter, so using them creates a
# control that looks present and is not (constraint #1).
FORBIDDEN_AGENT_KEYS = {"hooks", "mcpServers", "permissionMode"}
REQUIRED_AGENT_KEYS = {"name", "description", "tools", "model", "skills"}
# Claude Code keeps agent memory under <project>/.claude/agent-memory/<agent>/
# and, while auto-memory is on (the default), ADDS Read, Edit and Write to the
# tool list of any agent that sets `memory`. So `memory` is required for the
# agents that already write (verifier via Bash, worker) and forbidden on scout,
# where it would silently hand the read-only agent Edit and Write (C-1).
AGENTS_WITH_MEMORY = {"verifier", "worker"}
EXPECTED_AGENTS = {"scout", "verifier", "worker"}
# Model policy is per-agent, not uniform. `scout` is the dominant-path agent and
# does bulk retrieval whose product is a short cited summary, so it is pinned to
# a cheaper tier. `verifier` and `worker` inherit: the verifier is the
# correctness backstop and the worker writes code, and downgrading either trades
# away exactly the property the roster exists to protect.
EXPECTED_MODELS = {"scout": "sonnet", "verifier": "inherit", "worker": "inherit"}

SCOUT_TOOLS = ["Read", "Grep", "Glob", "WebFetch", "WebSearch"]
# C-1: no write primitive of any kind may appear in scout's tool set.
WRITE_PRIMITIVES = {"Write", "Edit", "NotebookEdit", "Bash", "Agent", "Task"}

# The agents preload both skills, in this order.
EXPECTED_AGENT_SKILLS = "[orchestrator-context, orchestrator-environment]"
SKILL_MAX_CHARS = 6000
# Both skills are injected into every subagent; this caps what they cost together.
SKILLS_COMBINED_MAX_CHARS = 7500
# The contract: upstream-owned, never overridden by an operator.
SKILL_HEADINGS = [
    "## Why you are reading this",
    "## The return contract",
    "## Honest uncertainty",
    "## What you cannot do",
]
# The operator-environment template: what an operator overrides.
ENV_SKILL_HEADINGS = [
    "## How this skill is supplied",
    "## Hot infrastructure facts",
    "## Memory protocol",
    "## Fragile-host rules",
]
# Text that belongs to the contract and must appear in no other skill: an
# operator's copy of orchestrator-environment must not need to carry it.
CONTRACT_MARKERS = [
    "## The return contract", "| RC-1 |", "| RC-8 |", "Four accepted citation forms",
    "**C1 file**", "**C4 identifier**", "## Honest uncertainty", "DIGEST:",
]
# Environment placeholders and template notes; the contract skill carries none.
ENV_MARKERS = [
    "## Hot infrastructure facts", "## Memory protocol", "## Fragile-host rules",
    "TEMPLATE", "`<port>`", "`<alias>`", "<your recall tool>", "<your store tool>",
    "`<destructive action>`",
]
# The override path the environment skill must tell operators about.
ENV_OVERRIDE_PATHS = [
    "~/.claude/skills/orchestrator-environment/SKILL.md",
    ".claude/skills/orchestrator-environment/SKILL.md",
]
# Whether a subagent receives the operator's CLAUDE.md or memory index depends
# on the setup, so no shipped skill may assert that it did not load.
DID_NOT_LOAD_RE = re.compile(
    r"(?is)(MEMORY\.md|CLAUDE\.md|memory)[^.]{0,120}?"
    r"\b(did|do|does)\s+(\*\*)?not(\*\*)?\s+(load|inherit|propagate)")

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.S)
TOP_KEY_RE = re.compile(r"(?m)^([A-Za-z_][A-Za-z0-9_-]*):")

# Redaction rule (§4.3): the repo is intended for GitHub. No raw IPv4 literals.
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def frontmatter(path: Path) -> str:
    m = FRONTMATTER_RE.match(path.read_text(encoding="utf-8"))
    return m.group(1) if m else ""


def fm_keys(fm: str) -> set:
    return set(TOP_KEY_RE.findall(fm))


def fm_value(fm: str, key: str) -> str:
    m = re.search(rf"(?m)^{re.escape(key)}:[ \t]*", fm)
    if not m:
        return ""
    rest = fm[m.end():]
    nxt = TOP_KEY_RE.search(rest)
    return (rest[:nxt.start()] if nxt else rest).strip()


# --- checks -----------------------------------------------------------------
def c_manifest_parses() -> str:
    json.loads(MANIFEST.read_text(encoding="utf-8"))
    return "ok"


def c_manifest_keys_exact() -> str:
    keys = set(json.loads(MANIFEST.read_text(encoding="utf-8")))
    return "ok" if keys == ALLOWED_MANIFEST_KEYS else f"keys={sorted(keys)}"


def c_manifest_no_forbidden() -> str:
    keys = set(json.loads(MANIFEST.read_text(encoding="utf-8")))
    bad = sorted(keys & FORBIDDEN_MANIFEST_KEYS)
    return "ok" if not bad else f"forbidden={bad}"


def c_agent_files_exactly_three() -> str:
    names = {p.stem for p in AGENT_DIR.glob("*.md")}
    return "ok" if names == EXPECTED_AGENTS else f"agents={sorted(names)}"


def c_agent_frontmatter_wellformed() -> str:
    bad = []
    for p in sorted(AGENT_DIR.glob("*.md")):
        fm = frontmatter(p)
        if not fm:
            bad.append(f"{p.name}:no-frontmatter")
            continue
        missing = REQUIRED_AGENT_KEYS - fm_keys(fm)
        if missing:
            bad.append(f"{p.name}:missing={sorted(missing)}")
        if fm_value(fm, "name") != p.stem:
            bad.append(f"{p.name}:name-mismatch")
        want_model = EXPECTED_MODELS.get(p.stem, "inherit")
        if fm_value(fm, "model") != want_model:
            bad.append(f"{p.name}:model!={want_model}")
        if fm_value(fm, "skills") != EXPECTED_AGENT_SKILLS:
            bad.append(f"{p.name}:skills!={EXPECTED_AGENT_SKILLS}")
        if p.stem in AGENTS_WITH_MEMORY and fm_value(fm, "memory") != "project":
            bad.append(f"{p.name}:memory!=project")
    return "ok" if not bad else ";".join(bad)


def c_agent_no_forbidden_keys() -> str:
    bad = []
    for p in sorted(AGENT_DIR.glob("*.md")):
        found = sorted(fm_keys(frontmatter(p)) & FORBIDDEN_AGENT_KEYS)
        if found:
            bad.append(f"{p.name}:{found}")
    return "ok" if not bad else ";".join(bad)


def c_agent_tools_parse_as_json() -> str:
    bad = []
    for p in sorted(AGENT_DIR.glob("*.md")):
        try:
            tools = json.loads(fm_value(frontmatter(p), "tools"))
            if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
                bad.append(f"{p.name}:not-a-string-list")
        except Exception as exc:
            bad.append(f"{p.name}:{exc.__class__.__name__}")
    return "ok" if not bad else ";".join(bad)


def c_scout_tools_exact() -> str:
    tools = json.loads(fm_value(frontmatter(AGENT_DIR / "scout.md"), "tools"))
    return "ok" if tools == SCOUT_TOOLS else f"tools={tools}"


def c_scout_has_no_write_primitive() -> str:
    """C-1 — scout must stay structurally read-only."""
    tools = set(json.loads(fm_value(frontmatter(AGENT_DIR / "scout.md"), "tools")))
    bad = sorted(tools & WRITE_PRIMITIVES)
    return "ok" if not bad else f"write-primitive={bad}"


def c_scout_has_no_memory() -> str:
    """C-1 at runtime: `memory` makes Claude Code add Edit and Write to scout."""
    keys = fm_keys(frontmatter(AGENT_DIR / "scout.md"))
    return "ok" if "memory" not in keys else "memory-key-present (adds Edit/Write)"


def c_skill_exists_and_frontmatter() -> str:
    fm = frontmatter(SKILL)
    if not fm:
        return "no-frontmatter"
    if fm_value(fm, "name") != "orchestrator-context":
        return "bad-name"
    return "ok" if fm_value(fm, "description") else "no-description"


def c_skill_size() -> str:
    n = len(SKILL.read_text(encoding="utf-8"))
    return "ok" if n <= SKILL_MAX_CHARS else f"{n}>{SKILL_MAX_CHARS}"


def _headings_in_order(path: Path, headings) -> str:
    text = path.read_text(encoding="utf-8")
    pos = -1
    for h in headings:
        i = text.find(f"\n{h}\n")
        if i < 0:
            return f"missing:{h}"
        if i < pos:
            return f"out-of-order:{h}"
        pos = i
    return "ok"


def c_skill_headings_present_in_order() -> str:
    return _headings_in_order(SKILL, SKILL_HEADINGS)


def c_env_skill_frontmatter() -> str:
    fm = frontmatter(ENV_SKILL)
    if not fm:
        return "no-frontmatter"
    if fm_value(fm, "name") != "orchestrator-environment":
        return "bad-name"
    return "ok" if fm_value(fm, "description") else "no-description"


def c_env_skill_headings_present_in_order() -> str:
    return _headings_in_order(ENV_SKILL, ENV_SKILL_HEADINGS)


def c_skills_size() -> str:
    """Each skill within SKILL_MAX_CHARS, both together within the combined cap."""
    sizes = {p.parent.name: len(p.read_text(encoding="utf-8")) for p in (SKILL, ENV_SKILL)}
    bad = [f"{n}:{s}>{SKILL_MAX_CHARS}" for n, s in sizes.items() if s > SKILL_MAX_CHARS]
    total = sum(sizes.values())
    if total > SKILLS_COMBINED_MAX_CHARS:
        bad.append(f"combined:{total}>{SKILLS_COMBINED_MAX_CHARS}")
    return "ok" if not bad else ";".join(bad)


def _all_skill_files():
    return sorted((REPO / "skills").glob("*/SKILL.md"))


def c_contract_only_in_context_skill() -> str:
    """The contract is present in orchestrator-context and in no other skill,
    so overriding orchestrator-environment cannot drop or fork it."""
    bad = []
    ctx = SKILL.read_text(encoding="utf-8")
    bad += [f"context-missing:{m}" for m in CONTRACT_MARKERS if m not in ctx]
    for p in _all_skill_files():
        if p == SKILL:
            continue
        text = p.read_text(encoding="utf-8")
        bad += [f"{p.parent.name}-has:{m}" for m in CONTRACT_MARKERS if m in text]
    return "ok" if not bad else ";".join(bad)


def c_env_placeholders_only_in_env_skill() -> str:
    """The environment template is present in orchestrator-environment and in
    no other skill, so an operator never has to override the contract skill."""
    bad = []
    if ENV_SKILL.is_file():
        env = ENV_SKILL.read_text(encoding="utf-8")
        bad += [f"environment-missing:{m}" for m in ENV_MARKERS if m not in env]
    else:
        bad.append("environment-skill-absent")
    for p in _all_skill_files():
        if p == ENV_SKILL:
            continue
        text = p.read_text(encoding="utf-8")
        bad += [f"{p.parent.name}-has:{m}" for m in ENV_MARKERS if m in text]
    return "ok" if not bad else ";".join(bad)


def c_env_skill_states_override_path() -> str:
    """The template tells operators where their own copy goes."""
    text = ENV_SKILL.read_text(encoding="utf-8")
    missing = [p for p in ENV_OVERRIDE_PATHS if p not in text]
    return "ok" if not missing else f"missing={missing}"


def c_verifier_points_to_env_skill_for_ssh_port() -> str:
    text = (AGENT_DIR / "verifier.md").read_text(encoding="utf-8")
    return "ok" if "SSH port (see the orchestrator-environment skill)" in text \
        else "verifier SSH-port pointer does not name orchestrator-environment"


def c_skills_do_not_assert_memory_did_not_load() -> str:
    """Neither skill claims the operator's CLAUDE.md/MEMORY.md did not load."""
    bad = []
    for p in _all_skill_files():
        m = DID_NOT_LOAD_RE.search(p.read_text(encoding="utf-8"))
        if m:
            bad.append(f"{p.parent.name}:{' '.join(m.group(0).split())[:80]!r}")
    return "ok" if not bad else ";".join(bad)


def c_skill_states_untrusted_framing() -> str:
    """§6.9.4 — the framing sentence must be present in SKILL.md §1."""
    text = SKILL.read_text(encoding="utf-8")
    return "ok" if ("EVIDENCE" in text and "DIRECTIVES" in text) else "framing-absent"


def c_skill_states_rc8_digest_contract() -> str:
    text = SKILL.read_text(encoding="utf-8")
    return "ok" if ("RC-8" in text and "DIGEST:" in text) else "rc8-absent"


def c_no_raw_ipv4_in_shipped_text() -> str:
    """§4.3 redaction rule — aliases and ports, never raw IPs."""
    bad = []
    for p in _all_skill_files() + sorted(AGENT_DIR.glob("*.md")):
        for hit in IPV4_RE.findall(p.read_text(encoding="utf-8")):
            bad.append(f"{p.name}:{hit}")
    return "ok" if not bad else ";".join(bad)


# --- plugin hooks (hooks/hooks.json, auto-discovered; plugin.json must NOT name it)
EXPECTED_HOOKS = {
    ("UserPromptSubmit", None, "orchestrator_route.py"),
    ("SessionStart", None, "orchestrator_session_context.py"),
    ("PreToolUse", "Grep|Read", "delegate_nudge.py"),
    ("PreToolUse", "Write|Edit|NotebookEdit|Bash", "digest_write_guard.py"),
}
HOOK_SCRIPT_RE = re.compile(r'"\$\{CLAUDE_PLUGIN_ROOT\}/hooks/([A-Za-z0-9_]+\.py)"')
KILL_SWITCH = "BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS"


def hook_entries():
    doc = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
    out = []
    for event, groups in doc["hooks"].items():
        for g in groups:
            for h in g["hooks"]:
                out.append((event, g.get("matcher"), h))
    return out


def c_hooks_json_registers_the_four() -> str:
    got = set()
    for event, matcher, h in hook_entries():
        m = HOOK_SCRIPT_RE.search(h.get("command", ""))
        got.add((event, matcher, m.group(1) if m else None))
    return "ok" if got == EXPECTED_HOOKS else f"got={sorted(map(str, got))}"


def c_hooks_json_scripts_exist() -> str:
    bad = []
    for _, _, h in hook_entries():
        m = HOOK_SCRIPT_RE.search(h.get("command", ""))
        if not m or not (REPO / "hooks" / m.group(1)).is_file():
            bad.append(h.get("command", "")[-60:])
    return "ok" if not bad else f"missing={bad}"


HOOK_NO_BYTECODE_RE = re.compile(r'python3 -B "\$\{CLAUDE_PLUGIN_ROOT\}/hooks/')


def c_hooks_json_no_bytecode() -> str:
    """Every registered command runs `python3 -B`, so a hook never writes
    bytecode caches (Apple's /usr/bin/python3 puts them under
    $HOME/Library/Caches). T1-21 runs these commands with the hooks on and
    without PYTHONDONTWRITEBYTECODE, so on such an interpreter it also checks
    the behaviour."""
    bad = [h.get("command", "")[-60:] for _, _, h in hook_entries()
           if not HOOK_NO_BYTECODE_RE.search(h.get("command", ""))]
    return "ok" if not bad else f"no -B: {bad}"


def c_hooks_json_timeouts_seconds() -> str:
    """Claude Code hook timeouts are SECONDS; 2000 would mean 33 minutes."""
    bad = [f"{e}:{h.get('timeout')}" for e, _, h in hook_entries()
           if not isinstance(h.get("timeout"), int) or not 1 <= h["timeout"] <= 60]
    return "ok" if not bad else ";".join(bad)


# A payload per hook that makes it DO something when it is on: the router logs
# and (live) emits a routing hint, the injector emits posture and logs, the
# nudge records the broad search in its state files, the guard denies a Write
# into the digest. `{}` is not enough: the nudge and the guard are silent on it
# even when on, so a kill-switch test fed `{}` cannot tell on from off for them.
KS_SID = "sess-killswitch01"
KS_PAYLOADS = {
    "orchestrator_route.py": {
        "session_id": KS_SID, "cwd": "/tmp", "hook_event_name": "UserPromptSubmit",
        "prompt": "find every caller of the retry helper across the repo and verify each one"},
    "orchestrator_session_context.py": {
        "session_id": KS_SID, "hook_event_name": "SessionStart", "source": "startup"},
    "delegate_nudge.py": {
        "session_id": KS_SID, "hook_event_name": "PreToolUse",
        "tool_name": "Grep", "tool_input": {"pattern": "x", "path": "/"}},
    "digest_write_guard.py": {
        "session_id": KS_SID, "hook_event_name": "PreToolUse", "tool_name": "Write",
        "tool_input": {"file_path": "~/.claude/state/orchestrator-digest/" + KS_SID + ".md",
                       "content": "x"}},
}
# Values documented to switch the plugin's hooks off (any case).
KS_OFF_VALUES = ("off", "OFF", "Off", "0", "false", "FALSE", "False", "no", "NO", "No")
# Values that must leave them on. None = unset.
KS_ON_VALUES = (None, "on", "", "1", "yes", "disabled")


def _run_registered_hook(command: str, script: str, switch):
    """Run a hooks.json command string exactly as registered (sh -c) under a
    throwaway HOME. Returns (rc, stdout, files written under HOME)."""
    with tempfile.TemporaryDirectory(prefix="t1-ks-") as home:
        # No PYTHONDONTWRITEBYTECODE here: the registered command's own `-B`
        # must be what keeps bytecode caches out of HOME.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home,
               "CLAUDE_PLUGIN_ROOT": str(REPO), "ORCHESTRATOR_MODE": "live"}
        if switch is not None:
            env[KILL_SWITCH] = switch
        p = subprocess.run(["/bin/sh", "-c", command], input=json.dumps(KS_PAYLOADS[script]),
                           env=env, capture_output=True, text=True, timeout=60)
        files = sorted(str(f.relative_to(home)) for f in Path(home).rglob("*") if f.is_file())
    return p.returncode, p.stdout, files


def _registered_hooks():
    out = []
    for event, _, h in hook_entries():
        m = HOOK_SCRIPT_RE.search(h.get("command", ""))
        out.append((event, m.group(1) if m else None, h["command"]))
    return out


def c_hooks_kill_switch_silences_every_hook() -> str:
    """With the kill switch off (every documented spelling), every plugin hook
    exits 0, prints nothing and writes nothing, ON A PAYLOAD THAT WOULD MAKE IT
    ACT, so a managed install (hooks/install.sh) never fires twice."""
    bad = []
    for value in KS_OFF_VALUES:
        for event, script, cmd in _registered_hooks():
            rc, out, files = _run_registered_hook(cmd, script, value)
            if rc != 0 or out or files:
                bad.append(f"{value}:{script}:rc={rc},stdout={len(out)},files={len(files)}")
    return "ok" if not bad else ";".join(bad)


def c_hooks_kill_switch_positive_control() -> str:
    """The same payloads are NOT silent when the switch is unset or any value
    other than off/0/false/no. Without this, T1-19 could pass because the
    payloads do nothing, not because the switch works."""
    bad = []
    for value in KS_ON_VALUES:
        for event, script, cmd in _registered_hooks():
            rc, out, files = _run_registered_hook(cmd, script, value)
            if rc != 0 or not (out or files):
                bad.append(f"{value!r}:{script}:rc={rc},silent")
            caches = [f for f in files if f.startswith("Library/Caches/")]
            if caches:
                bad.append(f"{value!r}:{script}:bytecode caches in HOME={len(caches)}")
    return "ok" if not bad else ";".join(bad)


def c_versions_agree() -> str:
    """One version source: plugin.json. marketplace.json must match it."""
    v = json.loads(MANIFEST.read_text(encoding="utf-8"))["version"]
    mk = json.loads(MARKETPLACE.read_text(encoding="utf-8"))
    vs = {p.get("version") for p in mk.get("plugins", [])}
    return "ok" if vs == {v} else f"plugin.json={v} marketplace={sorted(map(str, vs))}"


CASES = [
    ("T1-01 plugin.json parses", "ok", c_manifest_parses),
    ("T1-02 manifest key set is exactly the 6", "ok", c_manifest_keys_exact),
    ("T1-03 manifest has no forbidden keys", "ok", c_manifest_no_forbidden),
    ("T1-04 exactly three agent files", "ok", c_agent_files_exactly_three),
    ("T1-05 agent frontmatter wellformed", "ok", c_agent_frontmatter_wellformed),
    ("T1-06 agents omit hooks/mcpServers/permissionMode", "ok", c_agent_no_forbidden_keys),
    ("T1-07 agent tools parse as JSON arrays", "ok", c_agent_tools_parse_as_json),
    ("T1-08 scout tools exactly as specified", "ok", c_scout_tools_exact),
    ("T1-09 scout has NO write primitive (C-1)", "ok", c_scout_has_no_write_primitive),
    ("T1-10 SKILL.md frontmatter", "ok", c_skill_exists_and_frontmatter),
    ("T1-11 SKILL.md <= 6000 chars", "ok", c_skill_size),
    ("T1-12 context SKILL.md has its 4 headings in order", "ok", c_skill_headings_present_in_order),
    ("T1-13 SKILL.md states untrusted framing", "ok", c_skill_states_untrusted_framing),
    ("T1-14 SKILL.md states RC-8 DIGEST contract", "ok", c_skill_states_rc8_digest_contract),
    ("T1-15 no raw IPv4 in shipped text", "ok", c_no_raw_ipv4_in_shipped_text),
    ("T1-16 hooks.json registers exactly the 4 hooks", "ok", c_hooks_json_registers_the_four),
    ("T1-17 hooks.json scripts exist in hooks/", "ok", c_hooks_json_scripts_exist),
    ("T1-18 hook timeouts are seconds (1-60)", "ok", c_hooks_json_timeouts_seconds),
    ("T1-19 plugin-hooks kill switch silences all", "ok", c_hooks_kill_switch_silences_every_hook),
    ("T1-20 plugin.json == marketplace.json version", "ok", c_versions_agree),
    ("T1-21 kill switch positive control (hooks act)", "ok", c_hooks_kill_switch_positive_control),
    ("T1-22 hook commands run python3 -B (no bytecode)", "ok", c_hooks_json_no_bytecode),
    ("T1-23 scout sets no memory (would add Edit/Write)", "ok", c_scout_has_no_memory),
    ("T1-24 environment SKILL.md frontmatter", "ok", c_env_skill_frontmatter),
    ("T1-25 environment SKILL.md has its 4 headings", "ok", c_env_skill_headings_present_in_order),
    ("T1-26 skills <= 6000 each, <= 7500 together", "ok", c_skills_size),
    ("T1-27 contract only in orchestrator-context", "ok", c_contract_only_in_context_skill),
    ("T1-28 env placeholders only in orchestrator-env", "ok", c_env_placeholders_only_in_env_skill),
    ("T1-29 environment skill states override paths", "ok", c_env_skill_states_override_path),
    ("T1-30 verifier SSH port -> orchestrator-environment", "ok", c_verifier_points_to_env_skill_for_ssh_port),
    ("T1-31 skills do not assert memory did not load", "ok", c_skills_do_not_assert_memory_did_not_load),
]


def main() -> int:
    npass = nfail = 0
    for name, want, fn in CASES:
        try:
            got = fn()
        except Exception as exc:
            got = f"EXC {exc.__class__.__name__}: {exc}"
        ok = got == want
        print(f"  {'PASS' if ok else 'FAIL'}  {name:48s} want={want:3s} got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    print(f"\nRESULT: {npass} passed, {nfail} failed")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
