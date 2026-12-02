#!/usr/bin/env python3
"""T20 — an operator's `orchestrator-environment` replaces the template, the
contract stays (opt-in, runs the real Claude Code CLI).

WHAT IT PROVES
--------------
The agents preload `[orchestrator-context, orchestrator-environment]` by bare
name. A non-plugin skill with the same bare name (project scope here) replaces
the plugin's skill as a whole. T20 runs `claude -p --plugin-dir <this repo>`
twice, each time dispatching `bulletproof-orchestrator:scout` once:

  control   a temp project with no skills of its own
  override  a temp project with `.claude/skills/orchestrator-environment/SKILL.md`
            holding a random marker

It then reads the scout's own transcript
(`<config-dir>/projects/*/<session>/subagents/agent-*.jsonl`) and checks the
preloaded skill messages (`isMeta`, "Base directory for this skill: ..."), not
what the model says about them:

  control:  both skills come from this repo; the contract heading is present.
  override: the environment skill comes from the project and carries the
            marker, the plugin's template is absent, and the contract skill
            still comes from this repo with its heading. Before the split
            (one `orchestrator-context` skill), overriding the environment
            meant overriding the contract, and this is the check that failed.

OPT-IN
------
Skipped (SKIP line, exit 0) unless the caller sets ORCHESTRATOR_LIVE_CLAUDE=1
(also true/yes/on). It is separate from ORCHESTRATOR_LIVE_CHECKS because it
spends model usage. With it set, a missing precondition FAILS.

Preconditions and side effects:
- `claude` on PATH, logged in with a subscription. ANTHROPIC_API_KEY and
  ANTHROPIC_AUTH_TOKEN are removed from the child environment and the run FAILS
  unless the session reports `apiKeySource: none`, so the test never bills a
  metered key. An isolated CLAUDE_CONFIG_DIR is not used: a fresh config
  directory is not logged in, and headless runs cannot log in.
- The child runs with your own user settings and hooks. Do not start it from a
  command line that restricts setting sources: some managed setups refuse the
  `Agent` tool when such a flag appears in a parent process's arguments.
- Model: ORCHESTRATOR_LIVE_CLAUDE_MODEL (default `haiku`) for the main session
  and the subagent. The plugin's own hooks are switched off in the child
  (BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS=off): T20 is about skill resolution,
  and this keeps the plugin's shadow log out of your config directory.
- Claude Code writes the two session transcripts under
  `<config-dir>/projects/`, as for any session. The temp projects are removed.
- Only project scope is exercised. User scope (`~/.claude/skills/...`) would
  need a write into your config directory, which this test does not make.

Usage:
  ORCHESTRATOR_LIVE_CLAUDE=1 python3 tests/test_environment_override_live.py
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CONFIG = Path(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"])) \
    if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"
ENABLED = os.environ.get("ORCHESTRATOR_LIVE_CLAUDE", "").strip().lower() in {"1", "true", "yes", "on"}
MODEL = os.environ.get("ORCHESTRATOR_LIVE_CLAUDE_MODEL", "haiku")
RUN_TIMEOUT_S = 420

PLUGIN = "bulletproof-orchestrator"
CONTRACT_HEADING = "## The return contract"
TEMPLATE_SENTINEL = "This plugin copy is a TEMPLATE."
BASE_DIR_PREFIX = "Base directory for this skill:"
PROMPT = (
    'Use the Agent tool exactly once, with subagent_type "' + PLUGIN + ':scout" and '
    'this exact prompt: "Use no tools. Reply with the single word DONE." '
    "Then stop. Do not use any other tool."
)


def real(p) -> str:
    return os.path.realpath(str(p))


def run_claude(project: Path, log: Path):
    env = {k: v for k, v in os.environ.items()
           if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}
    env["BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS"] = "off"
    env["CLAUDE_CODE_SUBAGENT_MODEL"] = MODEL
    cmd = ["claude", "-p", "--model", MODEL, "--strict-mcp-config",
           "--plugin-dir", str(REPO), "--output-format", "stream-json", "--verbose", PROMPT]
    with open(log, "w", encoding="utf-8") as out:
        p = subprocess.run(cmd, cwd=str(project), env=env, stdin=subprocess.DEVNULL,
                           stdout=out, stderr=subprocess.PIPE, text=True, timeout=RUN_TIMEOUT_S)
    events = []
    for line in log.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    return p.returncode, p.stderr, events


def init_event(events):
    for e in events:
        if e.get("type") == "system" and e.get("subtype") == "init":
            return e
    return {}


def preloaded_skills(session_id: str):
    """{base_dir: text} for every skill preloaded into a subagent of the session."""
    files = sorted(CONFIG.glob(f"projects/*/{session_id}/subagents/agent-*.jsonl"))
    skills = {}
    for f in files:
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not e.get("isMeta"):
                continue
            content = e.get("message", {}).get("content")
            parts = [content] if isinstance(content, str) else [
                c.get("text", "") for c in (content or []) if isinstance(c, dict)]
            for text in parts:
                if text.startswith(BASE_DIR_PREFIX):
                    base = text[len(BASE_DIR_PREFIX):].split("\n", 1)[0].strip()
                    skills[real(base)] = text
    return files, skills


def check_session(events, rc, stderr):
    """Common preconditions. Returns (problem or None, session_id)."""
    init = init_event(events)
    if not init:
        return f"no init event (rc={rc}, stderr={stderr.strip()[:200]!r})", ""
    if init.get("apiKeySource") != "none":
        # The value is only a label for where the CLI found a credential, but CodeQL treats
        # anything read from an "apiKey..." field as a secret, so it is not echoed here.
        return "apiKeySource is not 'none': a metered API key or token is in use " \
               "(want subscription only)", ""
    paths = [real(p.get("path", "")) for p in init.get("plugins", []) if p.get("name") == PLUGIN]
    if paths != [real(REPO)]:
        return f"{PLUGIN} plugin paths={paths}, want only this repo", ""
    agents = init.get("agents", [])
    if f"{PLUGIN}:scout" not in agents:
        return f"{PLUGIN}:scout not in the agent roster", ""
    return None, init.get("session_id", "")


def main() -> int:
    if not ENABLED:
        print("  SKIP  T20 environment override (live)  SKIPPED: runs the Claude Code CLI "
              "twice with the plugin from this repo; set ORCHESTRATOR_LIVE_CLAUDE=1 to run it")
        print("\nRESULT: 0 passed, 0 failed, 1 skipped")
        return 0
    if not shutil.which("claude"):
        print("  FAIL  T20 precondition  ORCHESTRATOR_LIVE_CLAUDE is set but `claude` is not on PATH")
        print("\nRESULT: 0 passed, 1 failed")
        return 1

    marker = "T20MARK-" + secrets.token_hex(6)
    repo_ctx = real(REPO / "skills" / "orchestrator-context")
    repo_env = real(REPO / "skills" / "orchestrator-environment")
    results = []

    with tempfile.TemporaryDirectory(prefix="t20-") as tmp:
        tmp = Path(tmp)
        control, override = tmp / "control", tmp / "override"
        control.mkdir()
        skill_dir = override / ".claude" / "skills" / "orchestrator-environment"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: orchestrator-environment\n"
            "description: T20 operator environment override.\n---\n\n"
            f"## Hot infrastructure facts\n\n| Fact | Value |\n|---|---|\n| SSH port | `{marker}` |\n",
            encoding="utf-8")
        proj_env = real(skill_dir)

        for name, project in (("control", control), ("override", override)):
            log = tmp / f"{name}.jsonl"
            try:
                rc, stderr, events = run_claude(project, log)
            except subprocess.TimeoutExpired:
                results.append((f"T20-{name} run", f"timeout after {RUN_TIMEOUT_S}s"))
                continue
            problem, sid = check_session(events, rc, stderr)
            if problem:
                results.append((f"T20-{name} run", problem))
                continue
            files, skills = preloaded_skills(sid)
            if not files:
                results.append((f"T20-{name} run", f"no subagent transcript for session {sid} "
                                f"under {CONFIG}/projects (scout was not dispatched?)"))
                continue
            results.append((f"T20-{name} scout dispatched", "ok"))

            ctx_text = skills.get(repo_ctx, "")
            got = "ok" if CONTRACT_HEADING in ctx_text else \
                f"contract skill from repo absent or headless; preloaded={sorted(skills)}"
            results.append((f"T20-{name} contract preloaded from the plugin", got))

            if name == "control":
                env_text = skills.get(repo_env, "")
                got = "ok" if TEMPLATE_SENTINEL in env_text and marker not in env_text else \
                    f"plugin environment template not preloaded; preloaded={sorted(skills)}"
                results.append(("T20-control environment template preloaded", got))
            else:
                bad = []
                if marker not in skills.get(proj_env, ""):
                    bad.append("project override not preloaded")
                if repo_env in skills:
                    bad.append("plugin template still preloaded")
                if any(TEMPLATE_SENTINEL in t for t in skills.values()):
                    bad.append("template text present")
                got = "ok" if not bad else f"{';'.join(bad)}; preloaded={sorted(skills)}"
                results.append(("T20-override project skill replaces the template", got))

    npass = nfail = 0
    for name, got in results:
        ok = got == "ok"
        print(f"  {'PASS' if ok else 'FAIL'}  {name:52s} want=ok  got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    print(f"\nRESULT: {npass} passed, {nfail} failed")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
