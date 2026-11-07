#!/usr/bin/env python3
"""PreToolUse hook: advisory nudge when a read is context-shaped (§9).

WHY THIS EXISTS
---------------
The router (§7, §8) sees intent; this hook sees behaviour. A session that greps
the whole repo in content mode with no cap, three times, or reads 256 KiB of raw
file text, has already spent on retrieval what a scout dispatch would have
returned as a cited 20-line summary. The router cannot see that -- it only ever
looks at one prompt.

It NEVER blocks. `permissionDecision: "ask"` is a block in disguise and is
deliberately not used anywhere in this file (§9.1 point 3).

SHIPPING POSTURE — SHADOW BY DEFAULT (§9.6)
-------------------------------------------
`ORCHESTRATOR_MODE` defaults to "shadow"; an unrecognized value also means
shadow. In shadow the hook computes its verdict, logs what it WOULD have
emitted, and emits nothing. Shadow is enforced INSIDE `emit_advisory()`
(§9.6.2); no call site branches on mode. One variable governs all three
orchestrator hooks so they cannot drift into mixed states.

Precedence, in order: DELEGATE_NUDGE_DISABLED=1 (no log, no emit) ->
DELEGATE_NUDGE_SKIP_HEADLESS=1 (no log, no emit) -> ORCHESTRATOR_MODE.

The §9.1 question -- whether PreToolUse honours
`hookSpecificOutput.additionalContext` for pure advisory injection -- is
answered: the current Claude Code PreToolUse hook-output schema accepts an
optional `additionalContext` (re-confirm against the hooks reference before a
release). `emit_advisory()` is the one function that depends on it; the stderr
fallback is non-blocking by construction.

SCOPE
-----
Matcher `Grep|Read` (§9.2). `Glob` was deliberately dropped: N1-N5 define no
Glob trigger, so every Glob call woke a hook that could never reach a verdict,
and Glob returns paths rather than content so it is not a context sink.

Fires only in the MAIN session -- skipped when the payload carries `agent_id`.
Nudging a subagent to delegate is nonsense: it has no Agent tool.

Global scope (IE-Q5): no cwd guard, in any project. The N5 fatigue cap and the
advisory-only posture are the only limiters.

H-5 — LITERAL TEMPLATES ONLY (§7.3, binding)
--------------------------------------------
No substring of any tool input, file path, or filename is ever interpolated into
emitted text. Only hook-computed integers and trigger IDs from the closed enum
N1-N5. `render()` enforces it structurally; `emit_advisory()` caps the result at
300 characters.

M-10: N2 STATS the file, never opens it. Reading a file to measure it would
spend exactly the context the nudge exists to save.

Pure stdlib. Fails open on everything.
"""
import datetime
import json
import os
import random
import re
import stat
import sys
from pathlib import Path


def claude_config_dir() -> Path:
    """Claude Code's config directory: `$CLAUDE_CONFIG_DIR` when set, else `~/.claude`.

    Every state path this plugin touches lives under it, so a user who relocates
    Claude Code's config directory relocates the orchestrator state with it.
    """
    configured = (os.environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return Path(os.path.expanduser(configured)) if configured else Path.home() / ".claude"

HOOK_NAME = "nudge"
DISABLED_VAR = "DELEGATE_NUDGE_DISABLED"
SKIP_HEADLESS_VAR = "DELEGATE_NUDGE_SKIP_HEADLESS"
MAX_EMIT_CHARS = 300
SHADOW_RETENTION_DAYS = 30
PRUNE_ODDS = 50
STATE_RETENTION_DAYS = 7

# H-3/H-3a. Validate before ANY use as a path component. Bail out; do NOT fall
# back to a default filename -- a shared `unknown.json` would merge counters
# across unrelated sessions, corrupting every threshold below and creating a
# genuine cross-session channel. Writing nothing is strictly safer.
SESSION_RE = re.compile(r"\A[A-Za-z0-9_-]{8,64}\Z")


# --- §9.4 thresholds: named constants, each with its derivation --------------
# N2. 51,200 bytes = 50 KiB ~= 12,800 tokens at 4 chars/token: ~1.3% of a 1M
# window per call and ~6.4% of a 200K window. Below this a single read is
# cheaper than a 30-90s dispatch, which would lose on latency alone.
N2_READ_BYTES = 51_200
# N3. Three unbounded content greps is a SEARCH PATTERN, not a lookup -- the
# read-many/return-little shape where the conclusion, not the lines, is wanted.
N3_BROAD_GREPS = 3
# N4. 262,144 bytes = 256 KiB ~= 65,000 tokens of raw file text: roughly a third
# of a 200K window spent on retrieval.
N4_CUMULATIVE_BYTES = 262_144
# N5. An advisory ignored three times will be ignored a fourth. Capping
# preserves signal value and bounds the annoyance cost of a false positive.
N5_MAX_NUDGES = 3

TOKENS_PER_BYTE = 0.25          # 4 chars/token, the standard approximation
REFERENCE_WINDOW_TOKENS = 200_000


# --- shadow-mode machinery (§9.6), identical in all three hooks --------------
def shadow_dir() -> Path:
    return claude_config_dir() / "state" / "orchestrator-shadow"


def _prune_shadow(directory: Path) -> None:
    try:
        if random.randrange(PRUNE_ODDS) != 0:
            return
        cutoff = datetime.date.today() - datetime.timedelta(days=SHADOW_RETENTION_DAYS)
        for p in directory.glob("*.jsonl"):
            try:
                if datetime.date.fromisoformat(p.stem) < cutoff:
                    p.unlink()
            except Exception:
                continue
    except Exception:
        return


def shadow_log(record: dict) -> None:
    """Append one JSONL row. 0700 dir / 0600 file under an explicit umask -- the
    ambient umask is 022 and would produce world-readable 0644 files (H-4)."""
    try:
        directory = shadow_dir()
        old_umask = os.umask(0o077)
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            path = directory / f"{day}.jsonl"
            line = json.dumps(record, ensure_ascii=False) + "\n"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
        finally:
            os.umask(old_umask)
        _prune_shadow(directory)
    except Exception:
        return


def resolve_mode() -> str:
    mode = (os.environ.get("ORCHESTRATOR_MODE") or "").strip().lower()
    return "live" if mode == "live" else "shadow"


def emit_advisory(text, record: dict) -> None:
    """THE choke point (§9.6.2). Logs unconditionally; emits only in live.

    `text` is None when there is no nudge -- the row is still logged, because
    non-trigger calls are the denominator of any rate computed from this log.
    """
    if os.environ.get(DISABLED_VAR) == "1":
        return  # kill switch: no log, no emit
    if os.environ.get(SKIP_HEADLESS_VAR) == "1":
        return  # AF-6 escape hatch (§9.7): no log, no emit
    mode = resolve_mode()
    if text is not None:
        text = text[:MAX_EMIT_CHARS]
    record["mode"] = mode
    record["would_emit"] = text
    shadow_log(record)
    if mode == "live" and text:
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": text,
            }
        }))


# --- H-5: the ONLY emitted templates ----------------------------------------
N_IDS = ("N1", "N2", "N3", "N4", "N5")

TEMPLATES = {
    # N1 carries no measurable byte count: the grep has not run yet and this
    # hook will not run it. The honest statement is that the output is
    # unbounded, which is precisely why it is being flagged.
    "N1": ("[orchestrator] N1: uncapped content Grep #{a} this session, unnarrowed "
           "and unanchored — output is unbounded.\n"
           "A scout dispatch would return a cited ≤20-line summary instead.\n"
           "Advisory — proceeding."),
    "N2": ("[orchestrator] N2: reading {a}KB uncapped (~{b}k tokens, ~{c}% of a 200K "
           "window).\n"
           "A scout dispatch would return a cited ≤20-line summary instead.\n"
           "Advisory — proceeding."),
    "N3": ("[orchestrator] N3: {a} uncapped content Greps this session — that is a "
           "search, not a lookup.\n"
           "A scout dispatch would return a cited ≤20-line summary instead.\n"
           "Advisory — proceeding."),
    "N4": ("[orchestrator] N4: {a}KB of file text read this session (~{b}k tokens, "
           "~{c}% of a 200K window).\n"
           "A scout dispatch would return a cited ≤20-line summary instead.\n"
           "Advisory — proceeding."),
}


def render(trigger: str, a: int = 0, b: int = 0, c: int = 0) -> str:
    """Compose the advisory from literals plus hook-computed INTEGERS only (H-5).

    Every substitution is coerced through int(). A non-integer or an unknown
    trigger yields None -- emit nothing rather than emit something unvalidated.
    """
    if trigger not in TEMPLATES:
        return None
    try:
        return TEMPLATES[trigger].format(a=int(a), b=int(b), c=int(c))
    except Exception:
        return None


# --- §9.3 session state ------------------------------------------------------
def state_dir() -> Path:
    return claude_config_dir() / "state" / "orchestrator-nudge"


def load_state(session_id: str) -> dict:
    """Best-effort read. Any I/O error yields fresh counters -- never a failure."""
    blank = {"grep_broad": 0, "read_big_bytes": 0, "read_count": 0, "nudges": 0, "ts": ""}
    try:
        with open(state_dir() / f"{session_id}.json", "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return blank
        for key in ("grep_broad", "read_big_bytes", "read_count", "nudges"):
            value = data.get(key)
            blank[key] = value if isinstance(value, int) and value >= 0 else 0
        return blank
    except Exception:
        return blank


def save_state(session_id: str, state: dict) -> None:
    """Best-effort write, 0700 dir / 0600 file. Any I/O error is skipped."""
    try:
        directory = state_dir()
        old_umask = os.umask(0o077)
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            state["ts"] = datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            path = directory / f"{session_id}.json"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(state).encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
        finally:
            os.umask(old_umask)
        _prune_state(directory)
    except Exception:
        return


def _prune_state(directory: Path) -> None:
    """Files older than 7 days, 1-in-50 invocations. Never a blocking sweep."""
    try:
        if random.randrange(PRUNE_ODDS) != 0:
            return
        cutoff = datetime.datetime.now().timestamp() - STATE_RETENTION_DAYS * 86400
        for p in directory.glob("*.json"):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
            except Exception:
                continue
    except Exception:
        return


# --- §9.4 N1: is this Grep broad? -------------------------------------------
ANCHOR_WORD_RE = re.compile(r"\\b(.+?)\\b")
# A run of ordinary characters with no regex metacharacter in it.
LITERAL_RUN_RE = re.compile(r"[^\\^$.|?*+()\[\]{}]{12,}")


def pattern_is_anchored(pattern: str) -> bool:
    """§9.4 N1: `^`, a \\b...\\b of >=8 chars, or a literal run of >=12 chars.

    An anchored or narrow pattern is exactly the legitimate quick lookup that
    must NOT be nudged.
    """
    if not pattern:
        return False
    if "^" in pattern:
        return True
    for m in ANCHOR_WORD_RE.finditer(pattern):
        if len(m.group(1)) >= 8:
            return True
    return bool(LITERAL_RUN_RE.search(pattern))


def path_is_repo_root(raw_path, cwd) -> bool:
    """True when `path` is absent or names the session root -- i.e. unnarrowed."""
    if raw_path in (None, "", "."):
        return True
    try:
        text = str(raw_path).rstrip("/")
        if text in ("", ".", "./"):
            return True
        base = str(cwd or os.getcwd()).rstrip("/")
        return os.path.abspath(os.path.expanduser(text)) == os.path.abspath(base)
    except Exception:
        return False


def is_broad_grep(tool_input: dict, cwd) -> bool:
    """N1: content mode, no head_limit, unnarrowed path, unanchored pattern."""
    if (tool_input.get("output_mode") or "") != "content":
        return False
    if tool_input.get("head_limit") not in (None, ""):
        return False
    if not path_is_repo_root(tool_input.get("path"), cwd):
        return False
    return not pattern_is_anchored(str(tool_input.get("pattern") or ""))


def read_size(tool_input: dict) -> int:
    """M-10: stat, never open. Returns -1 when the size cannot be determined."""
    raw = tool_input.get("file_path") or tool_input.get("path") or ""
    if not raw:
        return -1
    try:
        p = os.path.expanduser(str(raw))
        st = os.stat(p)
        return st.st_size if stat.S_ISREG(st.st_mode) else -1
    except Exception:
        return -1


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return  # fail open
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return
    except Exception:
        return  # fail open on a malformed payload

    if os.environ.get(SKIP_HEADLESS_VAR) == "1":
        return
    if os.environ.get(DISABLED_VAR) == "1":
        return

    try:
        # §9.2 -- main session only. PreToolUse adds `agent_id` inside subagents.
        if payload.get("agent_id"):
            return

        tool = payload.get("tool_name") or ""
        if tool not in ("Grep", "Read"):
            return
        tool_input = payload.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            return

        # H-3a. Validate BEFORE any use as a path component. No state read, no
        # state write, hook exits 0 silently.
        session_id = str(payload.get("session_id") or "")
        if not SESSION_RE.match(session_id):
            return

        state = load_state(session_id)
        trigger = None
        a = b = c = 0

        if tool == "Grep":
            if is_broad_grep(tool_input, payload.get("cwd")):
                state["grep_broad"] += 1
                # Cumulative first: checking N1 first would make N3 a dead arm,
                # which is exactly the defect that removed the Glob matcher.
                if state["grep_broad"] >= N3_BROAD_GREPS:
                    trigger, a = "N3", state["grep_broad"]
                else:
                    trigger, a = "N1", state["grep_broad"]
        else:  # Read
            size = read_size(tool_input)
            if size >= 0:
                state["read_count"] += 1
                capped = tool_input.get("limit") not in (None, "")
                # A capped Read takes an unknown fraction of the file, so only
                # uncapped Reads count toward N4's "KB of file text read".
                if not capped:
                    state["read_big_bytes"] += size
                if state["read_big_bytes"] >= N4_CUMULATIVE_BYTES:
                    total = state["read_big_bytes"]
                    trigger = "N4"
                    a = total // 1024
                    b = int(total * TOKENS_PER_BYTE) // 1000
                    c = int(total * TOKENS_PER_BYTE * 100) // REFERENCE_WINDOW_TOKENS
                elif size > N2_READ_BYTES and not capped:
                    trigger = "N2"
                    a = size // 1024
                    b = int(size * TOKENS_PER_BYTE) // 1000
                    c = int(size * TOKENS_PER_BYTE * 100) // REFERENCE_WINDOW_TOKENS

        vetoed = None
        text = None
        if trigger:
            # N5 fatigue cap. `nudges` is incremented whenever a nudge WOULD
            # fire, including in shadow, so the shadow log measures exactly what
            # live would have done rather than an under-count.
            if state["nudges"] >= N5_MAX_NUDGES:
                vetoed = "N5"
            else:
                state["nudges"] += 1
                text = render(trigger, a, b, c)

        save_state(session_id, state)

        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_id": session_id,
            "hook": HOOK_NAME,
            "mode": None,
            "verdict": trigger if not vetoed else None,
            "score": None,
            "matched": [trigger] if trigger else [],
            "vetoed": vetoed,
            "agent": "scout" if text else None,
            "prompt_sha256": None,
            "prompt_len": None,
            "prompt_class": None,
            "cwd_repo": None,
            "tool": tool,
            "grep_broad": state["grep_broad"],
            "read_big_bytes": state["read_big_bytes"],
            "nudges": state["nudges"],
            "would_emit": None,
        }
        emit_advisory(text, record)
    except Exception:
        return  # fail open on absolutely any unexpected exception


if __name__ == "__main__":
    main()
