#!/usr/bin/env python3
"""UserPromptSubmit hook: advisory delegation router (architecture.md §7, §8).

WHY THIS EXISTS
---------------
The main session's context is the scarce resource. Read-many/return-little work
(broad searches, cross-file traces, audits, doc research) burns it on retrieval
that a subagent could do behind a 20-line cited summary. This hook classifies
the prompt's SHAPE and, when the shape is delegation-shaped, suggests an agent.

It never blocks. It is advice, not a gate.

SHIPPING POSTURE — SHADOW BY DEFAULT (§9.6)
-------------------------------------------
`ORCHESTRATOR_MODE` defaults to "shadow"; an unrecognized value also means
shadow, which is the safe direction. In shadow the hook computes its verdict,
appends one JSON line describing what it WOULD have emitted, and emits nothing
at all. That is what makes global scope (IE-Q5) plus threshold 2 (IE-Q2) safe to
ship: the aggressive settings generate measurements before they generate noise.

Shadow is enforced INSIDE `emit_advisory()` (§9.6.2). No call site branches on
mode, so a hook cannot accidentally emit while shadowed. One variable governs
all three orchestrator hooks so they cannot drift into mixed states.

Precedence, in order: ORCHESTRATOR_ROUTE_DISABLED=1 (no log, no emit) ->
ORCHESTRATOR_ROUTE_SKIP_HEADLESS=1 (no log, no emit) -> ORCHESTRATOR_MODE.

H-5 — LITERAL TEMPLATES ONLY (§7.3, binding)
--------------------------------------------
Emitted text is composed EXCLUSIVELY from the module-level templates below. No
substring of the prompt is ever interpolated -- only hook-computed integers and
predicate IDs from a closed enum. Under global scope this hook also runs in
scheduled headless sessions, some of which build their prompt from content the
operator did not author (fetched web pages, documents, prior transcripts). There, the
string this hook parses is untrusted third-party text and its output channel,
`additionalContext`, is privileged system-adjacent context. Any echoed substring
would be a direct path from an attacker-authored page into the privileged
context of an unattended session. `render()` enforces the rule structurally:
every formatted value is checked against a closed enum first, and the result is
capped at 300 characters inside `emit_advisory()`.

PRIVACY
-------
The prompt text is NEVER logged. Only `prompt_sha256` and `prompt_len` are.
The operator's prompts carry credentials and client data; a plaintext log would be a new
exfiltration surface, not a diagnostic.

Pure stdlib, no network, no subprocess. Target <10ms: the UserPromptSubmit chain
may already carry other hooks, some with network budgets.
Fails open on absolutely everything.
"""
import datetime
import hashlib
import json
import os
import random
import re
import sys
from pathlib import Path


def claude_config_dir() -> Path:
    """Claude Code's config directory: `$CLAUDE_CONFIG_DIR` when set, else `~/.claude`.

    Every state path this plugin touches lives under it, so a user who relocates
    Claude Code's config directory relocates the orchestrator state with it.
    """
    configured = (os.environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return Path(os.path.expanduser(configured)) if configured else Path.home() / ".claude"

# --- shadow-mode machinery (§9.6) -------------------------------------------
HOOK_NAME = "route"
DISABLED_VAR = "ORCHESTRATOR_ROUTE_DISABLED"
SKIP_HEADLESS_VAR = "ORCHESTRATOR_ROUTE_SKIP_HEADLESS"
MAX_EMIT_CHARS = 300      # §7.3 hard cap on emitted text
SHADOW_RETENTION_DAYS = 30
PRUNE_ODDS = 50           # 1-in-50 invocations; never a blocking sweep


def shadow_dir() -> Path:
    return claude_config_dir() / "state" / "orchestrator-shadow"


def _prune(directory: Path) -> None:
    """Opportunistic 30-day retention sweep (§9.6.3). Best-effort, never blocks."""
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
    """Append one JSONL row. 0700 dir / 0600 file under an explicit umask.

    The ambient umask on this machine is 022, which would produce world-readable
    0644 files. The log stores prompt hashes rather than prompt text, but
    `would_emit` and the state paths still must not be world-readable (H-4).
    """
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
        _prune(directory)
    except Exception:
        return  # the log must never be why a prompt fails


def resolve_mode() -> str:
    """"live" only on an exact match. Everything else, including a typo, is shadow."""
    mode = (os.environ.get("ORCHESTRATOR_MODE") or "").strip().lower()
    return "live" if mode == "live" else "shadow"


def emit_advisory(text, record: dict) -> None:
    """THE choke point (§9.6.2). Logs unconditionally; emits only in live mode.

    `text` is None when there is nothing to say -- the row is still logged,
    because INLINE verdicts are the denominator of every rate computed from this
    log. No caller branches on mode.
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
                "hookEventName": "UserPromptSubmit",
                "additionalContext": text,
            }
        }))


# --- H-5: the ONLY emitted templates ----------------------------------------
AGENTS = ("scout", "verifier", "worker")
D_IDS = ("D1", "D2", "D3", "D4", "D5", "D6", "D7")
V_IDS = ("V1", "V2", "V3", "V4", "V5")

TEMPLATE = (
    "[orchestrator] shape={shape} → consider dispatching {agent}.\n"
    "Matched: {matched}. Advisory only; inline is fine for a quick lookup."
)


def render(shape: str, agent: str, matched) -> str:
    """Compose the advisory from literals plus closed-enum tokens ONLY (H-5).

    Any value outside the enum yields None -- emit nothing rather than emit
    something unvalidated. This is what makes the literal-templates rule a
    construction guarantee instead of an accident of the current templates.
    """
    if shape not in D_IDS or agent not in AGENTS:
        return None
    ids = [m for m in matched if m in D_IDS]
    if not ids or shape not in ids:
        return None
    return TEMPLATE.format(shape=shape, agent=agent, matched=",".join(ids))


# --- §8.1 VETO predicates ---------------------------------------------------
V2_RE = re.compile(
    r"\b(?:you said|earlier|before|last time|previously|above|that file|"
    r"the one you|as we discussed|continue|keep going|carry on|again|same thing)\b",
    re.I,
)
# `thoughts?` is split out: a trailing \b after a literal '?' never matches.
V3_RE = re.compile(
    r"\b(?:should (?:we|i)|what do you think|which (?:one|approach)|your opinion|"
    r"recommend|do you prefer|why (?:did|is|does))\b|\bthoughts\?",
    re.I,
)
V4_RE = re.compile(
    r"\b(?:commit|push|undo|revert|stop|cancel|nevermind|rollback)\b", re.I
)
EDIT_VERB_RE = re.compile(r"\b(?:fix|change|rename|add|remove|update|edit|set)\b", re.I)
PATH_RE = re.compile(
    r"(?:^|[\s(\"'`])(?:~?/|\./)?[\w.-]*/[\w./-]+"
    r"|(?:^|[\s(\"'`])[\w.-]+\.(?:py|js|ts|tsx|jsx|json|jsonl|md|sh|bash|zsh|yml|yaml"
    r"|toml|txt|html|css|go|rs|rb|java|c|h|cpp|hpp|sql|ini|cfg|conf|env|lock|xml|plist)\b"
)

# --- §8.2 DELEGATE signals --------------------------------------------------
D1_RE = re.compile(
    r"\b(?:all|every|each|across|throughout|anywhere|everywhere|codebase|repo-wide|"
    r"entire (?:repo|codebase|project))\b",
    re.I,
)
D2_RE = re.compile(
    r"\b(?:search|find|locate|grep|trace|audit|survey|inventory|map|enumerate|"
    r"list all|where is|which files|how many)\b",
    re.I,
)
D3_RE = re.compile(
    r"\b(?:run the tests|test suite|full build|logs?\b.*\b(?:tail|dump|scan)|lint|"
    r"typecheck|scan for|coverage report)\b",
    re.I,
)
D4_RE = re.compile(
    r"\b(?:research|look up|investigate|compare|docs? for|documentation on|"
    r"how does .{3,40} work|best practice)\b",
    re.I,
)
D5_RE = re.compile(
    r"\b(?:and also|as well as|both .{3,30} and|for each of|then also)\b", re.I
)
D6_RE = re.compile(
    r"\b(?:verify|double-?check|confirm that|make sure that|is it true)\b", re.I
)

# §8.2 weights. Sum of matched weights is the score.
WEIGHTS = {"D1": 2, "D2": 2, "D3": 2, "D4": 2, "D5": 1, "D6": 1, "D7": 1}

# IE-Q2: FAIL TOWARD SUGGESTING DELEGATION.
# At 2, any single strong signal trips it and two weak signals trip it; only a
# lone weak signal stays inline. This deliberately raises the false-positive
# rate: an unnecessary hint costs one ignored advisory line, a miss costs
# context-window burn, which is the thing the plugin exists to prevent. The
# VETO predicates (§8.1) are the real safety net, not this number.
# Single named constant so a retune is one line.
DELEGATE_THRESHOLD = 2

D7_TOKEN_THRESHOLD = 40   # §8.2 D7: prompts longer than this carry volume signal
V1_TOKEN_THRESHOLD = 6    # §8.1 V1: below this it is a conversational turn


# --- §12.4.2 prompt classification (for the shadow/replay corpus) ------------
CLS_HEADLESS_RE = re.compile(r"^You are (?:auditing|an?|the)\b")
CLS_AGENT_BRIEF_RE = re.compile(r"(?m)^(?:Read this|Your deliverables|## |Return to me)")
CLS_HOOK_PREFIXES = ("Stop hook feedback:", "Caveat:", "[Request interrupted")
# Extra substrings that mark a prompt as machine-generated by YOUR OWN headless
# loops (e.g. a scheduled assistant whose prompt does not start "You are ...").
# `|`-separated, case-sensitive, empty by default. Affects only the shadow-log
# `prompt_class` label, never the routing decision.
HEADLESS_MARKERS_VAR = "BULLETPROOF_ORCHESTRATOR_HEADLESS_MARKERS"


def headless_markers():
    raw = os.environ.get(HEADLESS_MARKERS_VAR) or ""
    return tuple(m for m in (s.strip() for s in raw.split("|")) if m)


def classify_prompt(prompt: str) -> str:
    """Four-way classifier (§12.4.2), first match wins.

    Only ~50% of user-role entries in the transcript corpus are genuine human
    turns. Measuring a rate without this classifier inflates the denominator
    with machine-generated text and produces a meaningless number.
    """
    text = prompt or ""
    stripped = text.lstrip()
    if CLS_HEADLESS_RE.search(stripped) or any(m in text for m in headless_markers()):
        return "headless_loop"
    if stripped.startswith(CLS_HOOK_PREFIXES):
        return "hook_feedback"
    if len(text) > 1500 and CLS_AGENT_BRIEF_RE.search(text):
        return "agent_brief"
    if stripped.startswith("/"):
        return "slash_cmd"
    return "interactive"


def extract_prompt(payload: dict) -> str:
    """Prompt text from a UserPromptSubmit payload. The current contract is a
    top-level `prompt`; some older hooks read `message.content`, so both are
    handled."""
    prompt = payload.get("prompt")
    if isinstance(prompt, str) and prompt.strip():
        return prompt
    message = payload.get("message")
    if isinstance(message, dict):
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                p.get("text", "")
                for p in content
                if isinstance(p, dict) and p.get("type") == "text"
            ]
            return " ".join(parts)
    return ""


def signals(prompt: str, ntokens: int):
    """Return the matched D-ids, in canonical D1..D7 order."""
    matched = []
    if D1_RE.search(prompt):
        matched.append("D1")
    if D2_RE.search(prompt):
        matched.append("D2")
    if D3_RE.search(prompt):
        matched.append("D3")
    if D4_RE.search(prompt):
        matched.append("D4")
    if D5_RE.search(prompt):
        matched.append("D5")
    if D6_RE.search(prompt):
        matched.append("D6")
    if ntokens > D7_TOKEN_THRESHOLD:
        matched.append("D7")
    return matched


def veto(prompt: str, ntokens: int, matched) -> str:
    """First matching veto id, or None. Evaluated BEFORE scoring (§8.1)."""
    if ntokens < V1_TOKEN_THRESHOLD and not matched:
        return "V1"
    if V2_RE.search(prompt):
        return "V2"
    if V3_RE.search(prompt):
        return "V3"
    if V4_RE.search(prompt) or prompt.lstrip().startswith("/"):
        return "V4"
    if "D1" not in matched and EDIT_VERB_RE.search(prompt):
        paths = {m.group(0).strip(" (\"'`") for m in PATH_RE.finditer(prompt)}
        if len(paths) == 1:
            return "V5"
    return None


def select_agent(matched) -> str:
    """§8.3, first match wins. `worker` is NEVER auto-suggested: it requires an
    explicit brief the router cannot synthesize."""
    if "D6" in matched and "D1" not in matched and "D2" not in matched:
        return "verifier"
    return "scout"


def shape_of(matched) -> str:
    """The single predicate id named in the advisory: highest weight, then
    canonical order. Always a member of the closed D enum."""
    return max(matched, key=lambda m: (WEIGHTS[m], -D_IDS.index(m)))


def cwd_repo(payload: dict) -> str:
    """Basename of the session cwd, charset-restricted. Log field only -- this
    value is NEVER emitted, so it cannot reach `additionalContext` (H-5)."""
    try:
        raw = payload.get("cwd") or os.getcwd()
        name = os.path.basename(str(raw).rstrip("/"))
        return name if re.fullmatch(r"[\w.-]{1,64}", name or "") else None
    except Exception:
        return None


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return  # fail open: nothing to classify
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return
    except Exception:
        return  # fail open on a malformed payload

    # AF-6 guard -- DISABLED BY DEFAULT (IE-Q5, global scope). Enable by
    # setting ORCHESTRATOR_ROUTE_SKIP_HEADLESS=1 in the environment of your
    # scheduled headless sessions (their launcher, not global settings) if
    # router output proves noisy there. It is a config change, not a code change.
    # Duplicated inside emit_advisory(), which is the authoritative check; this
    # is a cheap short-circuit at the position §9.7 specifies.
    if os.environ.get(SKIP_HEADLESS_VAR) == "1":
        return
    if os.environ.get(DISABLED_VAR) == "1":
        return

    try:
        prompt = extract_prompt(payload)
        ntokens = len(prompt.split())
        matched = signals(prompt, ntokens)
        vetoed = veto(prompt, ntokens, matched)
        score = 0 if vetoed else sum(WEIGHTS[m] for m in matched)
        verdict = "DELEGATE" if (not vetoed and score >= DELEGATE_THRESHOLD) else "INLINE"

        agent = select_agent(matched) if verdict == "DELEGATE" else None
        text = render(shape_of(matched), agent, matched) if verdict == "DELEGATE" else None

        sid = payload.get("session_id")
        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_id": str(sid)[:64] if sid else None,
            "hook": HOOK_NAME,
            "mode": None,          # filled by emit_advisory
            "verdict": verdict,
            "score": score,
            "matched": matched,
            "vetoed": vetoed,
            "agent": agent,
            # The prompt text is NOT logged. Hash + length only (§9.6.3).
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest(),
            "prompt_len": len(prompt),
            "prompt_class": classify_prompt(prompt),
            "cwd_repo": cwd_repo(payload),
            "would_emit": None,    # filled by emit_advisory
        }
        emit_advisory(text, record)
    except Exception:
        return  # fail open on absolutely any unexpected exception


if __name__ == "__main__":
    main()
