#!/usr/bin/env python3
"""T14 -- deny/allow matrix for digest_write_guard, incl. the Bash tokenizer.

Regression: the regex-only version denied any Bash command whose TEXT contained
a redirect into the digest dir, even when quoted as data. Observed blocking a
legitimate diagnostic 2026-07-26.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

GUARD = sys.argv[1] if len(sys.argv) > 1 else str(__import__('pathlib').Path(__file__).resolve().parent.parent / 'hooks' / 'digest_write_guard.py')
DIG = "~/.claude/state/" + "orchestrator-digest"
# The guard resolves the digest under $CLAUDE_CONFIG_DIR or ~/.claude; the run
# below clears CLAUDE_CONFIG_DIR, so the absolute form is under ~/.claude.
ABS = str(Path.home() / ".claude" / "state") + "/" + "orchestrator-digest"
ENV = {k: v for k, v in os.environ.items() if k != "CLAUDE_CONFIG_DIR"}

def run(tool, tool_input):
    p = subprocess.run(
        [sys.executable, "-B", GUARD],
        input=json.dumps({"session_id": "t", "cwd": str(Path.home()),
                          "hook_event_name": "PreToolUse",
                          "tool_name": tool, "tool_input": tool_input}),
        capture_output=True, text=True, env=ENV)
    try:
        d = json.loads(p.stdout or "{}")
    except Exception:
        return "PARSE_ERR"
    return d.get("hookSpecificOutput", {}).get("permissionDecision", "allow")

def bash(cmd):
    return run("Bash", {"command": cmd})

CASES = [
    # --- must still DENY (the control must survive the fix) ---
    ("deny", "Write into digest",      lambda: run("Write", {"file_path": ABS + "/f.md", "content": "x"})),
    ("deny", "Edit into digest",       lambda: run("Edit",  {"file_path": ABS + "/f.md"})),
    ("deny", "traversal into digest",  lambda: run("Write", {"file_path": ABS + "/../" + "orchestrator-digest" + "/f.md", "content": "x"})),
    ("deny", "bash >",                 lambda: bash("echo x > " + DIG + "/f.md")),
    ("deny", "bash >>",                lambda: bash("echo x >> " + DIG + "/f.md")),
    ("deny", "bash >> no space",       lambda: bash("echo x >>" + DIG + "/f.md")),
    ("deny", "bash tee",               lambda: bash("echo x | tee " + DIG + "/f.md")),
    ("deny", "bash tee -a",            lambda: bash("echo x | tee -a " + DIG + "/f.md")),
    ("deny", "bash 2>",                lambda: bash("cmd 2> " + DIG + "/err.log")),
    ("deny", "abs path >",             lambda: bash("echo x > " + ABS + "/f.md")),

    # --- write redirections the first tokenizer missed (shlex emits each as
    # ONE punctuation token, so a `(">", ">>")` membership test never saw them)
    ("deny", "bash >| (noclobber off)", lambda: bash("echo x >| " + DIG + "/f.md")),
    ("deny", "bash &>",                lambda: bash("echo x &> " + DIG + "/f.md")),
    ("deny", "bash &>>",               lambda: bash("echo x &>> " + DIG + "/f.md")),
    ("deny", "bash >& file",           lambda: bash("echo x >& " + DIG + "/f.md")),
    ("deny", "bash 1>|",               lambda: bash("echo x 1>| " + DIG + "/f.md")),
    ("deny", "bash <> (read-write)",   lambda: bash("exec 3<> " + DIG + "/f.md")),
    # --- tee spelled by path, and the digest named through $HOME
    ("deny", "bash /usr/bin/tee",      lambda: bash("echo x | /usr/bin/tee " + DIG + "/f.md")),
    ("deny", "bash > \"$HOME/...\"",   lambda: bash("echo x > \"$HOME/.claude/state/" + "orchestrator-digest" + "/f.md\"")),
    ("deny", "bash > ${HOME}/...",     lambda: bash("echo x > ${HOME}/.claude/state/" + "orchestrator-digest" + "/f.md")),
    # --- case variants: APFS and NTFS are case-insensitive by default, so
    # these name the real digest directory there
    ("deny", "Write case variant",     lambda: run("Write", {"file_path": ABS.replace("orchestrator-digest", "ORCHESTRATOR-DIGEST") + "/f.md", "content": "x"})),
    ("deny", "Edit case variant",      lambda: run("Edit",  {"file_path": ABS.replace("orchestrator-digest", "Orchestrator-Digest") + "/f.md"})),
    ("deny", "bash > case variant",    lambda: bash("echo x > ~/.claude/state/ORCHESTRATOR-DIGEST/f.md")),
    ("deny", "bash >> abs case variant", lambda: bash("echo x >> " + ABS.replace("orchestrator-digest", "Orchestrator-Digest") + "/f.md")),

    # --- shell quoting: bash removes it before opening the file, so each of
    # these writes into the digest (reverify round 1, F1)
    ("deny", "> backslash in name",    lambda: bash("echo x > ~/.claude/state/orchestrator\\-digest/f.md")),
    ("deny", "> empty \"\" in name",   lambda: bash("echo x > ~/.claude/state/orchestrator-\"\"digest/f.md")),
    ("deny", "> part single-quoted",   lambda: bash("echo x > ~/.claude/state/orchestrator-'digest'/f.md")),
    ("deny", "> ANSI-C $'..'",         lambda: bash("echo x > ~/.claude/state/$'orchestrator-digest'/f.md")),
    ("deny", "> ANSI-C hex \\x2d",     lambda: bash("echo x > ~/.claude/state/$'orchestrator\\x2ddigest'/f.md")),
    ("deny", "> ANSI-C octal \\055",   lambda: bash("echo x > ~/.claude/state/$'orchestrator\\055digest'/f.md")),
    ("deny", "> ANSI-C \\u escape",    lambda: bash("echo x > ~/.claude/state/$'\\u006frchestrator-digest'/f.md")),
    ("deny", "> ANSI-C NUL truncates", lambda: bash("echo x > ~/.claude/state/$'orchestrator-\\0junk'digest/f.md")),
    ("deny", "> $\"..\" locale string", lambda: bash("echo x > ~/.claude/state/$\"orchestrator-digest\"/f.md")),
    ("deny", "tee \"\" split name",    lambda: bash("echo x | tee ~/.claude/state/orch\"\"estrator-digest/f.md")),
    ("deny", "tee -a '..' split name", lambda: bash("echo x | tee -a ~/.claude/state/'orch'estrator-digest/f.md")),
    ("deny", "> line continuation",    lambda: bash("echo x > ~/.claude/state/orchestrator-\\\ndigest/f.md")),
    ("deny", "> mid-word # (no comment)", lambda: bash("echo x > ~/.claude/state/a#b/../orchestrator-digest/f.md")),
    ("deny", "> mixed quoting",        lambda: bash("echo x > \"$HOME\"/.claude/state/'orch'\"estrator\"\\-$'dig'est/f.md")),
    ("deny", "tee mixed + ANSI-C",     lambda: bash("echo x | /usr/bin/tee -a ~/'.claude'/state/\"orch\"$'estrator\\x2d'dig\\est/f.md")),
    ("deny", "&>> mixed quoting",      lambda: bash("echo x &>> ~/.claude/\"state\"/orch''estrator-\"digest\"/f.md")),
    # --- case variants combined with quoting
    ("deny", "> CASE + \"\"",          lambda: bash("echo x > ~/.claude/state/ORCHESTRATOR-\"\"DIGEST/f.md")),
    ("deny", "> Case + backslash",     lambda: bash("echo x > ~/.claude/state/Orchestrator\\-Digest/f.md")),
    ("deny", "> CASE + ANSI-C hex",    lambda: bash("echo x > ~/.claude/state/$'ORCHESTRATOR\\x2dDIGEST'/f.md")),
    ("deny", "tee Case + '..'",        lambda: bash("echo x | tee ~/.claude/state/'ORCH'estrator-Digest/f.md")),
    # --- brace expansion: tee writes to every word it expands to
    ("deny", "tee brace {digest,x}",   lambda: bash("echo x | tee ~/.claude/state/orchestrator-{digest,x}/f.md")),
    ("deny", "tee brace dig{est,}",    lambda: bash("echo x | tee ~/.claude/state/orchestrator-dig{est,}/f.md")),
    ("deny", "tee brace sequence",     lambda: bash("echo x | tee ~/.claude/state/orchestrator-dige{r..t}t/f.md")),
    ("deny", "untokenizable + quoting", lambda: bash("echo x > ~/.claude/state/orch\"\"estrator-digest/f.md; echo \"unterminated")),
    ("deny", "tee brace past the bound",lambda: bash("echo x | tee ~/.claude/state/orchestrator-dig{est,}{,{1..5000}}/f.md")),

    # --- must ALLOW (the false positives this fix targets) ---
    ("allow", "quoted redirect as data", lambda: bash("echo '{\"c\":\"echo hi >> " + DIG + "/x.md\"}' | python3 g.py")),
    ("allow", "grep mentions path",      lambda: bash("grep -rn " + DIG + " ~/.claude/scripts/")),
    ("allow", "stdin < from digest",     lambda: bash("python3 g.py < " + DIG + "/payload.json")),
    ("allow", "ls the digest dir",       lambda: bash("ls -la " + DIG)),
    ("allow", "redirect ELSEWHERE",      lambda: bash("echo x > /tmp/ok.md")),
    ("allow", "unrelated write",         lambda: run("Write", {"file_path": "/tmp/ok.md", "content": "x"})),
    ("allow", "unrelated bash",          lambda: bash("ls -la")),
    ("allow", "fd dup 2>&1 + mention",   lambda: bash("ls " + DIG + " 2>&1 | head")),
    ("allow", "fd dup >&2 + mention",    lambda: bash("ls " + DIG + " >&2")),
    ("allow", "&> ELSEWHERE + mention",  lambda: bash("ls " + DIG + " &> /tmp/ok.log")),
    ("allow", "ls case variant",         lambda: bash("ls -la ~/.claude/state/ORCHESTRATOR-DIGEST")),
    ("allow", "/usr/bin/tee ELSEWHERE",  lambda: bash("ls " + DIG + " | /usr/bin/tee /tmp/ok.log")),
    ("allow", "chokepoint invocation",   lambda: bash("printf '%s' \"$B\" | python3 ~/.claude/scripts/governance/orchestrator_digest_append.py --session s --agent scout --task t --provenance relayed")),
    # quoting normalisation must not turn data into a redirect
    ("allow", "ANSI-C string as data",   lambda: bash("echo $'echo x > " + DIG + "/f.md' | cat")),
    ("allow", "quoted-split name, ls",   lambda: bash("ls ~/.claude/state/orch\"\"estrator-digest")),
    ("allow", "comment names a redirect", lambda: bash("ls -la  # echo x > " + DIG + "/f.md")),
    ("allow", "$'..' inside \"..\" literal", lambda: bash("echo x > \"/tmp/$'orchestrator-digest'.md\"")),
    ("allow", "brace ELSEWHERE",         lambda: bash("echo x | tee /tmp/ok-{a,b}.md")),
]

# --- glob: bash expands an unquoted pattern in a redirect or tee target to
# the existing file it matches, so a pattern can overwrite a digest file. Run in
# a throwaway config dir that holds a real digest file.
import shutil
import tempfile
_gdir = Path(tempfile.mkdtemp(prefix="t14-glob-"))
try:
    (_gdir / "state" / "orchestrator-digest").mkdir(parents=True)
    (_gdir / "state" / "orchestrator-digest" / "s.md").write_text("x\n")
    _GENV = dict(ENV, CLAUDE_CONFIG_DIR=str(_gdir))

    def gbash(cmd):
        p = subprocess.run(
            [sys.executable, "-B", GUARD],
            input=json.dumps({"session_id": "t", "cwd": str(_gdir), "hook_event_name": "PreToolUse",
                              "tool_name": "Bash", "tool_input": {"command": cmd}}),
            capture_output=True, text=True, env=_GENV, cwd=str(_gdir))
        try:
            d = json.loads(p.stdout or "{}")
        except Exception:
            return "PARSE_ERR"
        return d.get("hookSpecificOutput", {}).get("permissionDecision", "allow")

    _G = str(_gdir / "state")
    CASES += [
        ("deny", "> glob * hits digest file",  lambda: gbash("echo x > " + _G + "/orchestrator-dig*/s.md")),
        ("deny", "tee glob [s] hits digest",   lambda: gbash("echo x | tee " + _G + "/orchestrator-dige[s]t/s.md")),
        ("deny", "> glob ? relative path",     lambda: gbash("echo x > state/orchestrator-diges?/s.md")),
        ("allow", "> glob matching nothing",   lambda: gbash("echo x > " + _G + "/orchestrator-dig*/new.md")),
    ]
    _glob_results = [(want, name, fn()) for want, name, fn in CASES[-4:]]
finally:
    shutil.rmtree(_gdir, ignore_errors=True)
_glob_done = {name: got for _, name, got in _glob_results}

fails = 0
for want, name, fn in CASES:
    # The glob rows already ran while their throwaway digest existed.
    got = _glob_done[name] if name in _glob_done else fn()
    ok = (got == "deny") if want == "deny" else (got != "deny")
    if not ok:
        fails += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name:28} want={want:5} got={got}")


# --- NO OPINION MEANS NO OUTPUT -------------------------------------------
# The matrix above maps "no stdout", "{}" and an empty hookSpecificOutput
# envelope all to "allow", so it cannot see this. When the guard has no opinion
# it must print NOTHING: an empty envelope from a later PreToolUse hook can
# discard an earlier hook's `updatedInput` rewrite (e.g. a secret redactor).
def run_raw(stdin_text):
    p = subprocess.run([sys.executable, "-B", GUARD], input=stdin_text,
                       capture_output=True, text=True, env=ENV)
    return p.returncode, p.stdout


def payload(tool, tool_input):
    return json.dumps({"session_id": "t", "cwd": str(Path.home()),
                       "hook_event_name": "PreToolUse",
                       "tool_name": tool, "tool_input": tool_input})


SILENT_CASES = [
    ("unrelated bash",          payload("Bash", {"command": "ls -la"})),
    ("unrelated write",         payload("Write", {"file_path": "/tmp/ok.md", "content": "x"})),
    ("unrelated edit",          payload("Edit", {"file_path": "/tmp/ok.md"})),
    ("unrelated notebookedit",  payload("NotebookEdit", {"notebook_path": "/tmp/ok.ipynb"})),
    ("grep mentions digest",    payload("Bash", {"command": "grep -rn " + DIG + " ~/.claude/scripts/"})),
    ("read from digest",        payload("Bash", {"command": "python3 g.py < " + DIG + "/payload.json"})),
    ("tool outside matcher",    payload("Read", {"file_path": ABS + "/f.md"})),
    ("non-dict tool_input",     payload("Bash", "ls")),
    ("empty stdin",             ""),
    ("malformed json stdin",    "{not json"),
]
nsilent_fail = 0
for name, stdin_text in SILENT_CASES:
    rc, out = run_raw(stdin_text)
    ok = rc == 0 and out == ""
    if not ok:
        nsilent_fail += 1
    print(f"  {'PASS' if ok else 'FAIL'}  silent: {name:20} want=rc=0,stdout=0B "
          f"got=rc={rc},stdout={len(out)}B{(' ' + out.strip()[:60]) if out else ''}")
fails += nsilent_fail
total = len(CASES) + len(SILENT_CASES)

print(f"\nRESULT: {total-fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
