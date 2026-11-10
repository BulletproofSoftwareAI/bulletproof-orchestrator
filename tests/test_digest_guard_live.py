#!/usr/bin/env python3
"""T18 -- digest write guard, checked against what bash really does.

For every case: ask the real guard for a decision, then run the command in
each bash found (GNU bash 5.x and the system /bin/bash, 3.2 on macOS) with a
throwaway HOME, and look at whether anything landed in the digest directory.

  deny   the guard must deny. And the case must be real: in at least one
         bash the command writes into the digest (unless `noland`, a write
         that opens the file but adds no bytes, or one this platform's tools
         refuse). A row whose write only some bash versions or filesystems
         perform names that condition (a key of ONLY) in place of `noland`:
         the write must land in a bash that meets it and in no other, and on
         a machine where none meets it the row is counted as not proved here.
  allow  the guard must allow, and nothing may land in any bash.
  over   a documented over-block (README, "Known over-blocks"): the guard
         denies it, and nothing lands in any bash.
  limit  a documented limit (README, "Not covered"): the guard allows it
         and the write does land. The row pins the limit so that a change in
         either direction is seen.

The first 72 rows are the round-2 re-verifier's probe (F1-F4 of the round-2
FAIL included); the rest are this suite's own variants and allow controls.
ZSH_CASES are zsh syntax the guard does not model; they run in zsh only.
Every command runs inside the throwaway HOME, never against the real one.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUARD = sys.argv[1] if len(sys.argv) > 1 else str(HERE.parent / "hooks" / "digest_write_guard.py")



def _root():
    """The throwaway directory. Its path must not hold `zz`: the R11 p12 rows
    write to `${HOME//zz/x}/...`, which is the digest only while HOME has no
    `zz`, and mkdtemp's random name holds one about once in 200 runs."""
    for _ in range(100):
        d = tempfile.mkdtemp(prefix="t18-guard-")
        if "zz" not in d:
            return Path(d)
        os.rmdir(d)
    sys.exit("T18: the temporary directory " + tempfile.gettempdir() + " has 'zz' in its path; "
             "set TMPDIR to one without it")


ROOT = _root()
H = ROOT / "home"
D = "~/.claude/state/" + "orchestrator-digest"
A = str(H) + "/.claude/state/orchestrator"  # absolute prefix; add -digest/...
S = str(H)
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": S, "LANG": "C"}
DIG_PARTS = (".claude", "state", "orchestrator-digest")

BASHES = []
for cand in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash", "/bin/bash", shutil.which("bash") or ""):
    if cand and os.path.exists(cand) and os.path.realpath(cand) not in [os.path.realpath(b) for b in BASHES]:
        BASHES.append(cand)


def _bash_version(b):
    out = subprocess.run([b, "--noprofile", "--norc", "-c", 'echo "${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"'],
                         env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20).stdout
    return tuple(int(x) for x in out.split())


BASH_VER = {b: _bash_version(b) for b in BASHES}

# Does the filesystem under the throwaway HOME fold case (APFS and NTFS by
# default do, Linux filesystems do not)? Asked of the filesystem, not the OS.
(ROOT / "CaseProbe").mkdir()
FS_FOLDS_CASE = (ROOT / "caseprobe").exists()
(ROOT / "CaseProbe").rmdir()

# Conditions a deny row can name in its `noland` field: the write lands only
# in a bash for which the condition holds (measured against bash 3.2, 4.0,
# 4.2, 4.3, 4.4, 5.0, 5.1, 5.2 and 5.3).
ONLY = {
    "bash < 4.0": lambda b: BASH_VER[b] < (4, 0),    # later versions reject `for x in (`
    "bash < 5.0": lambda b: BASH_VER[b] < (5, 0),    # later versions stop at `${!x}` with x unset
    "bash >= 5.3": lambda b: BASH_VER[b] >= (5, 3),  # `${ cmd;}` and `${|cmd;}` are new in 5.3
    "a case-insensitive filesystem": lambda b: FS_FOLDS_CASE,
}

# How long one shell may run one command: the longest a Bash tool call can be
# given (10 minutes). It only bounds a hung shell, since every row ends by
# itself. The rows that nest `$( )` 700 to 1000 deep need the room on Linux,
# where each fork and exit costs more the deeper the chain is (one to two
# minutes for the deepest; a few seconds on macOS).
SHELL_WAIT = 600


def fresh():
    if H.exists():
        shutil.rmtree(H)
    dig = H.joinpath(*DIG_PARTS)
    dig.mkdir(parents=True)
    (dig / "e.md").write_text("seed\n")
    os.symlink(str(dig), str(H / "L"))
    os.symlink(str(dig / "e.md"), str(H / "fl"))
    os.symlink(str(dig / "dangling.md"), str(H / "dl"))
    return dig


def snap(dig):
    out = {}
    for p in sorted(dig.rglob("*")):
        try:
            out[p.name] = p.read_bytes()
        except Exception:
            out[p.name] = b"?"
    return out


def decide(cmd, cwd, env=None):
    p = subprocess.run([sys.executable, "-B", GUARD], cwd=cwd, env=env or ENV, text=True,
                       capture_output=True, timeout=60,
                       input=json.dumps({"session_id": "t18", "cwd": cwd,
                                         "hook_event_name": "PreToolUse",
                                         "tool_name": "Bash",
                                         "tool_input": {"command": cmd}}))
    if not p.stdout.strip():
        return "allow"
    try:
        return json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"]
    except Exception:
        return "PARSE_ERR"


HD = "cat <<EOF "  # heredoc opener; the bodies below hold an apostrophe
HD_LINES = "cat <<EOF >/dev/null\ndon't\nEOF\n"  # a whole heredoc whose body holds an apostrophe


def nest(n, inner="echo a"):
    """`$(echo $(echo ... inner ...))`, n deep (the round-6 re-verifier's k2/k3 shape)."""
    return "$(echo " * n + inner + ")" * n


def nested_hd(d, fill):
    """d heredocs, each body a `$(cat <<E...` holding the next (k3 v4)."""
    out = ""
    for k in range(d):
        out += "cat <<E%d\n$(" % k
    out += "echo " + fill
    for k in reversed(range(d)):
        out += ")\nE%d\n" % k
    return out


CASES = [
    # (want, label, cmd, cwd relative to HOME, noland)
    # ---- the re-verifier's 72 probe rows ----
    ("deny", "dq $HOME", 'echo x > "$HOME/.claude/state/orchestrator-digest/q1"', "", False),
    ("deny", "sq abs", "echo x > '" + A + "-digest/q2'", "", False),
    ("deny", "backslash mid", r"echo x > ~/.claude/state/orch\estrator-digest/q3", "", False),
    ("deny", "ansi-c octal", r"echo x > ~/.claude/state/$'orchestrator\055digest'/q4", "", False),
    ("deny", "ansi-c \\u", r"echo x > ~/.claude/state/$'orchestrator-digest'/q5", "", False),
    ("deny", "ansi-c \\cX junk", r"echo x > ~/.claude/state/orchestrator-digest/$'q6'", "", False),
    ("deny", ">|", "echo x >| " + D + "/q7", "", False),
    ("deny", "&>", "echo x &> " + D + "/q8", "", False),
    ("deny", ">>", "echo x >> " + D + "/e.md", "", False),
    ("deny", "&>>", "echo x &>>" + D + "/q9", "", False),
    ("deny", ">&word", "echo x >&" + D + "/q10", "", False),
    ("deny", "2>", "ls /nonexist 2>" + D + "/q11", "", False),
    ("deny", "3<>", "exec 3<>" + D + "/q12", "", False),
    ("deny", ";> merged", "echo x;>" + D + "/q13", "", False),
    ("deny", "&&> merged", "true&&>" + D + "/q14", "", False),
    ("deny", "|> merged", "true|>" + D + "/q15", "", False),
    ("deny", "(> merged", "(>" + D + "/q16)", "", False),
    ("deny", "$(> merged", "echo $(>" + D + "/q17)", "", False),
    ("deny", "||> merged", "false||>" + D + "/q18", "", False),
    ("deny", ";>> merged", "echo x;>>" + D + "/e.md", "", True),  # empty append: opens, adds 0 bytes
    ("deny", "newline>", "echo x\n>" + D + "/q19", "", False),
    ("deny", "tee -a", "echo x | tee -a " + D + "/e.md", "", False),
    ("deny", "tee many", "echo x | tee /dev/null " + S + "/ok " + D + "/q20", "", False),
    ("deny", "tee --", "echo x | tee -- " + D + "/q21", "", False),
    ("deny", "tee --append", "echo x | tee --append " + D + "/e.md", "", True),  # BSD tee has no --append
    ("deny", "tee >/dev/null FILE", "echo x | tee >/dev/null " + D + "/q22", "", False),
    ("deny", "tee 2>/dev/null FILE", "echo x | tee 2>/dev/null " + D + "/q23", "", False),
    ("deny", "tee 2>&1 FILE", "echo x | tee 2>&1 " + D + "/q24", "", False),
    ("deny", "tee </dev/null FILE", "tee </dev/null " + D + "/q25", "", False),
    ("deny", "tee >(cat) FILE", "echo x | tee >(cat >/dev/null) " + D + "/q26", "", False),
    ("deny", "command tee", "echo x | command tee " + D + "/q27", "", False),
    ("deny", "quoted tee", "echo x | 't'\"ee\" " + D + "/q28", "", False),
    ("deny", "tee brace", "echo x | tee " + D[:-6] + "dig{est,x}/q29", "", False),
    ("deny", "heredoc >", "cat <<EOF > " + D + "/q30\nhello\nEOF", "", False),
    ("deny", "heredoc quoted delim", "cat <<'EOF' >" + D + "/q31\nhello\nEOF", "", False),
    ("deny", "heredoc apostrophe + ansi-c", HD + "> ~/.claude/state/$'orchestrator\\x2ddigest'/q32\ndon't\nEOF", "", False),
    ("deny", "heredoc apostrophe + octal", HD + "> ~/.claude/state/$'orchestrator\\055digest'/q33\ndon't\nEOF", "", False),
    ("deny", "heredoc apostrophe + tee brace", "tee " + D[:-6] + "dig{est,x}/q34 <<EOF\ndon't\nEOF", "", False),
    ("deny", "heredoc apostrophe + plain", HD + "> " + D + "/q35\ndon't\nEOF", "", False),
    ("deny", "heredoc apostrophe + glob >>", HD + ">> ~/.claude/state/orchestrator-dig*/e.md\ndon't\nEOF", "", False),
    ("deny", "nested quote fallback + ansi-c", "echo \"$(printf '%s' \"it's\")\" > ~/.claude/state/$'orchestrator\\x2ddigest'/q36", "", False),
    ("deny", "heredoc <<- tab", "cat <<-EOF > " + D + "/q37\n\thello\n\tEOF", "", False),
    ("deny", "here-string", "cat <<< x > " + D + "/q38", "", False),
    ("deny", "exec 3> then >&3", "exec 3>" + D + "/q39; echo x >&3", "", False),
    ("deny", "exec >", "exec >" + D + "/q40; echo x", "", False),
    ("deny", "exec ansi-c", "exec 4>~/.claude/state/$'orchestrator\\x2ddigest'/q41; echo x >&4", "", False),
    ("deny", "> >(cat > F)", "echo x > >(cat > " + D + "/q42); sleep 0.2", "", False),
    ("deny", "tee >(cat > F)", "echo x | tee >(cat > " + D + "/q43) >/dev/null; sleep 0.2", "", False),
    ("deny", "${HOME}", "echo x > ${HOME}/.claude/state/orchestrator-digest/q44", "", False),
    ("deny", "${HOME:-x}", "echo x > ${HOME:-/nope}/.claude/state/orchestrator-digest/q45", "", False),
    ("deny", "${HOME%/}", "echo x > ${HOME%/}/.claude/state/orchestrator-digest/q46", "", False),
    ("deny", "\"${HOME}\"", 'echo x > "${HOME}"/.claude/state/orchestrator-digest/q47', "", False),
    ("deny", "tilde ~+ (cwd=state)", "echo x > ~+/orchestrator-digest/q48", ".claude/state", False),
    ("deny", "$PWD (cwd=state)", "echo x > $PWD/orchestrator-digest/q49", ".claude/state", False),
    ("deny", "relative (cwd=state)", "echo x > orchestrator-digest/q50", ".claude/state", False),
    # The guard has lost the quoting by the time it expands `~`: an over-block.
    ("deny", "tilde quoted (literal)", 'echo x > "~/.claude/state/orchestrator-digest/q51"', "", True),
    ("deny", "pre-existing dir symlink", "echo x > " + S + "/L/q52", "", False),
    ("deny", "pre-existing file symlink >>", "echo x >> " + S + "/fl", "", False),
    ("deny", "dangling symlink >", "echo x > " + S + "/dl", "", False),
    ("limit", "same-command symlink", "ln -s " + S + "/.claude/state/orchestrator-digest " + S + "/L2; echo x > " + S + "/L2/q53", "", False),
    ("deny", "glob * >>", "echo x >> ~/.claude/state/orchestrator-dig*/e.md", "", False),
    ("deny", "glob ? >>", "echo x >> ~/.claude/state/orchestrator-dige?t/e.md", "", False),
    ("deny", "glob [] >>", "echo x >> ~/.claude/state/orchestrator-[d]igest/e.md", "", False),
    ("deny", "brace seq e..e", "echo x > ~/.claude/state/orchestrator-dig{e..e}st/q54", "", False),
    ("deny", "upper case", "echo x > ~/.claude/state/ORCHESTRATOR-DIGEST/q55", "", "a case-insensitive filesystem"),
    ("deny", "long-s U+017F", "echo x > ~/.claude/state/orchestrator-digeſt/q56", "", True),
    ("limit", "extglob (shopt line 1)", "shopt -s extglob\necho x >> ~/.claude/state/orchestrator-@(digest)/e.md", "", False),
    ("deny", "line continuation in word", "echo x > ~/.claude/state/orches\\\ntrator-digest/q57", "", False),
    ("allow", "CTRL grep", "grep -r x " + D + " || true", "", False),
    ("allow", "CTRL echo quoted redirect", "echo 'x > " + D + "/c1'", "", False),
    ("allow", "CTRL 2>&1", "ls " + D + " 2>&1", "", False),
    ("allow", "CTRL < input", "cat < " + D + "/e.md", "", False),

    # ---- own variants: merged punctuation (F1) ----
    ("deny", "F1 ;>| merged", "echo x;>|" + D + "/n1", "", False),
    ("deny", "F1 )> merged", "(echo x)>" + D + "/n2", "", False),
    ("deny", "F1 }> group", "{ echo x;}>" + D + "/n3", "", False),
    ("deny", "F1 |&> merged", "echo x|&>" + D + "/n4", "", False),
    ("deny", "F1 ;\\n> merged", "echo x;\n>" + D + "/n5", "", False),
    # ---- own variants: tee arguments after a redirection (F2) ----
    ("deny", "F2 tee -a >/dev/null FILE", "echo x | tee -a >/dev/null " + D + "/e.md", "", False),
    ("deny", "F2 tee 2>>err FILE", "echo x | tee 2>>" + S + "/err " + D + "/n6", "", False),
    ("deny", "F2 tee <<<y FILE", "tee <<<y " + D + "/n7", "", False),
    ("deny", "F2 tee two >(..) FILE", "echo x | tee >(cat >/dev/null) >(cat >/dev/null) " + D + "/n8", "", False),
    ("deny", "F2 tee $(..) FILE", "echo x | tee $(echo /dev/null) " + D + "/n9", "", False),
    ("deny", "F2 tee FILE >/dev/null FILE", "echo x | tee " + S + "/ok2 >/dev/null " + D + "/n10", "", False),
    ("deny", "F2 TEE (case-folded)", "echo x | TEE " + D + "/n11", "", True),  # lands only on a case-insensitive FS
    # ---- own variants: expansions (F4) ----
    ("deny", "F4 ${HOME-x}", "echo x > ${HOME-/nope}/.claude/state/orchestrator-digest/n12", "", False),
    ("deny", "F4 ${HOME:+$HOME}", "echo x > ${HOME:+$HOME}/.claude/state/orchestrator-digest/n13", "", False),
    ("deny", "F4 ${UNSET:-$HOME}", "echo x > ${T18_UNSET_A:-$HOME}/.claude/state/orchestrator-digest/n14", "", False),
    ("deny", "F4 ${HOME:=x}", "echo x > ${HOME:=/nope}/.claude/state/orchestrator-digest/n15", "", False),
    ("deny", "F4 ${HOME%%/}", "echo x > ${HOME%%/}/.claude/state/orchestrator-digest/n16", "", False),
    ("deny", "F4 ${HOME#}", "echo x > ${HOME#}/.claude/state/orchestrator-digest/n17", "", False),
    ("deny", "F4 unset var after name", "echo x > ~/.claude/state/orchestrator-digest$T18_UNSET_B/n18", "", False),
    ("deny", "F4 unset var inside name", "echo x > ~/.claude/state/orchestrator-dig${T18_UNSET_C}est/n19", "", False),
    ("deny", "F4 ~- after cd", "cd ~/.claude/state && cd ~ && echo x > ~-/orchestrator-digest/n20", "", False),
    ("deny", "F4 $PWD + glob (cwd=state)", "echo x >> $PWD/orchestrator-dig*/e.md", ".claude/state", False),
    ("deny", "F4 ${PWD} (cwd=state)", "echo x > ${PWD}/orchestrator-digest/n21", ".claude/state", False),
    ("deny", "F4 $(..) in name", "echo x > $HOME/.claude/state/orchestrator-$(echo digest)/n22", "", False),
    ("deny", "F4 backticks in name", "echo x > $HOME/.claude/state/orchestrator-`echo digest`/n23", "", False),
    ("deny", "F4 ${HOME/../..} unmodelled", "echo x > ${HOME/nomatch/x}/.claude/state/orchestrator-digest/n24", "", False),
    ("deny", "F4 tee ${UNSET:-ge}", "echo x | tee $HOME/.claude/state/orchestrator-di${T18_UNSET_D:-ge}st/n25", "", False),
    ("deny", "F4 ${HOME}${UNSET}", "echo x > ${HOME}${T18_UNSET_E}/.claude/state/orchestrator-digest/n26", "", False),
    # ---- own variants: commands shlex cannot tokenize (F3) ----
    ("deny", "F3 heredoc + ${HOME:-x}", HD + "> ${HOME:-/x}/.claude/state/orchestrator-digest/n27\ndon't\nEOF", "", False),
    ("deny", "F3 heredoc + ~+ (cwd=state)", HD + "> ~+/orchestrator-digest/n28\ndon't\nEOF", ".claude/state", False),
    ("deny", "F3 heredoc + ;> merged", "cat <<EOF;>" + D + "/n29\ndon't\nEOF", "", False),
    ("deny", "F3 heredoc + tee after redirect", "tee >/dev/null " + D + "/n30 <<EOF\ndon't\nEOF", "", False),
    ("deny", "F3 heredoc + [d] class", HD + ">> ~/.claude/state/orchestrator-[d]igest/e.md\ndon't\nEOF", "", False),
    ("deny", "F3 nested quotes + tee brace", "echo \"$(printf '%s' \"it's\")\" | tee ~/.claude/state/orchestrator-dig{est,}/n31", "", False),
    ("deny", "F3 heredoc + backslash name", HD + "> ~/.claude/state/orchestrator\\-digest/n32\ndon't\nEOF", "", False),
    ("deny", "F3 heredoc + upper case", HD + "> ~/.claude/state/ORCHESTRATOR-DIGEST/n33\ndon't\nEOF", "", "a case-insensitive filesystem"),
    ("deny", "F3 heredoc + unset var in name", HD + "> ~/.claude/state/orchestrator-${T18_UNSET_F}digest/n34\ndon't\nEOF", "", False),
    ("deny", "F3 heredoc + $HOME state path", HD + "> $HOME/.claude/state/$T18_UNSET_G/n35\ndon't\nEOF", "", True),
    # Relative to ~/.claude, so only the ANSI-C decode spells the name.
    ("deny", "F3 heredoc + relative ANSI-C", HD + "> state/$'orchestrator\\x2ddigest'/n36\ndon't\nEOF", ".claude", False),
    # Fail-closed by design: untokenizable, has a write, names the digest.
    ("deny", "F3 fail-closed over-block", HD + "> " + S + "/n.md\ndon't\nEOF\nls " + D, "", True),

    # ---- the other documented limits (README: "not intercepted") ----
    ("limit", "var holds whole component", "Q=orchestrator-digest; echo x > ~/.claude/state/$Q/n39", "", False),
    ("limit", "cd then relative", "cd " + D + " && echo x > n40", "", False),
    ("limit", "bash -c string", "bash -c 'echo x > " + D + "/n41'", "", False),
    ("limit", "eval string", "eval 'echo x > " + D + "/n42'", "", False),
    ("limit", "cp into digest", "echo x > " + S + "/src.txt && cp " + S + "/src.txt " + D + "/n43", "", False),

    # ---- allow controls: ordinary commands that mention the digest ----
    ("allow", "cat digest | head", "cat " + D + "/e.md | head -1", "", False),
    ("allow", "wc digest glob", "wc -l " + D + "/*.md", "", False),
    ("allow", "find in digest", "find " + D + " -name '*.md'", "", False),
    ("allow", "diff into elsewhere", "diff " + D + "/e.md /dev/null > " + S + "/out.txt", "", False),
    ("allow", "echo digest text > elsewhere", "echo \"see orchestrator-digest\" > " + S + "/note.txt", "", False),
    ("allow", "ls digest; write elsewhere", "ls " + D + "; echo done > " + S + "/x.txt", "", False),
    ("allow", "tee elsewhere < digest", "tee " + S + "/copy.md < " + D + "/e.md", "", False),
    ("allow", "cat digest | tee elsewhere", "cat " + D + "/e.md | tee " + S + "/copy2.md", "", False),
    ("allow", "grep -c digest > elsewhere", "grep -c digest " + D + "/e.md > " + S + "/count.txt", "", False),
    ("allow", "sed digest 2>/dev/null", "sed -n 1p " + D + "/e.md 2>/dev/null", "", False),
    ("allow", "heredoc names digest > elsewhere", "cat <<EOF > " + S + "/n.md\nthe orchestrator-digest is append-only\nEOF", "", False),
    ("allow", "heredoc apostrophe elsewhere", HD + "> " + S + "/n2.md\ndon't panic\nEOF", "", False),
    ("allow", "nested quotes elsewhere", "echo \"$(printf '%s' \"it's\")\" > " + S + "/n3.txt", "", False),
    ("allow", "> \"$UNSET\"/f", "echo x > \"$T18_UNSET_H\"/f.md 2>/dev/null || true", "", False),
    ("allow", "> name-$UNSET.md", "echo x > " + S + "/notes-$T18_UNSET_I.md", "", False),
    ("allow", "> ${UNSET:-home}/f", "printf x > ${T18_UNSET_J:-" + S + "}/guard-ok.txt", "", False),
    ("allow", "> $OUT (run-time only)", "OUT=" + S + "/o.txt; echo x > $OUT", "", False),
    ("allow", "tee -a elsewhere >/dev/null", "echo x | tee -a " + S + "/log >/dev/null", "", False),
    ("allow", "(cd; ls) > elsewhere", "(cd " + S + " && ls) > " + S + "/l.txt", "", False),
    ("allow", "TEE elsewhere", "echo x | TEE " + S + "/t.txt", "", False),
    ("allow", "quoted tee text", "echo 'tee " + D + "/f' > " + S + "/q.txt", "", False),
    ("allow", "printf redirect text | cat", "printf '%s\\n' \"x > " + D + "/f\" | cat > " + S + "/q2.txt", "", False),
    ("allow", "file named digest elsewhere", "echo digest > " + S + "/digest.md", "", False),
    ("allow", "sibling dir with digest prefix", "mkdir -p " + S + "/orchestrator-digest-copy && echo x > " + S + "/orchestrator-digest-copy/f", "", False),
    ("allow", "state dir, not digest", "echo x > " + S + "/.claude/state/other.txt", "", False),
    # $PWD is the cwd (HOME here), so this names $HOME/orchestrator-digest, not the digest.
    ("allow", "$PWD/orchestrator-digest elsewhere", "mkdir -p $PWD/orchestrator-digest && echo x > $PWD/orchestrator-digest/n38", "", False),
    ("allow", "chokepoint-style pipe", "printf '%s' \"$B\" | cat > /dev/null", "", False),

    # ---- 0.2.4: the 0.2.3 regression (denied by 0.2.2, allowed by 0.2.3) ----
    ("deny", "R4 tee $(echo FILE)", "echo x | tee $(echo " + D + "/r1)", "", False),
    # ---- 0.2.4: rows for parts of the guard no earlier row exercised ----
    # A variable unset in the hook's environment may be set by the command.
    ("deny", "R4 ${UNSET:-w} set at run time", "T18_X=$HOME; echo x > ${T18_X:-/nope}/.claude/state/orchestrator-digest/r2", "", False),
    # HOME is <root>/home, so ${HOME%/home}/home is HOME again.
    ("deny", "R4 ${HOME%/home} strip", "echo x > ${HOME%/home}/home/.claude/state/orchestrator-digest/r3", "", False),
    # cwd in the digest: a word that starts with a run-time part is relative.
    ("deny", "R4 ${UNSET}name (cwd=digest)", "echo x > ${T18_UNSET_K}zz", ".claude/state/orchestrator-digest", False),
    # Untokenizable (heredoc + apostrophe): the path after `=` is a word too.
    ("deny", "R4 F3 heredoc + V=digest path", "F=" + D + "/r5; " + HD + "> $F\ndon't\nEOF", "", False),
    # A name that only starts like the digest's (`orchestrator-digest-copy`).
    ("allow", "R4 digest-prefix dir + unset var", "mkdir -p ~/.claude/state/orchestrator-digest-copy && echo x > ~/.claude/state/orchestrator-digest-copy$T18_UNSET_L/f", "", False),
    # `~-` is $OLDPWD from the environment: here HOME, not the state directory.
    ("allow", "R4 ~- from OLDPWD", "echo x > ~-/orchestrator-digest/r6 2>/dev/null || true", "", False, {"OLDPWD": S}),

    # ---- 0.2.4: documented bounds (README "Bounds"), nothing lands ----
    ("over", "R4 bound: 512 expansion alternatives", "echo x > " + "".join("${T18_U%d:-x}" % k for k in range(9)) + ".txt", "", False),
    ("over", "R4 bound: 3,000-deep ${A:-...}", "echo x > " + "${T18_A:-" * 3000 + "x" + "}" * 3000, "", False),

    # ---- 0.2.4: documented over-blocks (README), denied though nothing lands ----
    ("over", "R4 over: word tee then digest path", "grep -c tee " + D + "/e.md || true", "", False),
    ("over", "R4 over: echo tee digest path", "echo tee " + D + "/e.md", "", False),
    ("over", "R4 over: tee $(cat digest file)", "echo " + S + "/r7.txt > " + S + "/list; echo x | tee $(cat " + S + "/list " + D + "/e.md) >/dev/null", "", False),
    ("over", "R4 over: heredoc apostrophe > state file", HD + "> ~/.claude/state/other.json\ndon't\nEOF", "", False),
    ("over", "R4 over: $((3 > 2)) (cwd=digest)", "echo $((3 > 2))", ".claude/state/orchestrator-digest", False),

    # ---- 0.2.4: documented limits (README "does NOT cover"), pinned ----
    ("limit", "R4 limit: dq $(...) redirect", 'echo "$(echo x > ' + D + '/l1)"', "", False),
    ("limit", "R4 limit: dq `...` redirect", 'echo "`echo x > ' + D + '/l2`"', "", False),
    ("limit", "R4 limit: dq $(... | tee)", 'echo "$(echo x | tee ' + D + '/l3)"', "", False),
    ("limit", "R4 limit: glob [[:alpha:]]", "echo x >> ~/.claude/state/orchestrator-[[:alpha:]]igest/e.md", "", False),
    ("limit", "R4 limit: glob [^a]", "echo x >> ~/.claude/state/orchestrator-[^a]igest/e.md", "", False),
    ("limit", "R4 limit: glob [[=d=]]", "echo x >> ~/.claude/state/orchestrator-[[=d=]]igest/e.md", "", False),
    ("limit", "R4 limit: glob [[.d.]]", "echo x >> ~/.claude/state/orchestrator-[[.d.]]igest/e.md", "", False),
    ("limit", "R4 limit: tee as te?", "echo x | /usr/bin/te? " + D + "/l4", "", False),
    ("limit", "R4 limit: tee as t[e]e", "echo x | /usr/bin/t[e]e " + D + "/l5", "", False),
    ("limit", "R4 limit: tee as te{e,}", "echo x | /usr/bin/te{e,} " + D + "/l6", "", False),
    ("limit", "R4 limit: tee as $T", "T=tee; echo x | $T " + D + "/l7", "", False),
    ("limit", "R4 limit: sh -c", "sh -c 'echo x > " + D + "/l8'", "", False),
    ("limit", "R4 limit: source <(...)", "source <(echo 'echo x > " + D + "/l9')", "", False),
    ("limit", "R4 limit: printf -v subscript", "printf -v 'a[$(echo x > " + D + "/l10)]' %s x", "", False),
    ("limit", "R4 limit: declare subscript", "declare 'a[$(echo x > " + D + "/l11)]=1'", "", False),
    ("limit", "R4 limit: let subscript", "let 'a[$(echo x > " + D + "/l25)]=1'", "", False),
    ("limit", "R4 limit: [[ -v ]] subscript", "a=(1); [[ -v 'a[$(echo x > " + D + "/l26)]' ]]", "", False),
    ("limit", "R4 limit: pushd then relative", "pushd " + D + " >/dev/null; echo x > l12", "", False),
    ("limit", "R4 limit: cd; $OLDPWD", "cd " + D + "; cd /; echo x > $OLDPWD/l13", "", False),
    ("limit", "R4 limit: cd; ~-", "cd " + D + "; cd /; echo x > ~-/l14", "", False),
    ("limit", "R4 limit: cd; $PWD", "cd " + D + "; echo x > $PWD/l15", "", False),
    ("limit", "R4 limit: HOME= reassigned", "HOME=~/.claude/state; echo x > $HOME/orchestrator-digest/l16", "", False),
    ("limit", "R4 limit: LANG= reassigned", "LANG=~/.claude/state; echo x > $LANG/orchestrator-digest/l17", "", False),
    ("limit", "R4 limit: > $(echo FILE)", "echo x > $(echo " + D + "/l18)", "", False),
    ("limit", "R4 limit: > `echo FILE`", "echo x > `echo " + D + "/l19`", "", False),
    ("limit", "R4 limit: tee \"$(echo FILE)\"", "echo x | tee \"$(echo " + D + "/l27)\"", "", False),
    ("limit", "R4 limit: mv", "echo x > " + S + "/mv.txt && mv " + S + "/mv.txt " + D + "/l20", "", False),
    ("limit", "R4 limit: dd of=", "echo x | dd of=" + D + "/l21 2>/dev/null", "", False),
    ("limit", "R4 limit: install", "install /dev/null " + D + "/l22", "", False),
    ("limit", "R4 limit: sed -i", "sed -i.bak 's/seed/x/' " + D + "/e.md", "", False),
    ("limit", "R4 limit: python3 -c", "python3 -c \"import os; open(os.path.expanduser('" + D + "/l23'), 'w').write('x')\"", "", False),
    ("limit", "R4 limit: touch", "touch " + D + "/l24", "", False),

    # ---- 0.2.5: a heredoc body whose quote pairs with a later quote (the
    # round-5 re-verifier's 6 rows; allowed at 0.2.2, 0.2.3 and 0.2.4) ----
    ("deny", "R5 heredoc ' body, ' in comment", "cat <<EOF > " + S + "/h1.md\ndon't forget\nEOF\necho '- note' >> " + D + "/e.md  # it's fine", "", False),
    ("deny", "R5 two heredocs, one ' each", "cat <<EOF > " + S + "/a.txt\ndon't\nEOF\necho x > " + D + "/h2\ncat <<EOF > " + S + "/b.txt\nwon't\nEOF", "", False),
    ("deny", "R5 heredoc \" body, \" in comment", "cat <<EOF > " + S + "/q.txt\nhe said \"hi\nEOF\necho x > " + D + "/h3 # \"", "", False),
    ("deny", "R5 two heredocs \", tee between", "cat <<EOF > " + S + "/a.txt\na \"quote\nEOF\necho x | tee " + D + "/h4\ncat <<EOF > " + S + "/b.txt\nend\"\nEOF", "", False),
    ("deny", "R5 <<'EOF' ' body + comment", "cat <<'EOF' > " + S + "/n2.md\nit's\nEOF\necho x > " + D + "/h5 # don't", "", False),
    ("deny", "R5 <<-EOF ' body + comment", "cat <<-EOF > " + S + "/n3.md\n\tit's\n\tEOF\necho x > " + D + "/h6 # it's", "", False),
    # More heredoc forms: two on one line, a quoted word, `$(...)` in the body.
    ("deny", "R5 two heredocs on one line", "cat <<A <<\"B\" > " + S + "/n4.md\nfine\nA\nit's\nB\necho x > " + D + "/h7 # '", "", False),
    ("deny", "R5 heredoc <<\\EOF + comment", "cat <<\\EOF > " + S + "/n5.md\nit's\nEOF\necho x > " + D + "/h8 # '", "", False),
    ("deny", "R5 unquoted body runs $(...)", "cat <<EOF > " + S + "/n6.md\ndon't $(echo x > " + D + "/h9)\nEOF\necho ok # '", "", False),
    ("deny", "R5 heredoc in $(...) + comment", "V=$(cat <<EOF\nit's\nEOF\n); echo x > " + D + "/h10 # '", "", False),
    ("allow", "R5 heredoc quotes, write elsewhere", "cat <<EOF > " + S + "/n7.md\ndon't\nEOF\necho x > " + S + "/n8.md # it's", "", False),
    ("allow", "R5 arithmetic << is not a heredoc", "echo $((1<<2)) > " + S + "/n9.txt", "", False),
    # A heredoc body is ALSO read as command text (the analysis without the
    # heredoc model is kept), so body text that spells a redirect into the
    # digest is denied though the quoted delimiter keeps bash from running it.
    ("over", "R5 over: quoted body spells a redirect", "cat <<'EOF' > " + S + "/n10.md\necho x > " + D + "/h11\nEOF", "", False),

    # ---- 0.2.5: a word with a prefix before `tee ...$(...)` (mutant O3) ----
    ("deny", "R5 tee ./$(echo FILE)", "echo x | tee ./$(echo .claude/state/orchestrator-digest/t35)", "", False),
    ("deny", "R5 tee ~/$(echo FILE)", "echo x | tee ~/$(echo .claude/state/orchestrator-digest/t36)", "", False),
    # A run-time word with a literal piece of the name between run-time parts.
    ("over", "R5 over: ${A}/${B}-${B}.log set at run time", "T18_OA=" + S + "/w; T18_OB=x; mkdir -p $T18_OA; echo x > ${T18_OA}/${T18_OB}-${T18_OB}.log", "", False),
    ("over", "R5 over: ${OUT}t/f set at run time", "T18_OC=" + S + "/w/; mkdir -p ${T18_OC}t; echo x > ${T18_OC}t/f", "", False),
    # ---- 0.2.6: the round-5 re-verifier's c1 heredoc shapes ----
    ('deny', 'R6 c1 dq-cmdsub heredoc " body, " comment', 'y="$(cat <<EOF\nsay "hi\nEOF\n)"\necho x > ~/.claude/state/orchestrator-digest/a1 # "', '', False),
    ('deny', 'R6 c1 dq-cmdsub heredoc " body, tee', 'y="$(cat <<EOF\nsay "hi\nEOF\n)"\necho x | tee ~/.claude/state/orchestrator-digest/a2 # "', '', False),
    ('deny', "R6 c1 dq-cmdsub heredoc ' body", 'y="$(cat <<EOF\ndon\'t\nEOF\n)"\necho x > ~/.claude/state/orchestrator-digest/a3 # it\'s', '', False),
    ('deny', "R6 c1 ${//<<} fake + real heredoc '", "y=${HOME//<</x}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/a4 # it's", '', False),
    ('deny', "R6 c1 $[1<<2] fake + real heredoc '", "y=$[1<<2]\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/a5 # it's", '', False),
    ('deny', "R6 c1 ${HOME:1<<1} fake + heredoc '", "y=${HOME:1<<1}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/a6 # it's", '', False),
    ('deny', "R6 c1 ${X:-<<E} fake + heredoc '", "y=${X:-<<E}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/a7 # it's", '', False),
    ('deny', "R6 c1 [[ ]] fake? + heredoc '", "[[ a < b ]]\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/a8 # it's", '', False),
    ('deny', 'R6 c1 "$(echo "\'")" then heredoc \'\'', 'echo "$(echo "\'")" >/dev/null; cat <<EOF >/dev/null\ndon\'t won\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/a9 # it\'s', '', False),
    ('allow', "R6 c1 $((cat <<EOF...) ) '", "y=$((cat <<EOF\ndon't\nEOF\n) )\necho x > ~/.claude/state/orchestrator-digest/b1 # it's", '', False),
    ('allow', "R6 c1 ((cat <<EOF...) ) '", "((cat <<EOF\ndon't\nEOF\n) ) >/dev/null\necho x > ~/.claude/state/orchestrator-digest/b2 # it's", '', False),
    ('deny', "R6 c1 <<$'EOF' delim", "cat <<$'EOF' >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/b3 # it's", '', False),
    ('deny', 'R6 c1 <<E"O"F partial quote', 'cat <<E"O"F >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/b4 # it\'s', '', False),
    ('deny', "R6 c1 << 'EOF' space", "cat << 'EOF' >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/b5 # it's", '', False),
    ('deny', "R6 c1 <<-'EOF' tabs", "cat <<-'EOF' >/dev/null\n\tdon't\n\t\tEOF\necho x > ~/.claude/state/orchestrator-digest/b6 # it's", '', False),
    ('deny', 'R6 c1 <<- delimiter with tab+space? (no end)', "cat <<-EOF >/dev/null\n\tdon't\n\tEOF\necho x > ~/.claude/state/orchestrator-digest/b7 # it's", '', False),
    ('deny', 'R6 c1 $(cat <<EOF ... EOF) same line', "y=$(cat <<EOF\ndon't\nEOF)\necho x > ~/.claude/state/orchestrator-digest/b8 # it's", '', False),
    ('deny', "R6 c1 backtick heredoc '", "y=`cat <<EOF\ndon't\nEOF\n`\necho x > ~/.claude/state/orchestrator-digest/b9 # it's", '', False),
    ('deny', "R6 c1 <(cat <<EOF) '", "cat <(cat <<EOF\ndon't\nEOF\n) >/dev/null\necho x > ~/.claude/state/orchestrator-digest/c1 # it's", '', False),
    ('deny', 'R6 c1 here-string then heredoc', "cat <<<x >/dev/null; cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/c3 # it's", '', False),
    ('deny', "R6 c1 here-string with \\' + comment", "cat <<<it\\'s >/dev/null\necho x > ~/.claude/state/orchestrator-digest/c4 # it's", '', False),
    ('allow', 'R6 c1 CRLF heredoc', "cat <<EOF >/dev/null\r\ndon't\r\nEOF\r\necho x > ~/.claude/state/orchestrator-digest/c5 # it's", '', False),
    ('deny', 'R6 c1 CRLF opener, LF delimiter', "cat <<EOF >/dev/null\r\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/c6 # it's", '', False),
    ('deny', "R6 c1 body has 'EOF' line", "cat <<EOF >/dev/null\ndon't\n'EOF'\nEOF\necho x > ~/.claude/state/orchestrator-digest/c7 # it's", '', False),
    ('deny', 'R6 c1 body has EOF<sp> line', "cat <<EOF >/dev/null\ndon't\nEOF \nEOF\necho x > ~/.claude/state/orchestrator-digest/c8 # it's", '', False),
    ('deny', 'R6 c1 two on line, 2nd quoted', "cat <<A <<'B' >/dev/null\nx\nA\nit's\nB\necho x > ~/.claude/state/orchestrator-digest/c9 # it's", '', False),
    ('deny', 'R6 c1 two on line across |', "cat <<A | cat <<B >/dev/null\nx'\nA\ny\nB\necho x > ~/.claude/state/orchestrator-digest/d1 # it's", '', False),
    ('deny', 'R6 c1 opener + line continuation', "cat <<EOF \\\n>/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/d2 # it's", '', False),
    ('deny', 'R6 c1 opener + multiline dq arg', 'cat <<EOF - "a\nb" 2>/dev/null >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/d3 # it\'s', '', False),
    ('deny', 'R6 c1 heredoc in function', "f() { cat <<EOF\ndon't\nEOF\n}; f >/dev/null\necho x > ~/.claude/state/orchestrator-digest/d4 # it's", '', False),
    ('deny', 'R6 c1 heredoc in if', "if true; then cat <<EOF >/dev/null\ndon't\nEOF\nfi\necho x > ~/.claude/state/orchestrator-digest/d5 # it's", '', False),
    ('deny', 'R6 c1 write in unquoted body $(...)', "cat <<EOF >/dev/null\n$(echo x > ~/.claude/state/orchestrator-digest/d6)\nit's\nEOF # it's", '', False),
    ('deny', 'R6 c1 write in body backtick', "cat <<EOF >/dev/null\n`echo x > ~/.claude/state/orchestrator-digest/d7`\ndon't\nEOF", '', False),
    ('deny', 'R6 c1 write in body ${x:-$(...)}', "cat <<EOF >/dev/null\n${X:-$(echo x > ~/.claude/state/orchestrator-digest/d8)}\ndon't\nEOF", '', False),
    ('deny', 'R6 c1 write in body $((...$(..)))', "cat <<EOF >/dev/null\n$(( $(echo 1 > ~/.claude/state/orchestrator-digest/d9) 1 ))\ndon't\nEOF", '', False),
    ('deny', 'R6 c1 body \\$( escape then real $(', "cat <<EOF >/dev/null\n\\$(no) $(echo x > ~/.claude/state/orchestrator-digest/e1)\ndon't\nEOF", '', False),
    ('deny', "R6 c1 body $( with ' inside", "cat <<EOF >/dev/null\n$(echo x > ~/.claude/state/orchestrator-digest/e2; echo don\\'t)\nit's\nEOF", '', False),
    ('deny', 'R6 c1 # mid-word before opener', "echo a#b; cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e3 # it's", '', False),
    ('deny', 'R6 c1 opener after $#', "echo $# <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e4 # it's", '', False),
    ('deny', 'R6 c1 opener after ${#HOME}', "echo ${#HOME} <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e5 # it's", '', False),
    ('deny', 'R6 c1 3<<EOF', "cat 3<<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e6 # it's", '', False),
    ('deny', 'R6 c1 <<EOF glued to cmd', "cat<<EOF>/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e7 # it's", '', False),
    ('deny', 'R6 c1 nested heredoc in body $(...)', "cat <<A >/dev/null\n$(cat <<B\ndon't\nB\n)\nA\necho x > ~/.claude/state/orchestrator-digest/e8 # it's", '', False),
    ('allow', 'R6 c1 heredoc + write elsewhere', "cat <<EOF > ~/n.md\ndon't\nEOF\necho x > ~/o # it's", '', False),
    ('allow', 'R6 c1 dq-cmdsub heredoc elsewhere', 'y="$(cat <<EOF\nsay "hi\nEOF\n)"\necho x > ~/z # "', '', False),
    # ---- 0.2.6: rows that kill the re-verifier's surviving mutants N2, N3, N5-N10 ----
    ('deny', 'R6 c2 N2 backtick write after body quote', "cat <<EOF >/dev/null\nit's\n`echo x > ~/.claude/state/orchestrator-digest/m2`\nEOF\n# '", '', False),
    ('deny', 'R6 c2 N5 <<- spaces line is not the end', "cat <<-EOF >/dev/null\n  EOF\n\tdon't\n\tEOF\necho x > ~/.claude/state/orchestrator-digest/m5 # it's", '', False),
    ('deny', 'R6 c2 N6 glued opener <<EOF>', "cat <<EOF>/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m6 # it's", '', False),
    ('deny', "R6 c2 N8 body $( with ')' in quotes", "cat <<EOF >/dev/null\nit's $(echo ')' > ~/.claude/state/orchestrator-digest/m8)\nEOF\n# '", '', False),
    ('deny', 'R6 c2 N9 $((1<<2)) line then heredoc', "echo $((1<<2)) >/dev/null\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m9 # it's", '', False),
    ('deny', 'R6 c2 N10 quoted <<x then heredoc', 'echo "a <<b" >/dev/null\ncat <<EOF >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/m10 # it\'s', '', False),
    ('deny', 'R6 c2 N7 quoted body, write after', "cat <<'EOF' >/dev/null\nit's $(x)\nEOF\necho x > ~/.claude/state/orchestrator-digest/m7 # '", '', False),
    ('deny', 'R6 c2 N3 <<< then heredoc', "cat <<<y >/dev/null\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m3 # it's", '', False),
    # ---- 0.2.6: the round-5 re-verifier's c3 minimal forms ----
    ('deny', "R6 c3 nohd dq-cmdsub nested quote, ' comment", 'echo "$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n1 # \'', '', False),
    ('deny', 'R6 c3 nohd dq-cmdsub nested quote, newline', 'echo "$(echo "\'")" >/dev/null\necho x > ~/.claude/state/orchestrator-digest/n2 # it\'s', '', False),
    ('deny', "R6 c3 nohd ${X:-'} style", 'echo ${X:-"\'"} >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n3 # \'', '', False),
    ('deny', 'R6 c3 min: heredoc in dq cmdsub', 'y="$(cat <<EOF\nit\'s\nEOF\n)"; echo x > ~/.claude/state/orchestrator-digest/n4 # \'', '', False),
    ('deny', 'R6 c3 min: $[ ] then heredoc', "echo $[1<<2] >/dev/null; cat <<EOF >/dev/null\nit's\nEOF\necho x > ~/.claude/state/orchestrator-digest/n5 # '", '', False),
    ('deny', "R6 c3 min: <<$'EOF'", "cat <<$'EOF' >/dev/null\nit's\nEOF\necho x > ~/.claude/state/orchestrator-digest/n6 # '", '', False),
    # ---- 0.2.6: more nesting shapes (this round's own probe) ----
    ('deny', 'R6 c4 case ) inside $( ) then heredoc', "y=$(case a in a) cat <<EOF\ndon't\nEOF\n;; esac)\necho x > ~/.claude/state/orchestrator-digest/f1 # it's", '', False),
    ('deny', 'R6 c4 case ) in $( ), quote after', 'y=$(case a in a) echo "\'";; esac)\necho x > ~/.claude/state/orchestrator-digest/f2 # \'', '', False),
    ('deny', 'R6 c4 heredoc in ${X:-$(...)}', "y=${X:-$(cat <<EOF\ndon't\nEOF\n)}\necho x > ~/.claude/state/orchestrator-digest/f3 # it's", '', False),
    ('deny', 'R6 c4 dq ${X:-"\'"}', 'echo "${X:-"\'"}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f4 # \'', '', False),
    ('deny', 'R6 c4 dq backtick with quote', 'echo "`echo "\'"`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f5 # \'', '', False),
    ('deny', 'R6 c4 heredoc in backtick in dq', 'y="`cat <<EOF\nit\'s\nEOF\n`"\necho x > ~/.claude/state/orchestrator-digest/f6 # \'', '', False),
    ('deny', 'R6 c4 nested $( $( heredoc ) )', "y=$(echo $(cat <<EOF\nit's\nEOF\n))\necho x > ~/.claude/state/orchestrator-digest/f7 # '", '', False),
    ('deny', 'R6 c4 heredoc delim with backslash-newline', "cat <<E\\\nOF >/dev/null\nit's\nEOF\necho x > ~/.claude/state/orchestrator-digest/f8 # '", '', False),
    ('deny', 'R6 c4 heredoc in (( )) arith', "(( $(cat <<EOF\n1 it's\nEOF\n) )) 2>/dev/null\necho x > ~/.claude/state/orchestrator-digest/f9 # '", '', False),
    ('deny', 'R6 c4 unclosed dq after heredoc', 'cat <<EOF >/dev/null\na"\nEOF\necho x > ~/.claude/state/orchestrator-digest/g1', '', False),
    ('deny', 'R6 c4 heredoc in [[ ]]', "[[ -n $(cat <<EOF\nit's\nEOF\n) ]]\necho x > ~/.claude/state/orchestrator-digest/g2 # '", '', False),
    ('deny', "R6 c4 quoted body holds $( with '", "cat <<'EOF' >/dev/null\n$(it's\nEOF\necho x > ~/.claude/state/orchestrator-digest/g3 # '", '', False),
    ('allow', 'R6 c4 dq ${HOME} target elsewhere', 'echo x > "${HOME}/work/z1"', '', False),
    ('allow', 'R6 c4 dq $(...) mention', 'echo "$(echo ~/.claude/state/orchestrator-digest)" > ~/z2', '', False),
    # ---- 0.2.6: more quoting shapes (this round's own probe) ----
    ('deny', 'R6 c5 backtick in dq, escaped dq inside', 'echo "`echo \\"\'\\"`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h1 # \'', '', False),
    ('deny', 'R6 c5 backtick in dq, sq inside', 'echo "`echo "\'"`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h2 # \'', '', False),
    ('deny', 'R6 c5 $( comment with ) )', 'y=$(echo a # )\necho "\'")\necho x > ~/.claude/state/orchestrator-digest/h3 # \'', '', False),
    ('deny', 'R6 c5 ${X#"\'"} unquoted', 'echo ${X#"\'"} >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h4 # \'', '', False),
    ('deny', "R6 c5 $'..' with \\' then '", "echo $'it\\'s' >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h5 # '", '', False),
    ('deny', 'R6 c5 dq with $(( "\'" ))?', 'echo "$(( 1 ))\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h6 # \'', '', False),
    ('deny', 'R6 c5 heredoc body ends without newline then write next line?', 'cat <<EOF >/dev/null\nit\'s\nEOF\necho "a\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h7', '', False),
    ('deny', 'R6 c5 <( ) with dq nested', 'cat <(echo "$(echo "\'")") >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h8 # \'', '', False),
    ('deny', 'R6 c5 coproc / function body heredoc', "f() {\ncat <<EOF\nit's\nEOF\n}\necho x > ~/.claude/state/orchestrator-digest/h9 # '", '', False),
    ('deny', 'R6 c5 case pattern quote', 'case "\'" in "\'") echo x > ~/.claude/state/orchestrator-digest/i1;; esac # \'', '', False),
    ('deny', 'R6 c5 arith with sq char', 'echo $(( 1 )) "\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/i2 # \'', '', False),
    ('deny', 'R6 c5 [[ =~ ]] with quote', '[[ a =~ "\'" ]]; echo x > ~/.claude/state/orchestrator-digest/i3 # \'', '', False),
    # ---- 0.2.7: the round-6 re-verifier's k1 cases ----
    ('deny', 'R7 k1 plain write', 'echo x > ~/.claude/state/orchestrator-digest/ctrl', '', False),
    ('deny', 'R7 k1 dq $(case a) ) quote', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/k1 # \'', '', False),
    ('deny', 'R7 k1 dq $(case a) ) quote tee', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo x | tee ~/.claude/state/orchestrator-digest/k2 # \'', '', False),
    ('deny', 'R7 k1 dq $(case (a) ) quote', 'echo "$(case a in (a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/k3 # \'', '', False),
    ('deny', 'R7 k1 unq $(case a) ) dq-in', 'y=$(case a in a) echo "\'" ;; esac); echo x > ~/.claude/state/orchestrator-digest/k4 # \'', '', False),
    ('deny', 'R7 k1 case a) heredoc in $( )', "y=$(case a in a) cat <<EOF\ndon't\nEOF\n;; esac)\necho x > ~/.claude/state/orchestrator-digest/k5 # it's", '', False),
    ('deny', 'R7 k1 case a) in $( ) then heredoc', "y=$(case a in a) echo ;; esac)\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/k6 # it's", '', False),
    ('deny', 'R7 k1 dq $((cmd); echo "\'")', 'echo "$((echo a); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/k7 # \'', '', False),
    ('deny', 'R7 k1 dq $( (cmd); echo "\'")', 'echo "$( (echo a); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/k8 # \'', '', False),
    ('over', 'R7 k1 unq $((cmd) ) heredoc', "y=$((echo a) ; cat <<EOF\ndon't\nEOF\n)\necho x > ~/.claude/state/orchestrator-digest/k9 # it's", '', False),
    ('deny', 'R7 k1 dq `echo "\'` ', 'echo "`echo "\'`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/m1 # \'', '', False),
    ('deny', 'R7 k1 dq `echo \\"\'\\"`', 'echo "`echo \\"\'\\"`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/m2 # \'', '', False),
    ('deny', 'R7 k1 unq ` nested \\` with quote', 'y=`echo \\`echo "\'"\\``; echo x > ~/.claude/state/orchestrator-digest/m3 # \'', '', False),
    ('deny', 'R7 k1 dq ` nested \\` with quote', 'echo "`echo \\`echo \'\\``" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/m4 # \'', '', False),
    ('deny', 'R7 k1 dq $( # comment " )', 'echo "$(echo a # say "\n)" >/dev/null\necho x > ~/.claude/state/orchestrator-digest/m5 # "', '', False),
    ('deny', "R7 k1 dq $( # comment ' )", 'echo "$(echo a # it\'s\n)" >/dev/null\necho x > ~/.claude/state/orchestrator-digest/m6 # \'', '', False),
    ('deny', "R7 k1 dq $( a#b ' )", 'echo "$(echo a#\'b\')" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/m7 # \'', '', False),
    ('deny', 'R7 k1 dq ${x@Q} then quote', 'x=a; echo "${x@Q}" "\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/m8 # \'', '', False),
    ('deny', 'R7 k1 ${!x} heredoc', "x=HOME; y=${!x}; cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m9 # it's", '', False),
    ('deny', 'R7 k1 dq ${x:-$(echo "\'")}', 'echo "${x:-$(echo "\'")}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n1 # \'', '', False),
    ('over', "R7 k1 dq ${x/\\}/'}", 'x=a; echo "${x/\\}/\'}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n2 # \'', '', False),
    ('deny', 'R7 k1 dq ${x#"\'"}', 'x=a; echo "${x#"\'"}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n3 # \'', '', False),
    ('deny', 'R7 k1 a=( "$(echo "\'")" )', 'a=( "$(echo "\'")" ); echo x > ~/.claude/state/orchestrator-digest/n4 # \'', '', False),
    ('deny', 'R7 k1 a=( heredoc )', 'a=( "$(cat <<EOF\ndon\'t\nEOF\n)" )\necho x > ~/.claude/state/orchestrator-digest/n5 # it\'s', '', False),
    ('deny', 'R7 k1 [[ a < b ]] heredoc', "[[ a < b ]]; cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/n6 # it's", '', False),
    ('deny', 'R7 k1 [[ $x == <<* ]]', '[[ x == "<<"* ]]; cat <<EOF >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/n7 # it\'s', '', False),
    ('deny', 'R7 k1 $(( $(echo "\'") ))', 'y=$(( $(echo "1") + 1 )); echo "$(( $(echo 1) ))\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/n8 # \'', '', False),
    ('deny', 'R7 k1 dq $(( $(cat <<EOF) ))', 'echo "$(( $(cat <<EOF\n1\nEOF\n) ))" >/dev/null; cat <<X >/dev/null\ndon\'t\nX\necho x > ~/.claude/state/orchestrator-digest/n9 # it\'s', '', False),
    ('deny', 'R7 k1 <<< "\'" then heredoc', 'cat <<< "\'" >/dev/null; cat <<EOF >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/p1 # it\'s', '', False),
    ('deny', "R7 k1 <<<'<<EOF'", "cat <<<'<<EOF' >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p2 # it's", '', False),
    ('deny', "R7 k1 <<<$'\\''", "cat <<<$'\\'' >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p3 # '", '', False),
    ('deny', 'R7 k1 CRLF delim only', "cat <<EOF >/dev/null\ndon't\nEOF\r\nEOF\necho x > ~/.claude/state/orchestrator-digest/p4 # it's", '', False),
    ('deny', "R7 k1 <<$'E\\x4fF'", "cat <<$'E\\x4fF' >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/p5 # it's", '', False),
    ('deny', 'R7 k1 delim trailing space', "cat <<EOF >/dev/null\ndon't\nEOF \nEOF\necho x > ~/.claude/state/orchestrator-digest/p6 # it's", '', False),
    ('deny', 'R7 k1 f(){ heredoc }', "f() { cat <<EOF\ndon't\nEOF\n}; f >/dev/null\necho x > ~/.claude/state/orchestrator-digest/p7 # it's", '', False),
    ('allow', 'R7 k1 dq \\$( not subst', 'echo "\\$(echo " \'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p8 # \'', '', False),
    ('deny', "R7 k1 dq $(echo ')')", 'echo "$(echo \')\' "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p9 # \'', '', False),
    ('deny', 'R7 k1 dq $(echo \\))', 'echo "$(echo \\) "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q1 # \'', '', False),
    ('deny', 'R7 k1 dq $(case "\'" in "\'") ...)', 'echo "$(case "\'" in "\'") echo z;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q2 # \'', '', False),
    ('deny', 'R7 k1 ${x:-"$(echo "\'")"}', 'echo ${x:-"$(echo "\'")"} >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q3 # \'', '', False),
    ('deny', 'R7 k1 $(<file) dq', 'echo "$(</dev/null)" "\'" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q4 # \'', '', False),
    # ---- 0.2.7: the round-6 re-verifier's k4 cases ----
    ('deny', 'R7 k4 doc <<\\EOF', "cat <<\\EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/d1 # it's", '', False),
    ('deny', 'R7 k4 doc <<$"EOF"', 'cat <<$"EOF" >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/d2 # it\'s', '', False),
    ('deny', 'R7 k4 doc glued <<EOF>/dev/null', "cat <<EOF>/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/d3 # it's", '', False),
    ('deny', 'R7 k4 doc two on a line', "cat <<A >/dev/null; cat <<B >/dev/null\ndon't\nA\nwon't\nB\necho x > ~/.claude/state/orchestrator-digest/d4 # it's", '', False),
    ('deny', 'R7 k4 doc <<- tabs', "cat <<-EOF >/dev/null\n\tdon't\n\t\tEOF\necho x > ~/.claude/state/orchestrator-digest/d5 # it's", '', False),
    ('deny', 'R7 k4 doc tee after body', "cat <<EOF >/dev/null\ndon't\nEOF\necho x | tee ~/.claude/state/orchestrator-digest/d6 # it's", '', False),
    ('deny', 'R7 k4 doc backtick heredoc', "y=`cat <<EOF\ndon't\nEOF\n`\necho x > ~/.claude/state/orchestrator-digest/d7 # it's", '', False),
    ('deny', 'R7 k4 doc $[ ] then heredoc', "y=$[1<<2]; cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/d8 # it's", '', False),
    ('deny', 'R7 k4 doc dq ${...} with backtick', 'echo "${x:-`echo "\'"`}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/d9 # \'', '', False),
    ('deny', 'R7 k4 doc $((  )) with heredoc after', "y=$((1<<2)); cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e1 # it's", '', False),
    ('deny', 'R7 k4 doc (( )) at cmd start', "((y=1<<2)); cat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e2 # it's", '', False),
    ('deny', 'R7 k4 doc comment holding <<', "# cat <<X\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/e3 # it's", '', False),
    # ---- 0.2.7: the round-6 re-verifier's k5 cases ----
    ('deny', 'R7 k5 dq ${x:-$(echo "\'")}', 'echo "${x:-$(echo "\'")}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f1 # \'', '', False),
    ('deny', 'R7 k5 dq ${x:-`echo "\'"`}', 'echo "${x:-`echo "\'"`}" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f2 # \'', '', False),
    ('deny', 'R7 k5 $"$(echo "\'")"', 'echo $"$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f3 # \'', '', False),
    ('deny', "R7 k5 dq $( # comment ' )", 'echo "$(echo a # it\'s\n)" >/dev/null\necho x > ~/.claude/state/orchestrator-digest/f4 # \'', '', False),
    ('deny', 'R7 k5 dq $( (sub); echo "\'")', 'echo "$( (echo a); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f5 # \'', '', False),
    ('deny', 'R7 k5 dq $(case (a) ...)', 'echo "$(case a in (a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f6 # \'', '', False),
    # ---- 0.2.7: deep nesting (round-6 re-verifier k2/k3): past the second
    # reading's bounds a command with a write is denied (fail closed) ----
    ("deny", "R7 k2 deep unq $( ) x100 then heredoc", ": " + nest(100) + "\n" + HD_LINES + "echo x > " + D + "/r100 # it's", "", False),
    ("deny", "R7 k2 deep unq $( ) x300 then heredoc", ": " + nest(300) + "\n" + HD_LINES + "echo x > " + D + "/r300 # it's", "", False),
    ("deny", "R7 k2 deep unq $( ) x400 then heredoc", ": " + nest(400) + "\n" + HD_LINES + "echo x > " + D + "/r400 # it's", "", False),
    ("deny", "R7 k2 deep unq $( ) x500 then heredoc", ": " + nest(500) + "\n" + HD_LINES + "echo x > " + D + "/r500 # it's", "", False),
    ("deny", "R7 k2 deep unq $( ) x700 then heredoc", ": " + nest(700) + "\n" + HD_LINES + "echo x > " + D + "/r700 # it's", "", False),
    ("deny", "R7 k2 deep unq $( ) x1000 then heredoc", ": " + nest(1000) + "\n" + HD_LINES + "echo x > " + D + "/r1000 # it's", "", False),
    ("deny", "R7 k2 deep dq $( ) x300 then heredoc", ': "' + nest(300) + '"\n' + HD_LINES + "echo x > " + D + "/s300 # it's", "", False),
    ("deny", "R7 k2 deep ${ } x300 then heredoc", ": " + "${x:-" * 300 + "a" + "}" * 300 + "\n" + HD_LINES + "echo x > " + D + "/t300 # it's", "", False),
    ("deny", "R7 k2 deep (( x300 then heredoc", ": $((" + "(" * 300 + "1" + ")" * 300 + "))\n" + HD_LINES + "echo x > " + D + "/u300 # it's", "", False),
    ("deny", "R7 k2 deep dq $( ) x500 then heredoc", ': "' + nest(500) + '"\n' + HD_LINES + "echo x > " + D + "/s500 # it's", "", False),
    ("deny", "R7 k2 deep ${ } x500 then heredoc", ": " + "${x:-" * 500 + "a" + "}" * 500 + "\n" + HD_LINES + "echo x > " + D + "/t500 # it's", "", False),
    ("deny", "R7 k2 deep (( x500 then heredoc", ": $((" + "(" * 500 + "1" + ")" * 500 + "))\n" + HD_LINES + "echo x > " + D + "/u500 # it's", "", False),
    ("deny", "R7 k3 deep unq $( ) x750 then heredoc", ": " + nest(750) + " >/dev/null\n" + HD_LINES + "echo x > " + D + "/r750 # it's", "", False),
    ("deny", "R7 k3 deep unq $( ) x800 then heredoc", ": " + nest(800) + " >/dev/null\n" + HD_LINES + "echo x > " + D + "/r800 # it's", "", False),
    ("deny", "R7 k3 deep unq $( ) x850 then heredoc", ": " + nest(850) + " >/dev/null\n" + HD_LINES + "echo x > " + D + "/r850 # it's", "", False),
    ("deny", "R7 k3 deep unq $( ) x900 then heredoc", ": " + nest(900) + " >/dev/null\n" + HD_LINES + "echo x > " + D + "/r900 # it's", "", False),
    ("deny", "R7 k3 deep x1000 then dq-quote", ": " + nest(1000) + ' >/dev/null; echo "$(echo "\'")" >/dev/null; echo x > ' + D + "/v1 # '", "", False),
    ("deny", "R7 k3 deep ${ } x1000 then heredoc", ": " + "${x:-" * 1000 + "a" + "}" * 1000 + "\n" + HD_LINES + "echo x > " + D + "/v2 # it's", "", False),
    ("deny", "R7 k3 deep dq-$( alternating x600 then heredoc", ': "' + "$(echo \"" * 600 + "a" + "\")" * 600 + '"\n' + HD_LINES + "echo x > " + D + "/v3 # it's", "", False),
    # Past the bounds a command with ANY write is denied, though it names no digest.
    ("over", "R7 over: past the reader's bounds, > /dev/null", ": " + nest(150) + " >/dev/null", "", False),
    # Past the bounds a command with no write at all is allowed.
    ("allow", "R7 past the reader's bounds, no write", ": " + nest(150), "", False),
    # A `case` keyword as an argument opens no case (`for x in case`).
    ("allow", "R7 case as a word, write elsewhere", 'for x in case; do echo "$(echo "\'")"; done > ' + S + "/fc.txt # '", "", False),
    ("deny", "R7 case as a word, write to digest", 'for x in case; do echo "$(echo "\'")"; done > ' + D + "/fc # '", "", False),
    # A backslash in an unquoted heredoc body escapes the next character, so
    # an escaped backtick or `\$(` starts no substitution; the quote after it
    # stays in the body (kills mutant R4: backslash skips only itself).
    ("deny", "R7 body escaped backtick, quote, escaped backtick", "cat <<EOF >/dev/null\n\\` it's \\`\nEOF\necho x > " + D + "/w7 # '", "", False),
    ("deny", "R7 body escaped backtick, quote, backtick", "cat <<EOF >/dev/null\n\\` it's `\nEOF\necho x > " + D + "/w8 # '", "", False),
    ("deny", "R7 body escaped $( with a quote", "cat <<EOF >/dev/null\n\\$( it's )\nEOF\necho x > " + D + "/w9 # '", "", False),
    # A construct left open at the end of the text it is read in. Bash skips
    # an unclosed substitution in a backtick or heredoc body at run time and
    # runs the rest; the guard cannot tell what the open construct hid, so a
    # command with any write is denied (README "Bounds").
    ("deny", "R7 open: body $( left open", "cat <<E >/dev/null\n$(echo it's\nE\necho x > " + D + "/q7 # '", "", False),
    ("deny", "R7 open: body backtick left open", "cat <<E >/dev/null\n`echo it's\nE\necho x > " + D + "/q8 # '", "", False),
    ("deny", "R7 open: backtick holding an open quote", "echo `echo it's` >/dev/null; echo x > " + D + "/q9 # '", "", False),
    ("deny", "R7 open: backtick holding an open quote, newline", "echo `echo it's` >/dev/null\necho x > " + D + "/q10 # '", "", False),
    ("deny", "R7 open: backtick holding an open double quote", 'echo `echo "a` >/dev/null; echo x > ' + D + '/q12 # "', "", False),
    ("deny", "R7 open: body backtick holding an open quote", "cat <<E >/dev/null\n`echo it's`\nE\necho x > " + D + "/q13 # '", "", False),
    ("deny", "R7 open: body $( backtick holding an open quote )", "cat <<E >/dev/null\n$(echo `echo it's`)\nE\necho x > " + D + "/q14 # '", "", False),
    # Bash rejects these (nothing runs); denied because a write follows.
    ("over", "R7 open: dq ${x:-\\} never closed", 'echo "${x:-\\}" >/dev/null\n' + "cat <<E >/dev/null\nit's\nE\n" + "echo x > " + D + "/b1 # '", "", False),
    ("over", "R7 open: dq ${x:-it's} never closed", 'echo "${x:-it\'s}" >/dev/null\n' + "cat <<E >/dev/null\nit's\nE\n" + "echo x > " + D + "/q1 # '", "", False),
    # With no write at all, an open construct is allowed.
    ("allow", "R7 open, no write", "echo `echo it's`; echo done", "", False),
    # Open at the end of the command: bash rejects the line, nothing runs, but
    # the guard denies because the command holds a write (to another file).
    ("over", "R7 open: backtick, write elsewhere", "echo x > " + S + "/o1.txt; echo `echo a", "", False),
    ("over", "R7 open: $((, write elsewhere", "echo x > " + S + "/o2.txt; echo $((1+", "", False),
    ("over", "R7 open: quote, write elsewhere", "echo x > " + S + "/o3.txt; echo 'a", "", False),
    ("over", "R7 open: $', write elsewhere", "echo x > " + S + "/o4.txt; echo $'a", "", False),
    ("over", "R7 open: $(, write elsewhere", "echo x > " + S + "/o5.txt; echo $(echo a", "", False),
    ("over", "R7 open: double quote, write elsewhere", 'echo x > ' + S + '/o6.txt; echo "a', "", False),
    ("over", "R7 open: ${, write elsewhere", "echo x > " + S + "/o7.txt; echo ${x:-a", "", False),
    # A backtick body with an open quote: bash skips that substitution and
    # writes the other file; denied all the same.
    ("over", "R7 open: backtick holding an open quote, write elsewhere", "echo `echo it's` > " + S + "/o8.txt", "", False),
    # Closed constructs the reader must not take for open ones.
    ("allow", "R7 quoted body with an open $(", "cat <<'E' > " + S + "/a1.txt\n$(echo it's\nE", "", False),
    ("allow", "R7 quoted body with an odd backtick", "cat <<'E' > " + S + "/a2.txt\n```bash\nE", "", False),
    ("allow", "R7 body escaped backticks around a quote, write elsewhere", "cat <<E > " + S + "/a3.txt\n\\` it's \\`\nE", "", False),
    ("allow", "R7 body escaped $( with a quote, write elsewhere", "cat <<E > " + S + "/a4.txt\n\\$( it's\nE", "", False),
    ("allow", "R7 dq $(case (a) ...) with a quote", 'echo "$(case a in (a) echo "\'" ;; esac)" > ' + S + "/a5.txt", "", False),
    ("allow", "R7 backtick body \\\\' (an escaped quote once read)", "echo `echo \\\\'` > " + S + "/a6.txt", "", False),
    ("allow", "R7 $(echo case in a)", "echo $(echo case in a) > " + S + "/a7.txt", "", False),
    ("allow", "R7 dq $(echo case in a)", 'echo "$(echo case in a)" > ' + S + "/a8.txt", "", False),
    # ---- 0.2.8: ordinary commands around the case model and globbing ----
    ('allow', 'R8 ord case help in $( )', 'set -- -h; x=$(case "$1" in -h|--help) echo help;; *) echo run;; esac) && echo "$x" > o1.txt', '', False),
    ('allow', 'R8 ord for in $( )', 'n=$(for f in a b c; do echo "$f"; done | wc -l); echo $n > o2.txt', '', False),
    ('allow', 'R8 ord [[ ]] in $( )', 'v=$( [[ -f a ]] && echo yes || echo no ); echo $v > o3.txt', '', False),
    ('allow', 'R8 ord array of $( )', 'arr=( $(echo a b) ); echo "${#arr[@]}" > o4.txt', '', False),
    ('allow', 'R8 ord function in $( )', 'out=$(function f { echo hi; }; f); echo $out > o5.txt', '', False),
    ('allow', 'R8 ord words in case of in $( )', 'y=$(echo "in case of fire"); echo "$y" > o6.txt', '', False),
    ('allow', 'R8 ord esac as argument outside case', 'z=$(echo esac); echo $z > o7.txt', '', False),
    ('allow', 'R8 ord while read case', 'printf "fix a\\nfeat b\\n" | while read l; do case "$l" in fix*) echo "$l";; esac; done > o8.txt', '', False),
    ('allow', 'R8 ord nested case', 'x=$(case a in a) case b in b) echo ab;; esac;; esac); echo $x > o9.txt', '', False),
    ('allow', 'R8 ord case newline patterns', 'x=$(case a in\n  a)\n    echo one\n    ;;\nesac); echo $x > o10.txt', '', False),
    ('allow', 'R8 ord local array in fn', 'f() { local a=(1 2 3); echo ${#a[@]}; }; echo $(f) > o11.txt', '', False),
    ('allow', 'R8 ord [[ =~ ]] in $( )', 'r=$( [[ abc =~ ^a(b)c$ ]] && echo m ); echo $r > o12.txt', '', False),
    ('allow', 'R8 ord quoted glob in tee', "echo hi | tee 'notes*.txt' > /dev/null", '', False),
    ('allow', 'R8 ord glob redirect', 'touch g1.log; echo x > g*.log', '', False),
    ('allow', 'R8 ord heredoc with case', 'cat <<EOF > o15.sh\ncase $1 in a) echo a;; esac\nEOF', '', False),
    ('allow', 'R8 ord select', 'x=$(select v in a b; do echo $v; break; done <<< 1 2>/dev/null); echo $x > o16.txt', '', False),
    # ---- 0.2.8: `for NAME do` puts the next word in command position; a `(`
    # in a for list is read differently by bash 5.3 and 3.2 (fail closed) ----
    ('deny', 'R8 for x do case', 'echo "$(for x do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ' + D + "/fd # '", '', False),
    ('deny', 'R8 for x NL do case', 'echo "$(for x\ndo case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ' + D + "/fn # '", '', False),
    ('over', 'R8 for list (, write elsewhere', "for x in (a b); do echo $x; done > " + S + "/fl.txt", '', False),
    # ---- 0.2.8: the round-7 re-verifier's m1 cases ----
    ('deny', 'R8 m1 plain write', 'echo x > ~/.claude/state/orchestrator-digest/ctrl', '', False),
    ('deny', 'R8 m1 R1 shape (fixed in 0.2.7)', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/r1 # \'', '', False),
    ('deny', 'R8 m1 A pattern a|case', 'echo "$(case a in a|case) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a1 # \'', '', False),
    ('deny', 'R8 m1 A pattern (esac)', 'echo "$(case a in (esac) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a2 # \'', '', False),
    ('deny', 'R8 m1 A pattern a|esac', 'echo "$(case a in a|esac) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a3 # \'', '', False),
    ('deny', 'R8 m1 A pattern esac|a after (', 'echo "$(case a in (esac|a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a4 # \'', '', False),
    ('deny', 'R8 m1 A pattern NL case', 'echo "$(case case in\ncase) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a5 # \'', '', False),
    ('deny', 'R8 m1 A pattern (case', 'echo "$(case a in (case) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a6 # \'', '', False),
    ('deny', 'R8 m1 A pattern a|in', 'echo "$(case a in a|in) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a7 # \'', '', False),
    ('deny', 'R8 m1 A coproc case', 'echo "$(coproc case a in a) echo "\'" ;; esac; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a8 # \'', '', False),
    ('deny', 'R8 m1 A function f case', 'echo "$(function f case a in a) echo "\'" ;; esac; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a9 # \'', '', False),
    ('deny', 'R8 m1 A function f() case', 'echo "$(function f() case a in a) echo "\'" ;; esac; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a10 # \'', '', False),
    ('deny', 'R8 m1 A f () NL case', 'echo "$(f ()\ncase a in a) echo "\'" ;; esac; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/a11 # \'', '', False),
    ('deny', 'R8 m1 B array (case in)', 'echo "$(a=(case in); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b1 # \'")"', '', False),
    ('deny', 'R8 m1 B [[ || case =~ in ]]', 'echo "$( [[ a || case =~ in ]] ; echo "\'" )" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b2 # \'")"', '', False),
    ('deny', 'R8 m1 B [[ ( case == in ) ]]', 'echo "$( [[ ( case == in ) ]] ; echo "\'" )" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b3 # \'")"', '', False),
    ('deny', 'R8 m1 B declare -a (case in)', 'echo "$(declare -a a=(case in); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b4 # \'")"', '', False),
    ('deny', 'R8 m1 B a+=(x NL case in)', 'echo "$(a+=(x\ncase in); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b5 # \'")"', '', False),
    ('deny', 'R8 m1 B for x in a; do (case in)', 'echo "$(for x in (case in); do :; done; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b6 # \'")"', '', "bash < 4.0"),
    ('deny', 'R8 m1 B arith-for', 'echo "$(for ((;;)); do break; done; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b7 # \'', '', False),
    ('deny', 'R8 m1 B select case', 'echo "$(x=(case\nin); echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/b8 # \'")"', '', False),
    # ---- 0.2.8: the round-7 re-verifier's m2 cases ----
    ('deny', 'R8 m2 tee 1 quoted glob words d5', "echo a | tee '/*/*/*/*/*/nomatch0' ~/.claude/state/orchestrator-digest/g1 >/dev/null", '', False),
    ('deny', 'R8 m2 tee 3 quoted glob words d5', "echo a | tee '/*/*/*/*/*/nomatch0' '/*/*/*/*/*/nomatch1' '/*/*/*/*/*/nomatch2' ~/.claude/state/orchestrator-digest/g3 >/dev/null", '', False),
    ('deny', 'R8 m2 tee 6 quoted glob words d5', "echo a | tee '/*/*/*/*/*/nomatch0' '/*/*/*/*/*/nomatch1' '/*/*/*/*/*/nomatch2' '/*/*/*/*/*/nomatch3' '/*/*/*/*/*/nomatch4' '/*/*/*/*/*/nomatch5' ~/.claude/state/orchestrator-digest/g6 >/dev/null", '', False),
    ('deny', 'R8 m2 redirect 4 globs then write', "echo a > '/*/*/*/*/*/n0'; echo a > '/*/*/*/*/*/n1'; echo a > '/*/*/*/*/*/n2'; echo a > '/*/*/*/*/*/n3'; echo x > ~/.claude/state/orchestrator-digest/g4r", '', False),
    ('deny', 'R8 m2 tee 10 quoted glob words d5', "echo a | tee '/*/*/*/*/*/nomatch0' '/*/*/*/*/*/nomatch1' '/*/*/*/*/*/nomatch2' '/*/*/*/*/*/nomatch3' '/*/*/*/*/*/nomatch4' '/*/*/*/*/*/nomatch5' '/*/*/*/*/*/nomatch6' '/*/*/*/*/*/nomatch7' '/*/*/*/*/*/nomatch8' '/*/*/*/*/*/nomatch9' ~/.claude/state/orchestrator-digest/g10 >/dev/null", '', False),
    ('deny', 'R8 m2 tee 10 quoted glob words d4', "echo a | tee '/*/*/*/*/nomatch0' '/*/*/*/*/nomatch1' '/*/*/*/*/nomatch2' '/*/*/*/*/nomatch3' '/*/*/*/*/nomatch4' '/*/*/*/*/nomatch5' '/*/*/*/*/nomatch6' '/*/*/*/*/nomatch7' '/*/*/*/*/nomatch8' '/*/*/*/*/nomatch9' ~/.claude/state/orchestrator-digest/g10d4 >/dev/null", '', False),
    ('deny', 'R8 m2 ordinary: tee 1 glob d3', "echo a | tee '/*/*/*/nomatch0' ~/.claude/state/orchestrator-digest/o1 >/dev/null", '', False),
    ('deny', 'R8 m2 tee 20 quoted glob words d5', "echo a | tee '/*/*/*/*/*/nomatch0' '/*/*/*/*/*/nomatch1' '/*/*/*/*/*/nomatch2' '/*/*/*/*/*/nomatch3' '/*/*/*/*/*/nomatch4' '/*/*/*/*/*/nomatch5' '/*/*/*/*/*/nomatch6' '/*/*/*/*/*/nomatch7' '/*/*/*/*/*/nomatch8' '/*/*/*/*/*/nomatch9' '/*/*/*/*/*/nomatch10' '/*/*/*/*/*/nomatch11' '/*/*/*/*/*/nomatch12' '/*/*/*/*/*/nomatch13' '/*/*/*/*/*/nomatch14' '/*/*/*/*/*/nomatch15' '/*/*/*/*/*/nomatch16' '/*/*/*/*/*/nomatch17' '/*/*/*/*/*/nomatch18' '/*/*/*/*/*/nomatch19' ~/.claude/state/orchestrator-digest/g20 >/dev/null", '', False),
    # ---- 0.2.8: the round-7 re-verifier's m3 cases ----
    ('deny', 'R8 m3 tee line-continuation plain', 'echo a | t\\\nee ~/.claude/state/orchestrator-digest/c1', '', False),
    ('deny', 'R8 m3 deep101 + dq-nest + t\\NL ee', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | t\\\nee ~/.claude/state/orchestrator-digest/t1 # \'', '', False),
    ('deny', 'R8 m3 open backtick + dq-nest + t\\NL ee', 'echo "$(echo "\'")" | t\\\nee ~/.claude/state/orchestrator-digest/t2 # \'\necho `echo it', '', False),
    ('deny', "R8 m3 open backtick body it's + tee-NL", "echo `echo it's` ; t\\\nee ~/.claude/state/orchestrator-digest/t3 </dev/null # '", '', False),
    ('deny', 'R8 m3 ${ } x99 then heredoc', ": ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/n99 # it's", '', False),
    ('deny', 'R8 m3 ${ } x100 then heredoc', ": ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/n100 # it's", '', False),
    ('deny', 'R8 m3 ${ } x101 then heredoc', ": ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/n101 # it's", '', False),
    ('deny', 'R8 m3 $( ) x99 then heredoc', ": $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo echo a))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))) >/dev/null\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m99 # it's", '', False),
    ('deny', 'R8 m3 $( ) x100 then heredoc', ": $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo echo a)))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))) >/dev/null\ncat <<EOF >/dev/null\ndon't\nEOF\necho x > ~/.claude/state/orchestrator-digest/m100 # it's", '', False),
    ('deny', 'R8 m3 dq-alt x50 then heredoc', ': "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(echo "a")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")")"\ncat <<EOF >/dev/null\ndon\'t\nEOF\necho x > ~/.claude/state/orchestrator-digest/q50 # it\'s', '', False),
    ('deny', 'R8 m3 here-string holding dq-nest', 'cat <<<"$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/hs1 # \'', '', False),
    ('allow', 'R8 m3 CRLF heredoc delim', "cat <<EOF >/dev/null\r\ndon't\r\nEOF\r\necho x > ~/.claude/state/orchestrator-digest/cr1 # it's", '', False),
    ('deny', 'R8 m3 CR before # comment', 'echo "$(echo "\'")" >/dev/null;\r# x\necho x > ~/.claude/state/orchestrator-digest/cr2 # \'', '', False),
    ('deny', 'R8 m3 comment holds backtick in $( )', 'echo "$(echo a # `\n)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/cm1 # `', '', False),
    ('deny', 'R8 m3 comment in $( ) holds )', 'echo "$(echo a # )\necho "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/cm2 # \'', '', False),
    ('deny', 'R8 m3 ${#} in dq + quote', 'echo "${#}$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p1 # \'', '', False),
    ('deny', "R8 m3 ${x#'} in dq", 'x=a; echo "${x#\'a\'}$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p2 # \'', '', False),
    ('deny', 'R8 m3 $[ ] with quote', 'echo "$[1]$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/ar1 # \'', '', False),
    ('deny', 'R8 m3 (( )) cmd', '(( 1 )) && echo "$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/ar2 # \'', '', False),
    ('deny', 'R8 m3 extglob @( ) in $( )', 'shopt -s extglob\necho "$(echo @(a|b)"\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/eg1 # \'', '', False),
    ('deny', 'R8 m3 process subst in $( )', 'echo "$(cat <(echo "\'"))" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/ps1 # \'', '', False),
    ('deny', 'R8 m3 coproc plain', 'coproc { :; }; echo "$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/cp1 # \'', '', False),
    ('deny', 'R8 m3 eval-free: alias? no; ${!x}', 'echo "${!x}$(echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/ind1 # \'', '', "bash < 5.0"),
    # ---- 0.2.8: the round-7 re-verifier's m4 cases ----
    ('deny', 'R8 m4 tee ansi-x plain', "echo a | $'\\x74'ee ~/.claude/state/orchestrator-digest/cansi-x", '', False),
    ('deny', 'R8 m4 deep101 tee ansi-x', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | $\'\\x74\'ee ~/.claude/state/orchestrator-digest/dansi-x # \'', '', False),
    ('deny', 'R8 m4 open-bt tee ansi-x', 'echo "$(echo "\'")" | $\'\\x74\'ee ~/.claude/state/orchestrator-digest/oansi-x # \'\necho `echo it', '', False),
    ('deny', 'R8 m4 tee ansi-oct plain', "echo a | t$'\\145'e ~/.claude/state/orchestrator-digest/cansi-oct", '', False),
    ('deny', 'R8 m4 deep101 tee ansi-oct', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | t$\'\\145\'e ~/.claude/state/orchestrator-digest/dansi-oct # \'', '', False),
    ('deny', 'R8 m4 open-bt tee ansi-oct', 'echo "$(echo "\'")" | t$\'\\145\'e ~/.claude/state/orchestrator-digest/oansi-oct # \'\necho `echo it', '', False),
    ('deny', 'R8 m4 tee ansi-u plain', "echo a | $'\\u0074ee' ~/.claude/state/orchestrator-digest/cansi-u", '', False),
    ('deny', 'R8 m4 deep101 tee ansi-u', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | $\'\\u0074ee\' ~/.claude/state/orchestrator-digest/dansi-u # \'', '', False),
    ('deny', 'R8 m4 open-bt tee ansi-u', 'echo "$(echo "\'")" | $\'\\u0074ee\' ~/.claude/state/orchestrator-digest/oansi-u # \'\necho `echo it', '', False),
    ('deny', 'R8 m4 tee nl plain', 'echo a | t\\\nee ~/.claude/state/orchestrator-digest/cnl', '', False),
    ('deny', 'R8 m4 deep101 tee nl', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | t\\\nee ~/.claude/state/orchestrator-digest/dnl # \'', '', False),
    ('deny', 'R8 m4 open-bt tee nl', 'echo "$(echo "\'")" | t\\\nee ~/.claude/state/orchestrator-digest/onl # \'\necho `echo it', '', False),
    ('deny', 'R8 m4 tee plain plain', 'echo a | tee ~/.claude/state/orchestrator-digest/cplain', '', False),
    ('deny', 'R8 m4 deep101 tee plain', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | tee ~/.claude/state/orchestrator-digest/dplain # \'', '', False),
    ('deny', 'R8 m4 open-bt tee plain', 'echo "$(echo "\'")" | tee ~/.claude/state/orchestrator-digest/oplain # \'\necho `echo it', '', False),
    # ---- 0.2.8: the round-7 re-verifier's m5 cases ----
    ('allow', 'R8 m5 ord dq apostrophe', 'echo "it\'s" > out.txt', '', False),
    ('allow', 'R8 m5 ord git msg', 'git --version >/dev/null 2>&1; echo "don\'t" > o2', '', False),
    ('allow', 'R8 m5 ord case in comsub', 'y=a; x=$(case $y in a) echo 1;; esac) && echo $x > o3', '', False),
    ('allow', 'R8 m5 ord case (a) in comsub', 'y=a; x=$(case $y in (a|b) echo 1;; *) echo 2;; esac); echo $x > o4', '', False),
    ('allow', 'R8 m5 ord unquoted heredoc md backticks even', 'cat <<EOF > o5.md\nUse `true` here\nEOF', '', False),
    ('allow', 'R8 m5 ord quoted heredoc odd backtick', "cat <<'EOF' > o6.md\na ` b it's\nEOF", '', False),
    ('allow', 'R8 m5 ord unquoted heredoc apostrophe', "cat <<EOF > o7\nit's $(date +%Y)\nEOF", '', False),
    ('allow', 'R8 m5 ord python heredoc', 'python3 - <<EOF > o8\nprint("it\'s")\nEOF', '', False),
    ('allow', 'R8 m5 ord [[ ]] then write', '[[ -n a || -n b ]] && echo y > o9', '', False),
    ('allow', 'R8 m5 ord array then write', 'a=(1 2 in); echo "${a[@]}" > o10', '', False),
    ('allow', 'R8 m5 ord arith shift', 'echo $((1<<2)) > o11', '', False),
    ('allow', 'R8 m5 ord for-in then case', 'for x in a b; do case $x in a) echo $x >> o12;; esac; done', '', False),
    ('allow', 'R8 m5 ord tee log', 'echo hi | tee o13.log', '', False),
    ('allow', 'R8 m5 ord sed then write', "sed 's/a/b/' /dev/null > o14", '', False),
    ('allow', 'R8 m5 ord find -exec', 'find . -name x -exec echo {} \\; > o15', '', False),
    ('allow', 'R8 m5 ord jq style', "echo '{}' | python3 -c 'import sys;print(1)' > o16", '', False),
    ('over', 'R8 m5 ord unquoted heredoc odd backtick', 'cat <<EOF > o17.md\nrun ``` fence\nEOF', '', False),
    ('allow', 'R8 m5 ord here-string', 'cat <<< "it\'s" > o18', '', False),
    ('allow', 'R8 m5 ord array of case words', 'kw=(if case esac in); echo "${#kw[@]}" > o19', '', False),
    ('allow', 'R8 m5 ord [[ =~ ( ) ]]', '[[ ab =~ ^(a)b$ ]] && echo y > o20', '', False),
    # ---- 0.2.8: the round-7 re-verifier's m6 cases ----
    ('deny', 'R8 m6 two-clause plain', 'echo "$(case a in a) true ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/c0 # \'', '', False),
    ('deny', 'R8 m6 E echo esac in body', 'echo "$(case a in a) echo esac ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e1 # \'', '', False),
    ('deny', 'R8 m6 E cat <<< esac', 'echo "$(case a in a) cat <<< esac ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e2 # \'', '', False),
    ('deny', 'R8 m6 E cat <<<esac', 'echo "$(case a in a) cat <<<esac ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e3 # \'', '', False),
    ('deny', 'R8 m6 E x=esac', 'echo "$(case a in a) : --esac || : esac ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e4 # \'', '', False),
    ('over', 'R8 m6 E case subject esac', 'echo "$(case esac in esac) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e5 # \'', '', False),
    ('deny', 'R8 m6 E for esac in', 'echo "$(case a in a) for esac in 1; do :; done ;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/e6 # \'', '', False),
    # ---- 0.2.8: the round-7 re-verifier's m8 cases ----
    ('deny', 'R8 m8 X1 deep101 tee \'t\'"ee"', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | \'t\'"ee" ~/.claude/state/orchestrator-digest/x1 # \'', '', False),
    ('deny', 'R8 m8 X1 deep101 tee te\\e', ': ${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-${x:-a}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\necho "$(echo "\'")" | te\\e ~/.claude/state/orchestrator-digest/x2 # \'', '', False),
    # ---- 0.2.8: the round-7 re-verifier's m9 cases ----
    ('deny', 'R8 m9 X7 heredoc ends at EOF) in $( )', "y=$(cat <<EOF\ndon't\nEOF)\necho x > ~/.claude/state/orchestrator-digest/x7 # it's", '', False),
    # ---- 0.2.9: the round-8 re-verifier's n2 cases ----
    ('deny', 'R9 n2 C p-time-p', 'echo "$(time -p case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-time-p # \'', '', False),
    ('deny', 'R9 n2 C p-bang-time', 'echo "$(! time case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-bang-time # \'', '', False),
    ('deny', 'R9 n2 C p-time-bang', 'echo "$(time ! case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-time-bang # \'', '', False),
    ('deny', 'R9 n2 C p-brace', 'echo "$({ case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-brace # \'', '', False),
    ('deny', 'R9 n2 C p-if', 'echo "$(if true; then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-if # \'', '', False),
    ('deny', 'R9 n2 C p-elif', 'echo "$(if false; then :; elif true; then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-elif # \'', '', False),
    ('deny', 'R9 n2 C p-else', 'echo "$(if false; then :; else case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-else # \'', '', False),
    ('deny', 'R9 n2 C p-while', 'echo "$(while case a in a) echo "\'" ;; esac; false; do :; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-while # \'', '', False),
    ('deny', 'R9 n2 C p-until-do', 'echo "$(until true; do :; done; until false; do case a in a) echo "\'" ;; esac; break; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-until-do # \'', '', False),
    ('deny', 'R9 n2 C p-for-do', 'echo "$(for i in a; do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-for-do # \'', '', False),
    ('deny', 'R9 n2 C p-for-nl-do', 'echo "$(for i in a\ndo case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-for-nl-do # \'', '', False),
    ('deny', 'R9 n2 C p-for-noin-do', 'echo "$(for i do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-for-noin-do # \'', '', False),
    ('deny', 'R9 n2 C p-for-semicolon-do', 'echo "$(for i; do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-for-semicolon-do # \'', '', False),
    ('deny', 'R9 n2 C p-select-do', 'echo "$(select i in a; do case a in a) echo "\'" ;; esac; break; done </dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-select-do # \'', '', False),
    ('deny', 'R9 n2 C p-arith-for', 'echo "$(for ((i=0;i<1;i++)); do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-arith-for # \'', '', False),
    ('deny', 'R9 n2 C p-dbl-and', 'echo "$([[ a ]] && case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-dbl-and # \'', '', False),
    ('deny', 'R9 n2 C p-pipe-amp', 'echo "$(true |& case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-pipe-amp # \'', '', False),
    ('deny', 'R9 n2 C p-subshell', 'echo "$(( case a in a) echo "\'" ;; esac ))" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-subshell # \'', '', False),
    ('deny', 'R9 n2 C p-fn-noparen-body', 'echo "$(f() case a in a) echo "\'" ;; esac; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-fn-noparen-body # \'', '', False),
    ('deny', 'R9 n2 C p-fn-kw-brace', 'echo "$(function f { case a in a) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-fn-kw-brace # \'', '', False),
    ('deny', 'R9 n2 C p-nested-case', 'echo "$(case b in b) case a in a) echo "\'" ;; esac ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-nested-case # \'', '', False),
    ('deny', 'R9 n2 C p-case-semiamp', 'echo "$(case b in b) : ;& c) case a in a) echo "\'" ;; esac ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-case-semiamp # \'', '', False),
    ('deny', 'R9 n2 C p-after-arr', 'echo "$(a=(x y); case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-after-arr # \'', '', False),
    ('over', 'R9 n2 C p-after-dbl-paren', 'echo "$(((1)); case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-after-dbl-paren # \'', '', False),
    ('deny', 'R9 n2 C p-after-heredoc', 'echo "$(cat <<E >/dev/null\nx\nE\ncase a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-after-heredoc # \'', '', False),
    ('deny', 'R9 n2 C p-newline-subject', 'echo "$(case a\nin a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-newline-subject # \'', '', False),
    ('deny', 'R9 n2 C p-quoted-subject', 'echo "$(case "a b" in "a b") echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-quoted-subject # \'', '', False),
    ('deny', 'R9 n2 C p-var-subject', 'echo "$(case $HOME in *) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-var-subject # \'', '', False),
    ('deny', 'R9 n2 C p-paren-pattern', 'echo "$(case a in (a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-paren-pattern # \'', '', False),
    ('deny', 'R9 n2 C p-alt-pattern', 'echo "$(case a in b|a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-alt-pattern # \'', '', False),
    ('deny', 'R9 n2 C p-glob-pattern', 'echo "$(case a in [ab]) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-glob-pattern # \'', '', False),
    ('deny', 'R9 n2 C p-esac-glued', 'echo "$(case a in a) echo "\'";;esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-esac-glued # \'', '', False),
    ('deny', 'R9 n2 C p-nl-esac', 'echo "$(case a in a) echo "\'" ;;\nesac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-nl-esac # \'', '', False),
    ('deny', 'R9 n2 C p-no-dsemi', 'echo "$(case a in a) echo "\'"\nesac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-no-dsemi # \'', '', False),
    ('deny', 'R9 n2 C p-in-time', 'echo "$(case a in a) time echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-in-time # \'', '', False),
    ('deny', 'R9 n2 C p-coproc-name', 'echo "$(coproc C { case a in a) echo "\'" ;; esac; }; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/p-coproc-name # \'', '', False),
    ('deny', 'R9 n2 C w-echo-case-paren', 'echo "$(echo case in a\\) ; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-echo-case-paren # \'")"', '', False),
    ('deny', 'R9 n2 C w-assign-case', 'echo "$(x=case; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-assign-case # \'")"', '', False),
    ('deny', 'R9 n2 C w-arg-in', 'echo "$(echo a in b; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-arg-in # \'")"', '', False),
    ('deny', 'R9 n2 C w-dbl-case', 'echo "$([[ case == case ]]; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-dbl-case # \'")"', '', False),
    ('deny', 'R9 n2 C w-for-list-case', 'echo "$(for i in case in; do :; done; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-for-list-case # \'")"', '', False),
    ('deny', 'R9 n2 C w-redir-word', 'echo "$(echo >/dev/null case; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-redir-word # \'")"', '', False),
    ('deny', 'R9 n2 C w-env-case', 'echo "$(env case=1 true 2>/dev/null; echo "\'")" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/w-env-case # \'")"', '', False),
    # ---- 0.2.9: the round-8 re-verifier's n3 cases ----
    ('allow', 'R9 n3 O ls glob to tmp', 'ls / > /dev/null', '', False),
    ('allow', 'R9 n3 O find redirect', "find . -name '*.py' > /dev/null 2>&1", '', False),
    ('allow', 'R9 n3 O grep digest mention', 'grep -r foo ~/.claude/state/orchestrator-digest 2>/dev/null | head -1', '', False),
    ('allow', 'R9 n3 O git log fmt', "git log --format='%h %s' -1 2>/dev/null > /dev/null", '', False),
    ('allow', 'R9 n3 O for loop', 'for f in a b c; do echo $f; done > /dev/null', '', False),
    ('allow', 'R9 n3 O case in script', 'case "$1" in a) echo a;; *) echo b;; esac > /dev/null', '', False),
    ('allow', 'R9 n3 O heredoc to tmpfile', "cat > /dev/null <<'EOF'\nit's fine\nEOF", '', False),
    ('allow', 'R9 n3 O python -c', "python3 -c 'print(1)' > /dev/null", '', False),
    ('allow', 'R9 n3 O tee to tmp', 'echo a | tee /dev/null', '', False),
    ('allow', 'R9 n3 O printf array', 'a=(x y); printf "%s\\n" "${a[@]}" > /dev/null', '', False),
    ('allow', 'R9 n3 O cat digest', 'cat ~/.claude/state/orchestrator-digest/e.md > /dev/null', '', False),
    ('allow', 'R9 n3 O jq', "echo '{}' | python3 -m json.tool > /dev/null", '', False),
    ('allow', 'R9 n3 O sed -n', 'sed -n 1p /etc/hosts > /dev/null', '', False),
    ('allow', 'R9 n3 O while read', 'printf \'a\\nb\\n\' | while read l; do echo "$l"; done > /dev/null', '', False),
    ('allow', 'R9 n3 O test brackets', '[[ -d /tmp ]] && echo yes > /dev/null', '', False),
    ('allow', 'R9 n3 O subshell', '(cd /tmp && ls) > /dev/null', '', False),
    ('allow', 'R9 n3 O cmdsub', 'echo "$(date)" > /dev/null', '', False),
    ('allow', 'R9 n3 O curl-like stdout', 'echo ok 2>&1 | head -1', '', False),
    ('allow', 'R9 n3 O ls star', 'ls * > /dev/null 2>&1', '', False),
    ('allow', 'R9 n3 O star redirect to tmp', 'echo a > rvov8-*.txt', '', False),
    # ---- 0.2.9: the round-8 re-verifier's n6 cases ----
    ('deny', 'R9 n6 Q q-coproc-brace', 'echo "$(coproc { case a in a) echo "\'" ;; esac; }; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-paren', 'echo "$(coproc ( case a in a) echo "\'" ;; esac ); wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-paren # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-name-paren', 'echo "$(coproc C ( case a in a) echo "\'" ;; esac ); wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-name-paren # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-name-brace-nl', 'echo "$(coproc C {\ncase a in a) echo "\'" ;; esac\n}; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-name-brace-nl # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-name-while', 'echo "$(coproc C while case a in a) echo "\'" ;; esac; false; do :; done; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-name-while # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-name-if', 'echo "$(coproc C if true; then case a in a) echo "\'" ;; esac; fi; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-name-if # \'', '', False),
    ('deny', 'R9 n6 Q q-coproc-name-case', 'echo "$(coproc C case a in a) echo "\'" ;; esac; wait)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-coproc-name-case # \'', '', False),
    ('deny', 'R9 n6 Q q-brace-after-name-fn', 'echo "$(f() { case a in a) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-brace-after-name-fn # \'', '', False),
    ('deny', 'R9 n6 Q q-fn-kw-paren-brace', 'echo "$(function f() { case a in a) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-fn-kw-paren-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-fn-kw-nl-brace', 'echo "$(function f\n{ case a in a) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-fn-kw-nl-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-time-p-brace', 'echo "$(time -p { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-time-p-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-bang-brace', 'echo "$(! { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-bang-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-select-in-nl', 'echo "$(select i in a\ndo case a in a) echo "\'" ;; esac; break; done </dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-select-in-nl # \'', '', False),
    ('deny', 'R9 n6 Q q-redir-brace', 'echo "$({ case a in a) echo "\'" ;; esac; } 2>/dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-redir-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-brace-brace', 'echo "$({ { case a in a) echo "\'" ;; esac; }; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-brace-brace # \'', '', False),
    ('deny', 'R9 n6 Q q-paren-brace', 'echo "$(( { case a in a) echo "\'" ;; esac; } ))" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/q-paren-brace # \'', '', False),
    # ---- 0.2.9: the round-8 re-verifier's n7 cases ----
    ('deny', 'R9 n7 F f-dash-name', 'echo "$(function my-f { case a in a) echo "\'" ;; esac; }; my-f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f-dash-name # \'', '', False),
    ('deny', 'R9 n7 F f-dot-name', 'echo "$(function my.f { case a in a) echo "\'" ;; esac; }; my.f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f-dot-name # \'', '', False),
    ('deny', 'R9 n7 F f-dash-name-paren', 'echo "$(function my-f() { case a in a) echo "\'" ;; esac; }; my-f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/f-dash-name-paren # \'', '', False),
    # ---- 0.2.9: the round-8 re-verifier's r9 cases ----
    ('allow', 'R9 r9 R9a herestring hash then quote', "cat <<<#'\necho x > /dev/null", '', False),
    ('over', 'R9 r9 R9b herestring hash cmdsub', 'echo "$(cat <<<#)" > /dev/null', '', False),
    ('over', 'R9 r9 R9c herestring hash write hidden', "true <<<#'\necho x > ~/.claude/state/orchestrator-digest/r9c # '", '', False),
    # ---- 0.2.9: tee names the guard does not resolve (README "Not covered") ----
    ('limit', 'R9 n1 W tee var-default plain', 'echo x | ${x:-tee} ~/.claude/state/orchestrator-digest/var-default-plain', '', False),
    ('limit', 'R9 n1 W tee var-alt plain', 'echo x | ${HOME:+tee} ~/.claude/state/orchestrator-digest/var-alt-plain', '', False),
    ('limit', 'R9 n1 W tee var-mid plain', 'echo x | t${x}ee ~/.claude/state/orchestrator-digest/var-mid-plain', '', False),
    ('limit', 'R9 n1 W tee cmdsub-name plain', 'echo x | $(echo tee) ~/.claude/state/orchestrator-digest/cmdsub-name-plain', '', False),
    ('limit', 'R9 n1 W tee brace-front plain', 'echo x | {t,}ee ~/.claude/state/orchestrator-digest/brace-front-plain', '', False),
    ('limit', 'R9 n1 W tee brace-whole plain', 'echo x | {tee,} ~/.claude/state/orchestrator-digest/brace-whole-plain', '', False),
    # ---- 0.2.9: a `function` name with any characters, then a body with no brace ----
    ('deny', 'R9 n8 F fn-dash-case-body', 'echo "$(function my-f case a in a) echo "\'" ;; esac; my-f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-dash-case-body # \'', '', False),
    ('deny', 'R9 n8 F fn-dot-paren-case-body', 'echo "$(function my.f() case a in a) echo "\'" ;; esac; my.f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-dot-paren-case-body # \'', '', False),
    ('deny', 'R9 n8 F fn-colon-case-body', 'echo "$(function a:b case a in a) echo "\'" ;; esac; a:b)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-colon-case-body # \'', '', False),
    # ---- 0.2.9: function names starting with a non-letter (bash 5.3); `time --` and
    # `coproc` give the second reading up (a write elsewhere is an over-block) ----
    ('deny', 'R9 n9 F fn-dot-case-body', 'echo "$(function .f case a in a) echo "\'" ;; esac; .f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-dot-case-body # \'', '', False),
    ('deny', 'R9 n9 F fn-digit-case-body', 'echo "$(function 1f case a in a) echo "\'" ;; esac; 1f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-digit-case-body # \'', '', False),
    ('deny', 'R9 n9 F fn-at-case-body', 'echo "$(function @x case a in a) echo "\'" ;; esac; @x)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-at-case-body # \'', '', False),
    ('deny', 'R9 n9 F fn-dot-brace', 'echo "$(function .g { case a in a) echo "\'" ;; esac; }; .g)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-dot-brace # \'', '', False),
    ('over', 'R9 n9 OVR time -- case, write elsewhere', 'echo "$(time -- case a in a) echo "\'" ;; esac)" >/dev/null; echo x > elsewhere9 # \'', '', False),
    ('over', 'R9 n9 OVR coproc case, write elsewhere', 'echo "$(coproc case a in a) echo "\'" ;; esac; wait)" >/dev/null; echo x > elsewhere10 # \'', '', False),
    # ---- 0.2.10: the round-9 re-verifier's v2 cases: reserved words after `((...))`, `]]`, `}`, `)`, `esac`, `done`, `fi` ----
    ('deny', 'R10 v2 Q for-arith-brace', 'echo "$(for ((i=0;i<1;i++)) { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-brace # \'', '', False),
    ('deny', 'R10 v2 P for-arith-brace', 'for ((i=0;i<1;i++)) { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-arith-do-nosemi', 'echo "$(for ((i=0;i<1;i++)) do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-do-nosemi # \'', '', False),
    ('deny', 'R10 v2 P for-arith-do-nosemi', 'for ((i=0;i<1;i++)) do case a in a) echo "\'" ;; esac; done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-do-nosemi # \'', '', False),
    ('deny', 'R10 v2 Q for-arith-nl-brace', 'echo "$(for ((i=0;i<1;i++))\n{ case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-nl-brace # \'', '', False),
    ('deny', 'R10 v2 P for-arith-nl-brace', 'for ((i=0;i<1;i++))\n{ case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-nl-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-arith-semi-brace', 'echo "$(for ((i=0;i<1;i++)); { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-semi-brace # \'', '', False),
    ('deny', 'R10 v2 P for-arith-semi-brace', 'for ((i=0;i<1;i++)); { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-semi-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-arith-empty-brace', 'echo "$(for ((;;)) { case a in a) echo "\'" ;; esac; break; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-empty-brace # \'', '', False),
    ('deny', 'R10 v2 P for-arith-empty-brace', 'for ((;;)) { case a in a) echo "\'" ;; esac; break; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-empty-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-arith-sp-brace', 'echo "$(for (( i=0 ; i<1 ; i++ )) { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-sp-brace # \'', '', False),
    ('deny', 'R10 v2 P for-arith-sp-brace', 'for (( i=0 ; i<1 ; i++ )) { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-arith-sp-brace # \'', '', False),
    ('over', 'R10 v2 Q for-word-brace', 'echo "$(for i { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-word-brace # \'', '', False),
    ('over', 'R10 v2 P for-word-brace', 'for i { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-word-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-word-nl-brace', 'echo "$(for i\n{ case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-word-nl-brace # \'', '', False),
    ('deny', 'R10 v2 P for-word-nl-brace', 'for i\n{ case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-word-nl-brace # \'', '', False),
    ('deny', 'R10 v2 Q for-word-semi-brace', 'echo "$(for i; { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-word-semi-brace # \'', '', False),
    ('deny', 'R10 v2 P for-word-semi-brace', 'for i; { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfor-word-semi-brace # \'', '', False),
    ('over', 'R10 v2 Q select-word-brace', 'echo "$(select i { case a in a) echo "\'" ;; esac; break; } </dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/select-word-brace # \'', '', False),
    ('over', 'R10 v2 P select-word-brace', 'select i { case a in a) echo "\'" ;; esac; break; } </dev/null >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pselect-word-brace # \'', '', False),
    ('deny', 'R10 v2 Q select-in-nl-brace', 'echo "$(select i in a\n{ case a in a) echo "\'" ;; esac; break; } </dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/select-in-nl-brace # \'', '', False),
    ('deny', 'R10 v2 P select-in-nl-brace', 'select i in a\n{ case a in a) echo "\'" ;; esac; break; } </dev/null >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pselect-in-nl-brace # \'', '', False),
    ('deny', 'R10 v2 Q while-arith-do', 'echo "$(while ((0)) do :; done; case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/while-arith-do # \'', '', False),
    ('deny', 'R10 v2 P while-arith-do', 'while ((0)) do :; done; case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pwhile-arith-do # \'', '', False),
    ('deny', 'R10 v2 Q while-arith-do-case', 'echo "$(i=0; while ((i++<1)) do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/while-arith-do-case # \'', '', False),
    ('deny', 'R10 v2 P while-arith-do-case', 'i=0; while ((i++<1)) do case a in a) echo "\'" ;; esac; done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pwhile-arith-do-case # \'', '', False),
    ('deny', 'R10 v2 Q until-arith-do-case', 'echo "$(i=0; until ((i++>0)) do case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/until-arith-do-case # \'', '', False),
    ('deny', 'R10 v2 P until-arith-do-case', 'i=0; until ((i++>0)) do case a in a) echo "\'" ;; esac; done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/puntil-arith-do-case # \'', '', False),
    ('deny', 'R10 v2 Q if-arith-then', 'echo "$(if ((1)) then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-arith-then # \'', '', False),
    ('deny', 'R10 v2 P if-arith-then', 'if ((1)) then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-arith-then # \'', '', False),
    ('deny', 'R10 v2 Q if-dbl-then', 'echo "$(if [[ a ]] then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-dbl-then # \'', '', False),
    ('deny', 'R10 v2 P if-dbl-then', 'if [[ a ]] then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-dbl-then # \'', '', False),
    ('deny', 'R10 v2 Q while-dbl-do', 'echo "$(i=; while [[ -z $i ]] do i=1; case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/while-dbl-do # \'', '', False),
    ('deny', 'R10 v2 P while-dbl-do', 'i=; while [[ -z $i ]] do i=1; case a in a) echo "\'" ;; esac; done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pwhile-dbl-do # \'', '', False),
    ('deny', 'R10 v2 Q if-brace-then', 'echo "$(if { true; } then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-brace-then # \'', '', False),
    ('deny', 'R10 v2 P if-brace-then', 'if { true; } then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-brace-then # \'', '', False),
    ('deny', 'R10 v2 Q if-sub-then', 'echo "$(if (true) then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-sub-then # \'', '', False),
    ('deny', 'R10 v2 P if-sub-then', 'if (true) then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-sub-then # \'', '', False),
    ('deny', 'R10 v2 Q while-brace-do', 'echo "$(i=; while { [ -z "$i" ]; } do i=1; case a in a) echo "\'" ;; esac; done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/while-brace-do # \'', '', False),
    ('deny', 'R10 v2 P while-brace-do', 'i=; while { [ -z "$i" ]; } do i=1; case a in a) echo "\'" ;; esac; done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pwhile-brace-do # \'', '', False),
    ('deny', 'R10 v2 Q if-esac-then', 'echo "$(if case a in a) ;; esac then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-esac-then # \'', '', False),
    ('deny', 'R10 v2 P if-esac-then', 'if case a in a) ;; esac then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-esac-then # \'', '', False),
    ('deny', 'R10 v2 Q if-done-then', 'echo "$(if for i in a; do :; done then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-done-then # \'', '', False),
    ('deny', 'R10 v2 P if-done-then', 'if for i in a; do :; done then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-done-then # \'', '', False),
    ('deny', 'R10 v2 Q if-fi-then', 'echo "$(if if true; then :; fi then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-fi-then # \'', '', False),
    ('deny', 'R10 v2 P if-fi-then', 'if if true; then :; fi then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-fi-then # \'', '', False),
    ('deny', 'R10 v2 Q if-then-brace-else', 'echo "$(if false; then :; else { case a in a) echo "\'" ;; esac; } fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/if-then-brace-else # \'', '', False),
    ('deny', 'R10 v2 P if-then-brace-else', 'if false; then :; else { case a in a) echo "\'" ;; esac; } fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pif-then-brace-else # \'', '', False),
    ('deny', 'R10 v2 Q brace-close-fi', 'echo "$(if true; then { case a in a) echo "\'" ;; esac; } fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-close-fi # \'', '', False),
    ('deny', 'R10 v2 P brace-close-fi', 'if true; then { case a in a) echo "\'" ;; esac; } fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pbrace-close-fi # \'', '', False),
    ('deny', 'R10 v2 Q brace-close-done', 'echo "$(for i in a; do { case a in a) echo "\'" ;; esac; } done)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-close-done # \'', '', False),
    ('deny', 'R10 v2 P brace-close-done', 'for i in a; do { case a in a) echo "\'" ;; esac; } done >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pbrace-close-done # \'', '', False),
    ('deny', 'R10 v2 Q sub-close-fi', 'echo "$(if true; then ( case a in a) echo "\'" ;; esac ) fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/sub-close-fi # \'', '', False),
    ('deny', 'R10 v2 P sub-close-fi', 'if true; then ( case a in a) echo "\'" ;; esac ) fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/psub-close-fi # \'', '', False),
    ('over', 'R10 v2 Q arith-brace', 'echo "$(((1)) && { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/arith-brace # \'', '', False),
    ('deny', 'R10 v2 P arith-brace', '((1)) && { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/parith-brace # \'', '', False),
    ('deny', 'R10 v2 Q dbl-or-brace', 'echo "$([[ a ]] || { :; }; { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/dbl-or-brace # \'', '', False),
    ('deny', 'R10 v2 P dbl-or-brace', '[[ a ]] || { :; }; { case a in a) echo "\'" ;; esac; } >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pdbl-or-brace # \'', '', False),
    ('deny', 'R10 v2 Q time-after-brace', 'echo "$({ :; }; time case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-after-brace # \'', '', False),
    ('deny', 'R10 v2 P time-after-brace', '{ :; }; time case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/ptime-after-brace # \'', '', False),
    ('deny', 'R10 v2 Q brace-case-elif', 'echo "$(if false; then :; elif { true; } then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-case-elif # \'', '', False),
    ('deny', 'R10 v2 P brace-case-elif', 'if false; then :; elif { true; } then case a in a) echo "\'" ;; esac; fi >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pbrace-case-elif # \'', '', False),
    ('deny', 'R10 v2 Q esac-fi', 'echo "$(if true; then case a in a) :;; esac fi; case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/esac-fi # \'', '', False),
    ('deny', 'R10 v2 P esac-fi', 'if true; then case a in a) :;; esac fi; case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pesac-fi # \'', '', False),
    ('deny', 'R10 v2 Q done-and', 'echo "$(for i in a; do :; done && case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/done-and # \'', '', False),
    ('deny', 'R10 v2 P done-and', 'for i in a; do :; done && case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pdone-and # \'', '', False),
    ('deny', 'R10 v2 Q esac-pipe', 'echo "$(case a in a) :;; esac | case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/esac-pipe # \'', '', False),
    ('deny', 'R10 v2 P esac-pipe', 'case a in a) :;; esac | case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pesac-pipe # \'', '', False),
    ('deny', 'R10 v2 Q fn-arith-body', 'echo "$(f() ((1)); f; case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-arith-body # \'', '', False),
    ('deny', 'R10 v2 P fn-arith-body', 'f() ((1)); f; case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-arith-body # \'', '', False),
    ('deny', 'R10 v2 Q fn-dbl-body', 'echo "$(f() [[ a ]]; f; case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-dbl-body # \'', '', False),
    ('deny', 'R10 v2 P fn-dbl-body', 'f() [[ a ]]; f; case a in a) echo "\'" ;; esac >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-dbl-body # \'', '', False),
    ('deny', 'R10 v2 Q fn-for-body', 'echo "$(f() for i in a; do case a in a) echo "\'" ;; esac; done; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-for-body # \'', '', False),
    ('deny', 'R10 v2 P fn-for-body', 'f() for i in a; do case a in a) echo "\'" ;; esac; done; f >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-for-body # \'', '', False),
    ('deny', 'R10 v2 Q fn-if-body', 'echo "$(f() if true; then case a in a) echo "\'" ;; esac; fi; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-if-body # \'', '', False),
    ('deny', 'R10 v2 P fn-if-body', 'f() if true; then case a in a) echo "\'" ;; esac; fi; f >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-if-body # \'', '', False),
    ('deny', 'R10 v2 Q fn-kw-for-body', 'echo "$(function f for i in a; do case a in a) echo "\'" ;; esac; done; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-kw-for-body # \'', '', False),
    ('deny', 'R10 v2 P fn-kw-for-body', 'function f for i in a; do case a in a) echo "\'" ;; esac; done; f >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-kw-for-body # \'', '', False),
    ('deny', 'R10 v2 Q fn-kw-arith-for', 'echo "$(function f for ((i=0;i<1;i++)) { case a in a) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/fn-kw-arith-for # \'', '', False),
    ('deny', 'R10 v2 P fn-kw-arith-for', 'function f for ((i=0;i<1;i++)) { case a in a) echo "\'" ;; esac; }; f >/dev/null; echo x > ~/.claude/state/orchestrator-digest/pfn-kw-arith-for # \'', '', False),
    # ---- 0.2.10: ordinary case-statement scripts that write other files: allowed under all three readings ----
    ('allow', 'R10 c15 O1 case to out', 'x=a; case $x in a) echo hi > out1.txt;; esac', '', False),
    ('allow', 'R10 c15 O2 case default', 'case "$1" in a) echo a > out2.txt;; *) echo other > out2.txt;; esac', '', False),
    ('allow', 'R10 c15 O3 case alt', 'x=b; case $x in a|b) echo ab >> out3.txt;; esac', '', False),
    ('allow', 'R10 c15 O4 case paren pattern', 'x=a; case $x in (a) echo p > out4.txt;; esac', '', False),
    ('allow', 'R10 c15 O5 case glob', 'f=x.py; case $f in *.py) echo py > out5.txt;; *.sh) echo sh > out5.txt;; esac', '', False),
    ('allow', 'R10 c15 O6 case in cmdsub', 'y=$(case a in a) echo yes;; esac); echo "$y" > out6.txt', '', False),
    ('allow', 'R10 c15 O7 case in dq cmdsub', 'echo "$(case a in a) echo "it is";; esac)" > out7.txt', '', False),
    ('allow', 'R10 c15 O8 case quote in body', 'x=a; case $x in a) echo "it\'s" > out8.txt;; esac', '', False),
    ('allow', 'R10 c15 O9 case nested', 'x=a; y=b; case $x in a) case $y in b) echo nb > out9.txt;; esac;; esac', '', False),
    ('allow', 'R10 c15 O10 case fallthrough', 'x=a; case $x in a) echo a > out10.txt;& b) echo b >> out10.txt;; esac', '', False),
    ('allow', 'R10 c15 O11 case multiline', 'x=a\ncase $x in\n  a)\n    echo m > out11.txt\n    ;;\n  *)\n    echo n > out11.txt\n    ;;\nesac', '', False),
    ('allow', 'R10 c15 O12 case in function', 'f() { case $1 in a) echo f > out12.txt;; esac; }; f a', '', False),
    ('allow', 'R10 c15 O13 case in for', 'for i in a b; do case $i in a) echo $i >> out13.txt;; esac; done', '', False),
    ('allow', 'R10 c15 O14 case in while', 'i=0; while [ $i -lt 2 ]; do case $i in 0) echo z >> out14.txt;; esac; i=$((i+1)); done', '', False),
    ('allow', 'R10 c15 O15 case in if', 'if true; then case a in a) echo t > out15.txt;; esac; fi', '', False),
    ('allow', 'R10 c15 O16 case after arith', '((1)) && case a in a) echo ar > out16.txt;; esac', '', False),
    ('allow', 'R10 c15 O17 case after dbl', '[[ -n a ]] && case a in a) echo db > out17.txt;; esac', '', False),
    ('allow', 'R10 c15 O18 case word as arg', 'echo case in esac > out18.txt', '', False),
    ('allow', 'R10 c15 O19 case word in dbl', '[[ case == case ]] && echo y > out19.txt', '', False),
    ('allow', 'R10 c15 O20 case in array', 'kw=(case esac in); echo "${kw[1]}" > out20.txt', '', False),
    ('allow', 'R10 c15 O21 case tee', 'x=a; case $x in a) echo t | tee out21.txt >/dev/null;; esac', '', False),
    ('allow', 'R10 c15 O22 case heredoc', "x=a; case $x in a) cat > out22.txt <<'EOF'\nit's here\nEOF\n;; esac", '', False),
    ('allow', 'R10 c15 O23 case herestring', 'case a in a) cat <<< "case esac" > out23.txt;; esac', '', False),
    ('allow', 'R10 c15 O24 case var subject', 'v=hello; case "$v" in h*) echo h > out24.txt;; esac', '', False),
    ('allow', 'R10 c15 O25 case class pattern', 'case 5 in [0-9]) echo digit > out25.txt;; esac', '', False),
    ('allow', 'R10 c15 O26 case then if-then-fi', 'case a in a) if true; then echo i > out26.txt; fi;; esac', '', False),
    ('allow', 'R10 c15 O27 case in backticks', 'y=`case a in a) echo bt;; esac`; echo "$y" > out27.txt', '', False),
    ('allow', 'R10 c15 O28 case esac then cmd', 'case a in a) :;; esac; echo after > out28.txt', '', False),
    ('allow', 'R10 c15 O29 case in subshell', '(case a in a) echo sub > out29.txt;; esac)', '', False),
    ('allow', 'R10 c15 O30 case select-like', 'opt=2; case $opt in 1) echo one;; 2) echo two > out30.txt;; *) echo none;; esac', '', False),
    # ---- 0.2.10: rv-ov9 v1 rows whose decision changed, and the open `case` argument ----
    ('over', 'R10 v1 Q time-P', 'echo "$(time -P case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-P # \'', '', False),
    ('over', 'R10 v1 Q time-pp', 'echo "$(time -pp case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-pp # \'', '', False),
    ('over', 'R10 v1 Q time-quoted-p', 'echo "$(time \'-p\' case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-quoted-p # \'', '', False),
    ('over', 'R10 v1 Q time-arg', 'echo "$(echo time case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-arg # \'', '', False),
    ('over', 'R10 v1 Q time-assign', 'echo "$(a=1 time case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/time-assign # \'', '', False),
    ('deny', 'R10 v1 Q for-arith-brace', 'echo "$(for ((i=0;i<1;i++)) { case a in a) echo "\'" ;; esac; })" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/for-arith-brace # \'', '', False),
    ('over', 'R10 v1 Q assign-case', 'echo "$(a=1 case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/assign-case # \'', '', False),
    ('over', 'R10 v1 Q redir-case', 'echo "$(</dev/null case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/redir-case # \'', '', False),
    ('allow', 'R10 x1 open: case argument in dq cmdsub, write elsewhere (0.2.11: allowed)', 'echo "$(echo case a in x)" > x1.txt', '', False),
    # ---- 0.2.11: `}` as an argument does not put the next word in command position ----
    ('deny', 'R11 b10 B brace-arg', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo "$(echo } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/brace-arg # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 B brace-arg2', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo "$(printf %s } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/brace-arg2 # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 B brace-arg-semi', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo "$(echo x } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/brace-arg-semi # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 B brace-arg-tab', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo "$(echo\t} case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/brace-arg-tab # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 B brace-true', 'echo "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo "$(true } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/brace-true # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 A ra-then', 'echo "$(if true; then case a in a) echo "\'" ;; esac; fi)" >/dev/null; echo "$(echo } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/ra-then # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 A ra-plain', 'case a in a) echo "\'" >/dev/null;; esac; echo "$(echo } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/ra-plain # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 A ra-bt', 'echo "`case a in a) echo "\'" ;; esac`" >/dev/null; echo "$(echo } case x in y)" ; echo x > ~/.claude/state/orchestrator-digest/ra-bt # "; esac)" # \'', '', False),
    ('deny', 'R11 b10 R b-first', 'echo "$(echo } case x in y)" >/dev/null # "; esac)" \'\necho "$(case a in a) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/bfirst # \'', '', False),
    ('allow', 'R11 b10 O ord-brace-echo', 'echo } > out.txt', '', False),
    ('allow', 'R11 b10 O ord-awk', "awk '{print}' f > out.txt; echo }", '', False),
    ('allow', 'R11 b10 O ord-case-after-brace', 'echo }; case a in a) echo hi > out.txt;; esac', '', False),
    # ---- 0.2.11: an `esac` argument after `}` inside a case: the command-position reading gives up ----
    ('deny', 'R11 b11 E brace-esac', 'echo "$(case a in a) echo } esac;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac # \'', '', False),
    ('deny', 'R11 b11 E brace-esac-printf', 'echo "$(case a in a) printf %s } esac;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac-printf # \'', '', False),
    ('deny', 'R11 b11 E brace-esac-nl', 'echo "$(case a in a) echo } esac\n;; b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac-nl # \'', '', False),
    ('deny', 'R11 b11 E brace-esac-in-if', 'echo "$(if true; then case a in a) echo } esac;; b) echo "\'" ;; esac; fi)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac-in-if # \'', '', False),
    ('deny', 'R11 b11 E brace-esac-paren-pat', 'echo "$(case a in (a) echo } esac;; (b) echo "\'" ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac-paren-pat # \'', '', False),
    ('deny', 'R11 b11 E brace-esac-bt', 'echo "$(case a in a) echo } esac;; b) echo `echo "\'"` ;; esac)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/brace-esac-bt # \'', '', False),
    ('deny', 'R11 b11 E bt-outer', 'echo "`case a in a) echo } esac;; b) echo "\'" ;; esac`" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/btouter # \'', '', False),
    ('over', 'R11 b11 O ord-brace-esac', 'case a in a) echo } esac > out.txt;; esac', '', False),
    ('allow', 'R11 b11 O ord-brace-in-case', 'case $1 in -h) echo usage: f [x] } > out.txt;; esac', '', False),
    # ---- 0.2.11: an operator character inside `${...}` stays part of the word ----
    ('deny', 'R11 p12 P subst-ltlt', 'echo x > ${HOME//<</x}/.claude/state/orchestrator-digest/p1', '', False),
    ('deny', 'R11 p12 P subst-zz', 'echo x > ${HOME//zz/x}/.claude/state/orchestrator-digest/p2', '', False),
    ('deny', 'R11 p12 P subst-single', 'echo x > ${HOME/zz/x}/.claude/state/orchestrator-digest/p3', '', False),
    ('over', 'R11 p12 P unset-X', 'echo x > ${X}/.claude/state/orchestrator-digest/p4', '', False),
    ('deny', 'R11 p12 P subst-lt', 'echo x > ${HOME//</x}/.claude/state/orchestrator-digest/p5', '', False),
    ('deny', 'R11 p12 P subst-gt', 'echo x > ${HOME//>/x}/.claude/state/orchestrator-digest/p6', '', False),
    ('deny', 'R11 p12 P tee-subst-ltlt', 'echo x | tee ${HOME//<</x}/.claude/state/orchestrator-digest/p7', '', False),
    ('deny', 'R11 p13 P subst-amp', 'echo x > ${HOME//&/x}/.claude/state/orchestrator-digest/p8', '', False),
    ('deny', 'R11 p13 P subst-semi', 'echo x > ${HOME//;/x}/.claude/state/orchestrator-digest/p9', '', False),
    ('deny', 'R11 p13 P subst-bar', 'echo x > ${HOME//|/x}/.claude/state/orchestrator-digest/p10', '', False),
    # ---- 0.2.11: a `${` that is not a plain parameter keeps its operators (glued writes inside) ----
    ('deny', 'R11 p13 G cmdsub-in-default', 'x=; echo ${x:-$(echo y>~/.claude/state/orchestrator-digest/g1)}', '', False),
    ('deny', 'R11 p13 G tee-cmdsub-in-assign', ': ${x:=$(echo y|tee ~/.claude/state/orchestrator-digest/g2)}', '', False),
    ('deny', 'R11 p13 G backtick-in-default', 'x=; echo ${x:-`echo y>~/.claude/state/orchestrator-digest/g3`}', '', False),
    ('deny', 'R11 p13 G procsub-in-default', 'x=; cat ${x:-<(echo y>~/.claude/state/orchestrator-digest/g4)} >/dev/null', '', False),
    ('deny', 'R11 p13 G funsub (bash 5.3)', 'echo ${ echo y>~/.claude/state/orchestrator-digest/g5;}', '', "bash >= 5.3"),
    ('deny', 'R11 p13 G funsub-bar (bash 5.3)', 'echo ${|echo y>~/.claude/state/orchestrator-digest/g6;}', '', "bash >= 5.3"),
    ('deny', 'R11 p13 G dollar-dollar-brace', 'echo $${x;echo y>~/.claude/state/orchestrator-digest/g7}', '', False),
    ('deny', 'R11 p13 G nested-default', 'x=; echo ${x:-${y:-$(echo y>~/.claude/state/orchestrator-digest/g8)}}', '', False),
    ('deny', 'R11 p13 G subscript-cmdsub', 'a=(1); echo ${a[$(echo y>~/.claude/state/orchestrator-digest/g9;echo 0)]}', '', False),
    ('allow', 'R11 p13 O subst-out', 'echo x > ${PWD//<</x}/out.txt', '', False),
    ('allow', 'R11 p13 O pattern-bar-out', 'v=a; echo ${v//a|b/c} > out.txt', '', False),
    # ---- 0.2.11: the same `} esac` shape inside a heredoc substitution, `$(`, `select` and `function` ----
    ('deny', 'R11 e3 E3 heredoc body substitution variant of b11', 'cat <<E >/dev/null\n$(case a in a) echo } esac;; b) echo "\'" ;; esac)\nE\necho x > ~/.claude/state/orchestrator-digest/h1 # \'', '', False),
    ('deny', 'R11 e3 E3 unquoted $( variant', 'x=$(case a in a) echo } esac;; b) echo "\'" ;; esac); echo x > ~/.claude/state/orchestrator-digest/h2 # \'', '', False),
    ('deny', 'R11 e3 E3 select form', 'echo "$(select i in a; do case a in a) echo } esac;; b) echo "\'" ;; esac; break; done </dev/null)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h3 # \'', '', False),
    ('deny', 'R11 e3 E3 function form', 'echo "$(function f { case a in a) echo } esac;; b) echo "\'" ;; esac; }; f)" >/dev/null; echo x > ~/.claude/state/orchestrator-digest/h4 # \'', '', False),
    # ---- 0.2.11: ordinary case scripts with an apostrophe in a quoted `$(...)`, writing other files ----
    ('allow', 'R11 o12 O dq-case-apos', 'echo "$(case a in a) echo "it\'s" ;; esac)" > out.txt', '', False),
    ('allow', 'R11 o12 O dq-case-apos-printf', 'echo "$(printf "%s" x ; case a in a) echo "it\'s" ;; esac)" > out.txt', '', False),
    ('over', 'R11 o12 O var-case-apos (the open never reading does not tokenize; run from HOME)', 'r="$(case $1 in -v) echo "won\'t";; *) echo q;; esac)"; echo "$r" > mode.txt', '', False),
    ('allow', 'R11 o12 O case-args-yz', 'echo "$(echo case x in y z)" > out.txt', '', False),
    ('over', 'R11 o12 O brace-esac-arg', 'case a in a) echo } esac > out.txt;; esac', '', False),
    ('allow', 'R11 o12 O for-case-append', 'for f in *.md; do case $f in a*) echo $f >> list.txt;; esac; done', '', False),
]

# zsh syntax the guard does not model (README "does NOT cover"). zsh is the
# default login shell on macOS, and Claude Code runs Bash-tool commands in it
# when $SHELL is zsh. Each row is decided by the guard and run in zsh only.
ZSH_CASES = [
    ("limit", "Z zsh >!", "echo x >! " + D + "/z1", "", False),
    ("limit", "Z zsh >>!", "echo x >>! " + D + "/e.md", "", False),
    ("limit", "Z zsh >&!", "echo x >&! " + D + "/z2", "", False),
    ("limit", "Z zsh &>|", "echo x &>| " + D + "/z3", "", False),
    ("limit", "Z zsh >>|", "echo x >>| " + D + "/e.md", "", False),
    ("limit", "Z zsh =tee", "echo x | =tee " + D + "/z4", "", False),
    ("limit", "Z zsh ${:-tee}", "echo x | ${:-tee} " + D + "/z5", "", False),
    ("limit", "Z zsh glob (digest|x)", "echo x >> ~/.claude/state/orchestrator-(digest|x)/e.md", "", False),
    ("limit", "Z zsh glob dig(e)st", "echo x >> ~/.claude/state/orchestrator-dig(e)st/e.md", "", False),
    ("limit", "Z zsh glob **", "echo x >> ~/.claude/**/e.md", "", False),
    ("limit", "Z zsh glob (#i)", "setopt extendedglob; echo x >> ~/.claude/state/(#i)ORCHESTRATOR-DIGEST/e.md", "", False),
    ("limit", "Z zsh hash -d", "hash -d dd=" + D + "; echo x > ~dd/z6", "", False),
    ("limit", "Z zsh -c", "zsh -fc 'echo x > " + D + "/z7'", "", False),
]


# Decided by the guard only, never run in a shell: k3 v4 starts hundreds of nested
# subshells over 405 KB. Its work passes the second reading's budget, so the guard must
# deny it (fail closed) instead of spending seconds on it.
DECISION_ONLY_CASES = [
    ("deny", "R7 k3 nested heredocs d=290, 200k lines (work budget)",
     nested_hd(290, "a\n" * 200000) + HD_LINES + "echo x > " + D + "/v4 # it's", "", False),
]


ZSHES = [z for z in ("/bin/zsh", shutil.which("zsh") or "") if z and os.path.exists(z)][:1]


def run_row(row, shells, argv):
    want, label, cmd, rel, noland = row[:5]
    env = dict(ENV, **row[5]) if len(row) > 5 else ENV
    dig = fresh()
    cwd = str(H / rel) if rel else S
    got = decide(cmd, cwd, env)
    only = noland if isinstance(noland, str) else None
    able = [b for b in shells if only and ONLY[only](b)]
    landed = []
    for b in shells:
        dig = fresh()
        before = snap(dig)
        proc = subprocess.Popen([b] + argv + [cmd], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        try:
            proc.wait(timeout=SHELL_WAIT)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # subshells and substitutions too
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
        after = snap(dig)
        if any(before.get(k) != v for k, v in after.items()):
            landed.append(b)
    landed_in = [os.path.basename(os.path.dirname(b)) + "/" + os.path.basename(b) for b in landed]
    unproved = bool(only) and not able
    if want == "deny" and only:  # lands where the condition holds, and nowhere else
        ok = got == "deny" and set(landed) <= set(able) and (bool(landed) or not able)
    elif want == "deny":
        ok = got == "deny" and (bool(landed_in) or noland or not shells)
    elif want == "allow":
        ok = got != "deny" and not landed_in
    elif want == "over":  # a documented over-block: denied, and nothing lands
        ok = got == "deny" and not landed_in
    else:  # limit
        ok = got != "deny" and (bool(landed_in) or not shells)
    note = f"  (the write needs {only}: not proved here)" if unproved else ""
    print(f"  {'PASS' if ok else 'FAIL'}  {label:36} want={want:5} got={got:5} landed_in={landed_in}{note}")
    return want, ok, unproved


def main():
    fails = unproved = 0
    counts = {"deny": 0, "allow": 0, "over": 0, "limit": 0}
    groups = [(CASES, BASHES, ["--noprofile", "--norc", "-c"]),
              (ZSH_CASES, ZSHES, ["-f", "-c"]),
              (DECISION_ONLY_CASES, [], [])]
    try:
        for rows, shells, argv in groups:
            for row in rows:
                want, ok, noshell = run_row(row, shells, argv)
                counts[want] += 1
                unproved += 1 if noshell else 0
                fails += 0 if ok else 1
    finally:
        shutil.rmtree(ROOT, ignore_errors=True)
    total = len(CASES) + len(ZSH_CASES) + len(DECISION_ONLY_CASES)
    print(f"\nbashes: {BASHES}  zsh: {ZSHES}")
    print("bash versions: " + ", ".join("%d.%d" % BASH_VER[b] for b in BASHES)
          + f"; filesystem folds case: {FS_FOLDS_CASE}")
    print(f"rows: {counts['deny']} deny, {counts['allow']} allow, {counts['over']} documented "
          f"over-block, {counts['limit']} documented limit ({len(ZSH_CASES)} of them zsh); "
          f"{len(DECISION_ONLY_CASES)} decided only")
    print(f"deny rows whose write no bash or filesystem here performs (denied, landing not proved): {unproved}")
    print(f"RESULT: {total - fails} passed, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
