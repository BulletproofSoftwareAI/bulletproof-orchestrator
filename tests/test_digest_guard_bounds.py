#!/usr/bin/env python3
"""T19 -- the digest write guard's own bounds (README "The hard limit", "Bounds").

The hook must answer inside its 10 s timeout: a PreToolUse hook that times out
does not block the call. These tests pin each bound by a measure that does not
depend on the machine's speed (a stubbed child process, a work counter, a
glob-entry counter, a driven clock), plus generous wall-clock rows.

  B1  the second reading's work budget: a 405 KB command of 290 nested
      heredocs stops at READER_WORK_FACTOR steps per character plus
      READER_WORK_BASE, not later;
  B2  the glob bound: pathname expansion reads at most GLOB_ENTRY_LIMIT
      directory entries per command, then the analysis fails closed;
  B3  a quoted or escaped glob character is literal (bash does not glob it):
      no directory is read for it;
  B4  the in-process clock: past GUARD_TIME_BUDGET_S (driven clock) a command
      with a write is denied and one without is allowed;
  B5  the cheap write check (has_write_text) sees every spelling the main
      reading decodes, and not a descriptor duplication;
  B6  wall clock, generous: the real hook decides the re-verifiers' slowest
      commands (round 7 and round 8) in under 8 s, and denies each;
  B7  the hard limit: the analysis runs in a child process killed after
      CHILD_TIME_LIMIT_S; a command over CMD_SIZE_LIMIT bytes is not analysed;
      without an answer from the child the decision is has_write_text();
  B8  each in-process clock check fires on its own (driven clock);
  B9  wall clock, generous: has_write_text on 1 MB and 5 MB inputs built to
      be slow (digit runs, escapes, quotes, `>&` runs); past CHEAP_SCAN_LIMIT
      `>` or backslashes a text counts as holding a write;
  B10 brace expansion: braces are paired in one pass, and the work bound;
  B11 partly known words: runs of `*` and run-time parts collapse, and the
      pattern bound;
  B12 the second reading under three readings of `case`, `in` and `esac`
      (READING_MODES), sharing one budget; an open command-position reading fails closed.
  B13 the command-position reading alone opens a `case` after each named
      position (`time -p`, `((...))`, `]]`, `}`, `)`, `esac`, `done`, `fi`, ...).
  B14 `}` closes a group only in command position with a group open.
  B15 an operator character inside a plain `${...}` stays part of the word;
      any other `${` (nested command, bash 5.3 `${ cmd; }`, `$${`) keeps its operators.
"""
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUARD = sys.argv[1] if len(sys.argv) > 1 else str(HERE.parent / "hooks" / "digest_write_guard.py")

ROOT = Path(tempfile.mkdtemp(prefix="t19-guard-"))
H = ROOT / "home"
DIG = H / ".claude" / "state" / "orchestrator-digest"
DIG.mkdir(parents=True)
D = "~/.claude/state/" + "orchestrator-digest"
os.environ["HOME"] = str(H)
os.environ.pop("CLAUDE_CONFIG_DIR", None)

spec = importlib.util.spec_from_file_location("guard_t19", GUARD)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

REAL_RUN = subprocess.run


def nested_hd(d, fill):
    out = ""
    for k in range(d):
        out += "cat <<E%d\n$(" % k
    out += "echo " + fill
    for k in reversed(range(d)):
        out += ")\nE%d\n" % k
    return out


HD = "cat <<EOF >/dev/null\ndon't\nEOF\n"
BIG = nested_hd(290, "a\n" * 200000) + HD + "echo x > " + D + "/v4 # it's"


def analyse(cmd, cwd=None):
    """The full analysis in this process, so the module's counters and clock
    can be read and driven. Returns "deny" or "allow"."""
    return g.analyse(cmd, [cwd or str(H)])


def decide_main(cmd):
    """main() in this process, as the hook's parent runs it."""
    data = json.dumps({"session_id": "t19", "cwd": str(H), "hook_event_name": "PreToolUse",
                       "tool_name": "Bash", "tool_input": {"command": cmd}})
    old_in, old_out = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = io.StringIO(data), io.StringIO()
    try:
        g.main()
    except SystemExit:
        pass
    finally:
        out = sys.stdout.getvalue()
        sys.stdin, sys.stdout = old_in, old_out
    return "deny" if '"deny"' in out else "allow"


def decide_hook(cmd):
    """The real hook, as Claude Code runs it; (decision, seconds)."""
    t0 = time.monotonic()
    p = REAL_RUN([sys.executable, "-B", GUARD], cwd=str(H), text=True, capture_output=True,
                 timeout=60, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                  "HOME": str(H), "LANG": "C"},
                 input=json.dumps({"session_id": "t19", "cwd": str(H),
                                   "hook_event_name": "PreToolUse", "tool_name": "Bash",
                                   "tool_input": {"command": cmd}}))
    dt = time.monotonic() - t0
    return ("deny" if '"deny"' in p.stdout else "allow"), dt


results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def raises_time(fn):
    """True when fn() raises _GuardLimit("time") with the clock past the deadline."""
    real_clock = g._clock
    g._clock = lambda: 100.0
    g._deadline[0] = 0.0
    try:
        fn()
    except g._GuardLimit as e:
        return str(e) == "time"
    finally:
        g._clock = real_clock
        g._deadline[0] = None
    return False


try:
    # B1: the work budget stops the 405 KB nested heredoc at its bound.
    budget = g._Budget(len(BIG))
    start = budget.left
    reason = None
    try:
        g._deadline[0] = None
        r = g._Reread(BIG, budget)
        r.unquoted(0)
    except g._ReaderLimit as e:
        reason = str(e)
    spent = start - budget.left
    check("B1 405 KB nested heredoc: the reading stops on its work budget",
          reason == "work", f"reason={reason}")
    check("B1 work spent stays within READER_WORK_FACTOR*len + READER_WORK_BASE (4 per char + 200,000)",
          g.READER_WORK_FACTOR == 4 and g.READER_WORK_BASE == 200_000
          and spent <= 4 * len(BIG) + 200_000 + 4096,  # one step may spend a whole line
          f"spent={spent} len={len(BIG)}")

    # B2: the glob bound, against a tree built here (30 x 30 directories).
    tree = ROOT / "tree"
    for a in range(30):
        for b in range(30):
            (tree / ("a%02d" % a) / ("b%02d" % b)).mkdir(parents=True)
    check("B2 GLOB_ENTRY_LIMIT is 20,000", g.GLOB_ENTRY_LIMIT == 20_000, g.GLOB_ENTRY_LIMIT)
    saved = g.GLOB_ENTRY_LIMIT
    g.GLOB_ENTRY_LIMIT = 500
    try:
        g._GLOB_WORK.update(entries=0, calls=0)
        hit = None
        try:
            g._glob_hits(str(tree) + "/*/*/nomatch", [str(H)])
        except g._GuardLimit as e:
            hit = str(e)
        check("B2 a glob reading more than GLOB_ENTRY_LIMIT entries stops (glob bound)",
              hit == "glob" and g._GLOB_WORK["entries"] == g.GLOB_ENTRY_LIMIT + 1,
              f"limit={hit} entries={g._GLOB_WORK['entries']}")
        cmd = "echo a | tee " + str(tree) + "/*/*/nomatch " + "/tmp/t19-other.log"
        check("B2 past the glob bound a command with a write is denied (fail closed)",
              analyse(cmd) == "deny", f"entries={g._GLOB_WORK['entries']}")
        g._GLOB_WORK.update(entries=0, calls=0)
        small = g._glob_hits(str(tree) + "/a0*/b01", [str(H)])
        check("B2 a glob under the bound still finds its matches",
              len(small) == 10 and g._GLOB_WORK["entries"] <= 500, f"hits={len(small)}")
    finally:
        g.GLOB_ENTRY_LIMIT = saved

    # B3: quoted glob characters are literal: no directory entry is read.
    for name, word in (("single quotes", "'" + str(tree) + "/*/*/nomatch'"),
                       ("double quotes", '"' + str(tree) + '/*/*/nomatch"'),
                       ("backslashes", str(tree) + "/\\*/\\*/nomatch")):
        d = analyse("echo a | tee " + word + " " + D + "/g")
        check(f"B3 quoted glob ({name}) reads no directory; the digest word is still denied",
              d == "deny" and g._GLOB_WORK["entries"] == 0 and g._GLOB_WORK["calls"] == 0,
              f"decision={d} entries={g._GLOB_WORK['entries']} calls={g._GLOB_WORK['calls']}")
    d = analyse("echo a | tee '" + str(tree) + "/*/*/nomatch' /tmp/t19-other.log")
    check("B3 quoted glob, no digest word: allowed", d == "allow", d)
    (tree / "x*y").mkdir()
    word = str(tree) + "/x" + g._QUOTED_GLOB["*"] + "?"  # `x'*'?`: a literal `*`, then a glob `?`
    got = g._glob_hits(word, [str(H)])
    check("B3 a quoted glob character next to an unquoted one matches literally",
          got == [str(tree / "x*y")], f"hits={got}")
    os.symlink(str(DIG), str(H / "L*"))
    d = analyse("echo x > ~/'L*'/f")
    check("B3 a quoted `*` in a symlink's name is followed literally into the digest",
          d == "deny", d)

    # B4: the in-process clock, driven (each reading advances it 10 s).
    real_clock = g._clock
    ticks = [0.0]

    def fake_clock():
        ticks[0] += 10.0
        return ticks[0]
    g._clock = fake_clock
    try:
        d1 = analyse("echo hi > /tmp/t19-elsewhere.log; echo a; echo b")
        d2 = analyse("echo hi; echo a; ls")
    finally:
        g._clock = real_clock
    check("B4 past GUARD_TIME_BUDGET_S a command with a write is denied", d1 == "deny", d1)
    check("B4 past GUARD_TIME_BUDGET_S a command with no write is allowed", d2 == "allow", d2)
    check("B4 the in-process budget is 2 s, before the 3 s hard limit",
          g.GUARD_TIME_BUDGET_S == 2.0 and g.GUARD_TIME_BUDGET_S < g.CHILD_TIME_LIMIT_S)

    # B5: the cheap check decodes what the main reading decodes.
    for spelling in ("tee", "t\\\nee", "$'\\x74'ee", "t$'\\145'e", "$'\\u0074ee'",
                     "'t'\"ee\"", "te\\e", "TEE", "/usr/bin/tee", '$"tee"', "$'tee'",
                     "$'\\164'ee", "$'\\x74\\x65\\x65'", "$'\\U00000074'ee", "$'t'$'e'e",
                     "t$''ee", "\\tee", "TeE"):
        check(f"B5 has_write_text finds {spelling!r}",
              g.has_write_text("echo a | " + spelling + " f"))
    for spelling in ("> f", ">> f", "&> f", "{fd}> f", "3<> f", ">(cat)", ">&f", ">& f",
                     "$'\\x3e' f"):
        check(f"B5 has_write_text finds the redirect {spelling!r}",
              g.has_write_text("echo a " + spelling))
    for text in ("cat tee.log", "ls my-tee", "echo a.tee", "x-tee-y"):
        check(f"B5 has_write_text: `tee` next to `.` or `-` counts ({text!r}, README)",
              g.has_write_text(text))
    for text in ("ls 2>&1 | grep x", "echo steep tees", "a 2>&- b", "x >& 2", "x >&2; y 1>&2",
                 "printf '\\n\\n\\n'", "echo \\\\\\\\\\\\", "cat < f"):
        check(f"B5 has_write_text: {text!r} holds no write", not g.has_write_text(text))

    # B6: the real hook, wall clock, generous bound.
    words = " ".join("'" + "/*" * 5 + "/nomatch%d'" % j for j in range(20))
    unq = " ".join("/*" * 5 + "/nomatch%d" % j for j in range(10))

    def deepbrace(n):
        return "{" * n + "}" * n
    slow = [("20 quoted /*/*/*/*/* tee words", "echo a | tee " + words + " " + D + "/g20 >/dev/null"),
            ("10 unquoted /*/*/*/*/* tee words", "echo a | tee " + unq + " " + D + "/g10 >/dev/null"),
            ("405 KB nested heredoc", BIG),
            ("deep braces 5,000 (analysed)", "echo x | tee " + deepbrace(5000) + " " + D + "/b5k >/dev/null"),
            ("deep braces 30,000", "echo x | tee " + deepbrace(30000) + " " + D + "/b30k >/dev/null"),
            ("150,000 stars", "echo x | tee ${UNSET_Q}" + "*" * 150000 + " " + D + "/s >/dev/null"),
            ("50,000 run-time parts", "echo x | tee " + "$U" * 50000 + " " + D + "/u >/dev/null"),
            ("100,000 digits after a heredoc", HD + "echo " + "1" * 100000 + " >/dev/null; echo x > " + D + "/d"),
            ("100,000 digits, open backtick", "echo " + "1" * 100000 + " >/dev/null; echo x > " + D + "/o\necho `"),
            ("1 MB token", "echo " + "a" * 1000000 + " >/dev/null; echo x > " + D + "/h"),
            ("150,000 words", "echo " + "a " * 150000 + ">/dev/null; echo x > " + D + "/w"),
            ("20,000 redirects", "; ".join("echo a > /dev/null/n%d" % k for k in range(20000)) + "; echo x > " + D + "/r"),
            ("5 MB of escapes", "echo " + "\\x7" * 1700000 + " | tee " + D + "/e")]
    for name, cmd in slow:
        d, dt = decide_hook(cmd)
        check(f"B6 hook decides {name} in < 8 s and denies", d == "deny" and dt < 8.0,
              f"{d} in {dt:.2f}s")

    # B7: the hard limit, with the child process stubbed.
    calls = []

    def stub(rc=0, out="", exc=None):
        def run(argv, **kw):
            calls.append((argv, kw))
            if exc is not None:
                raise exc
            return subprocess.CompletedProcess(argv, rc, out, "")
        return run
    W, N = "echo hi > /tmp/t19-x.log", "echo hi; ls"
    try:
        for name, fake in (("killed at the time limit", stub(exc=subprocess.TimeoutExpired("x", 3.0))),
                           ("crashed", stub(rc=1)),
                           ("answered nonsense", stub(out="maybe\n")),
                           ("could not start", stub(exc=OSError("no python")))):
            subprocess.run = fake
            del calls[:]
            dw, dn = g.decide_bash(W, [str(H)]), g.decide_bash(N, [str(H)])
            check(f"B7 child {name}: deny with a write, allow without (has_write_text)",
                  dw is True and dn is False and len(calls) == 2, f"write={dw} none={dn}")
        argv, kw = calls[0]
        check("B7 the child is this script with --analyse, killed after CHILD_TIME_LIMIT_S = 3 s",
              argv[0] == sys.executable and argv[-2:] == [os.path.abspath(GUARD), g.ANALYSE_FLAG]
              and kw.get("timeout") == g.CHILD_TIME_LIMIT_S == 3.0,
              f"argv={argv[-2:]} timeout={kw.get('timeout')}")
        check("B7 the child gets the command and the cwds on stdin",
              json.loads(kw.get("input", "{}")) == {"command": W, "cwds": [str(H)]})
        subprocess.run = stub(rc=1, out="allow\n")
        check("B7 a child that exits non-zero is not believed, even saying allow (write: deny)",
              g.decide_bash(W, [str(H)]) is True)
        subprocess.run = stub(rc=2, out="deny\n")
        check("B7 a child that exits non-zero is not believed, even saying deny (no write: allow)",
              g.decide_bash(N, [str(H)]) is False)
        subprocess.run = stub(out="allow\n")
        check("B7 the child's answer is the decision (allow)", g.decide_bash(W, [str(H)]) is False)
        subprocess.run = stub(out="deny\n")
        check("B7 the child's answer is the decision (deny)", g.decide_bash(N, [str(H)]) is True)
        check("B7 main() denies on the child's deny", decide_main(N) == "deny")
        subprocess.run = stub(out="allow\n")  # a child, if one ran, would allow
        del calls[:]
        big_w = "echo " + "a" * g.CMD_SIZE_LIMIT + " > /tmp/t19-x.log"
        big_n = "echo " + "a" * g.CMD_SIZE_LIMIT
        wide = "echo " + "é" * (g.CMD_SIZE_LIMIT // 2) + " > /tmp/t19-x.log"
        check("B7 CMD_SIZE_LIMIT is 16 KB", g.CMD_SIZE_LIMIT == 16 * 1024)
        check("B7 over CMD_SIZE_LIMIT: no child; deny with a write, allow without",
              g.decide_bash(big_w, [str(H)]) is True and g.decide_bash(big_n, [str(H)]) is False
              and len(calls) == 0)
        check("B7 the size cap counts UTF-8 bytes, not characters",
              len(wide) < g.CMD_SIZE_LIMIT and g.decide_bash(wide, [str(H)]) is True
              and len(calls) == 0)
        subprocess.run = stub(out="allow\n")
        at = "echo " + "a" * (g.CMD_SIZE_LIMIT - len("echo  > /tmp/t19-x.log")) + " > /tmp/t19-x.log"
        g.decide_bash(at, [str(H)])
        check("B7 at exactly CMD_SIZE_LIMIT bytes the child still runs",
              len(at.encode()) == g.CMD_SIZE_LIMIT and len(calls) == 1)
    finally:
        subprocess.run = REAL_RUN
    # The real child: it answers, and it is really killed at the limit.
    check("B7 real child: a write elsewhere is allowed by the analysis",
          g.decide_bash(W, [str(H)]) is False)
    saved = g.CHILD_TIME_LIMIT_S
    g.CHILD_TIME_LIMIT_S = 0.001  # no Python starts in 1 ms: the child is killed
    try:
        check("B7 real child killed at the limit: the cheap check decides (deny)",
              g.decide_bash(W, [str(H)]) is True)
        check("B7 real child killed at the limit: no write, allowed",
              g.decide_bash(N, [str(H)]) is False)
    finally:
        g.CHILD_TIME_LIMIT_S = saved

    # B8: each in-process clock check fires on its own.
    def spend_many():
        b = g._Budget(1000)
        for _ in range(5000):
            b.spend(1)
    check("B8 the second reading's work loop checks the clock", raises_time(spend_many))
    check("B8 the token loop checks the clock", raises_time(lambda: g.bash_targets("echo " + "a " * 1500)))
    real_brace = g.brace_expand
    g.brace_expand = lambda w: [w]
    try:
        check("B8 each word alternative checks the clock",
              raises_time(lambda: g.word_hits_digest("/tmp/t19-y1", [str(H)])))
    finally:
        g.brace_expand = real_brace
    check("B8 brace expansion checks the clock", raises_time(lambda: g.brace_expand("{a,b}")))
    g._GLOB_WORK.update(entries=0, calls=0)
    check("B8 the glob walk checks the clock",
          raises_time(lambda: g._glob_hits(str(tree) + "/*/*/nomatch", [str(H)])))
    check("B8 each reading of the command checks the clock",
          raises_time(lambda: g.check_bash("", [str(H)])))
    check("B8 matching a partly known word checks the clock",
          raises_time(lambda: g._matches_dir("/a*", "/x/y", True)))

    # B9: the cheap check is linear: 1 MB and 5 MB inputs built to be slow.
    shapes = {"digits": "1", "dup runs": ">&1 ", "open $'": "$'", "backslashes": "\\",
              "hex escapes": "\\x7", "U escapes": "\\U0000007", "quotes": "'\"", "te": "te"}
    for name, unit in shapes.items():
        times = []
        for mb in (1, 5):
            text = (unit * (mb * 1_000_000 // len(unit) + 1))[:mb * 1_000_000]
            t0 = time.monotonic()
            g.has_write_text(text)
            times.append(time.monotonic() - t0)
        check(f"B9 has_write_text on {name}: 1 MB and 5 MB each in < 6 s",
              max(times) < 6.0, "1MB %.2fs 5MB %.2fs" % tuple(times))
    lim = g.CHEAP_SCAN_LIMIT
    for name, unit in (("escapes", "\\x7"), ("`>&` runs", ">&1 ")):
        text = unit * lim
        text += "a" * (5_000_000 - len(text))
        t0 = time.monotonic()
        g.has_write_text(text)
        dt = time.monotonic() - t0
        check(f"B9 has_write_text on 5 MB holding CHEAP_SCAN_LIMIT {name} in < 6 s",
              dt < 6.0, "%.2fs" % dt)
    check("B9 CHEAP_SCAN_LIMIT is 100,000", lim == 100_000)
    check("B9 more than CHEAP_SCAN_LIMIT backslashes count as a write",
          g.has_write_text("echo " + "\\n" * (lim + 1)) and not g.has_write_text("echo " + "\\n" * lim))
    check("B9 more than CHEAP_SCAN_LIMIT `>` count as a write",
          g.has_write_text("ls" + " 2>&1" * (lim + 1)) and not g.has_write_text("ls" + " 2>&1" * lim))

    # B10: brace expansion.
    deep = "{" * 20000 + "}" * 20000
    t0 = time.monotonic()
    got = g.brace_expand(deep)
    dt = time.monotonic() - t0
    check("B10 20,000 nested plain braces: one pass, no expansion, in < 3 s",
          got == [deep] and dt < 3.0, "%.2fs" % dt)
    check("B10 brace expansion still expands", sorted(g.brace_expand("a{b,c}d{1..2}")) ==
          ["abd1", "abd2", "acd1", "acd2"])
    check("B10 BRACE_WORK_LIMIT is 1,000,000 characters", g.BRACE_WORK_LIMIT == 1_000_000)
    check("B10 past the brace work bound the word is not expanded (denied)",
          g.brace_expand("{a,b}" * 12 + "x" * 300) is None
          and len(g.brace_expand("{a,b}" * 12)) == 4096)

    # B11: partly known words.
    check("B11 a run of `*` is one pattern part",
          g._pattern_tokens("*" * 150000 + "/x", True) == [("STAR",), ("L", "/"), ("L", "x")])
    check("B11 run-time parts and `*` in a run are one ANY part",
          g._pattern_tokens(g.ANY * 50000 + "*" + g.ANY, True) == [("ANY",)])
    check("B11 PATTERN_TOKEN_LIMIT is 4,096", g.PATTERN_TOKEN_LIMIT == 4096)
    lim = None
    try:
        g._matches_dir("/" + "a*" * 3000, "/a/b", True)
    except g._GuardLimit as e:
        lim = str(e)
    check("B11 past the pattern bound the analysis stops (fail closed)", lim == "pattern", lim)
    check("B11 under the bound a word still matches",
          g._matches_dir("/x/orch*", "/x/orchestrator-digest", True) is True)
    # B12: the second reading runs under three readings of `case`, `in` and `esac`.
    CBQ = 'case a in a) echo "\'" ;; esac'
    tail = ' >/dev/null; echo x > /tmp/t19-u # \''
    x_arg = 'echo "$(echo ' + CBQ + ')"' + tail          # `case` as an argument
    x_cmd = 'echo "$(' + CBQ + ')"' + tail                # `case` in command position
    x_mix = 'echo "$(' + CBQ + ')"; echo "$(echo ' + CBQ + ')"' + tail  # both, in that order
    check("B12 READING_MODES are model, always, never",
          g.READING_MODES == ("model", "always", "never"))
    texts = {}
    for mode in g.READING_MODES:
        b = g._Budget(len(x_mix))
        b.mode = mode
        r = g._Reread(x_mix, b)
        texts[mode] = r.unquoted(0)[0]
    check("B12 the three readings of a command with both kinds of `case` differ",
          len(set(texts.values())) == 3, repr(texts)[:120])
    check("B12 strip_heredocs_all returns every distinct reading",
          sorted(g.strip_heredocs_all(x_mix)) == sorted(texts.values()))
    check("B12 `case` as an argument: the always reading is among the readings",
          len(g.strip_heredocs_all(x_arg)) == 2)
    check("B12 `case` in command position: the never reading is among the readings",
          len(g.strip_heredocs_all(x_cmd)) == 2)
    def limit_of(cmd):
        try:
            return g.strip_heredocs_all(cmd)
        except g._ReaderLimit as e:
            return "limit:" + str(e)
    got = limit_of('case a in a) echo esac > /tmp/t19-o;; esac')
    check("B12 a construct the command-position reading leaves open fails closed",
          got == "limit:open", got)
    x_open = 'echo "$(echo case a in x)" > /tmp/t19-o'
    got = limit_of(x_open)
    b_open = g._Budget(len(x_open))
    b_open.mode = "always"
    t_open = g._Reread(x_open, b_open).unquoted(0)[0]
    check("B12 one the always reading leaves open is checked as a text, not failed closed",
          b_open.open and isinstance(got, list) and t_open in got, got)
    x_esac = 'echo "$(case a in a) echo esac;; b) echo "\'" ;; esac)"' + tail
    b_esac = g._Budget(len(x_esac))
    b_esac.mode = "always"
    t_esac = g._Reread(x_esac, b_esac).unquoted(0)[0]
    check("B12 the always reading reads an argument `esac` as a word (the case stays open)",
          not b_esac.open and t_esac == 'echo "' + g.ANY + '"' + tail, t_esac[:90])
    budget_seen = []
    real_budget = g._Budget

    class Spy(real_budget):
        def __init__(self, length):
            super().__init__(length)
            budget_seen.append(self)
    g._Budget = Spy
    try:
        g.strip_heredocs_all("echo a")
    finally:
        g._Budget = real_budget
    check("B12 the three readings share one budget of three times a reading's work",
          len(budget_seen) == 1 and budget_seen[0].left + budget_seen[0].spent
          == 3 * (4 * len("echo a") + 200_000), len(budget_seen))

    # B13: the command-position reading on its own reads a `case` after each named
    # position as bash does (the whole `"$(...)"` one run-time part, the same text as
    # the always reading, nothing left open), so it does not lean on the other two.
    def reading(cmd, mode):
        b = g._Budget(len(cmd))
        b.mode = mode
        text = g._Reread(cmd, b).unquoted(0)[0]
        return text, b.open
    for label, body in (
            ("after `time -p`", "time -p " + CBQ),
            ("after `((...))` then", "if ((1)) then " + CBQ + "; fi"),
            ("after `]]` then", "if [[ a ]] then " + CBQ + "; fi"),
            ("after `}` then", "if { true; } then " + CBQ + "; fi"),
            ("after `)` then", "if (true) then " + CBQ + "; fi"),
            ("after `esac` then", "if case b in b) true;; esac then " + CBQ + "; fi"),
            ("after `esac` (no `;;`) then", "if case b in b) true; esac then " + CBQ + "; fi"),
            ("after `done` then", "if for i in 1; do :; done then " + CBQ + "; fi"),
            ("after `fi` then", "if if true; then :; fi then " + CBQ + "; fi"),
            ("after `for ((...))` {", "for ((i=0;i<1;i++)) { " + CBQ + "; }"),
            ("after `while ((...))` do", "while ((0)) do " + CBQ + "; done"),
            ("after `function my-f` {", "function my-f { " + CBQ + "; }"),
            ("after `function .f` (no brace)", "function .f " + CBQ)):
        cmd = 'echo "$(' + body + ')"' + tail
        model, opened = reading(cmd, "model")
        check("B13 the command-position reading opens a `case` " + label,
              not opened and model == 'echo "' + g.ANY + '"' + tail
              and model == reading(cmd, "always")[0], (opened, model[:90]))

    # B14: `}` closes a group only in command position with a group open.
    x_b = 'echo $(echo } case x in y) > /tmp/t19-b'
    check("B14 `}` as an argument leaves the next word an argument",
          reading(x_b, "model") == (x_b, False), reading(x_b, "model"))
    check("B14 `}` in command position with no group open gives up",
          reading("echo a; } ; echo b > /tmp/t19-b", "model")[1] is True)
    check("B14 a `}` operand inside `[[ ... ]]` or an array is a word",
          reading("[[ a && } ]] && echo x > /tmp/t19-b", "model")[1] is False
          and reading("x=(a\n})", "model")[1] is False)
    check("B14 a closed group no longer counts: a second `}` gives up",
          reading("{ true; } ; } ; echo b > /tmp/t19-b", "model")[1] is True)
    check("B14 a `}` that closes a group puts the next word in command position",
          reading('echo "$({ true; } && ' + CBQ + ')"' + tail, "model")
          == ('echo "' + g.ANY + '"' + tail, False))
    check("B14 an `esac` argument after `}` inside a case gives up (bash keeps the case open)",
          reading('case a in a) echo } esac;; b) echo x;; esac', "model")[1] is True)
    # An `esac` that ends a case puts the next word in command position in the
    # model AND the always reading: the `}` after it closes the group, so a
    # second `}` has no group to close (bash 5.3 and 3.2 reject it).
    for mode in ("model", "always"):
        check("B14 " + mode + " reading: `}` after an `esac` that ends a case closes the group",
              reading("{ case a in a) echo in;; esac }; echo b > /tmp/t19-b", mode)[1] is False
              and reading("{ case a in a) echo in;; esac } ; } ; echo b > /tmp/t19-b", mode)[1] is True)

    # B15: an operator character inside `${...}` is part of the word.
    for cmd, want in (("echo x > ${HOME//<</x}/f", ["${HOME//<</x}/f"]),
                      ("echo x > ${HOME//</x}/f", ["${HOME//</x}/f"]),
                      ("echo x > ${HOME//>/x}/f", ["${HOME//>/x}/f"]),
                      ("echo x | tee ${HOME//<</x}/f", ["${HOME//<</x}/f"]),
                      ("echo '${a<b}' > f; echo x >${x:-a|b}", ["f", "${x:-a|b}"]),
                      ("echo ${HOME} ${a:-${b}} > f; echo x>g", ["f", "g"])):
        got = g.bash_targets(cmd)
        check("B15 bash_targets keeps `${...}` whole: " + cmd, got == want, got)
    check("B15 text outside `${...}` is left alone",
          g.mark_param_punct("a<b; '${c<d}' \\${e>f}") == "a<b; '${c<d}' \\${e>f}")
    # A `${` that holds a nested command, bash 5.3's `${ cmd; }` / `${| cmd; }`,
    # the `{` after `$$`, one in a comment or in `$'...'`: operators stay
    # operators, so the glued write inside is still read as a redirection.
    for cmd, want in (("echo ${x:-$(echo y>f1)}", ["f1"]),
                      ("echo ${x:-`echo y>f2`}", ["f2`}"]),
                      ("cat ${x:-<(echo y>f3)}", ["f3"]),
                      ("echo ${ echo y>f4;}", ["f4"]),
                      ("echo ${|echo>f5;}", ["f5"]),
                      ("echo $${x;echo>f6}", ["f6}"]),
                      ("echo a # ${\necho y>f7 }", ["f7"]),
                      ("echo $'\\'${' \\';echo y>f8;echo }", ["f8"])):
        got = g.bash_targets(cmd)
        check("B15 a `${` that is not a plain parameter keeps its operators: " + repr(cmd),
              got == want, got)
finally:
    subprocess.run = REAL_RUN
    shutil.rmtree(ROOT, ignore_errors=True)

fails = results.count(False)
print(f"\nRESULT: {len(results) - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
