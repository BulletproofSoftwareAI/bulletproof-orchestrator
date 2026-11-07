#!/usr/bin/env python3
"""PreToolUse hook: steer direct digest writes to the sanitizing chokepoint.

WHY THIS EXISTS (OQ-4)
----------------------
`orchestrator_digest_append.py` is the sole *intended* writer of the findings
digest. It validates the session id (H-3), parses and re-asserts the bullet caps
after sanitizing (C-2b), strips injected control characters / headings / fences /
provenance markers, and **mints** the provenance marker rather than accepting one
from input (C-2a).

All of that is reachable only if the orchestrator chooses to call the script.
Nothing compelled it to. A plain `Write` to the digest path bypassed every
control, which meant the guarantee rested on an LLM's discipline -- the exact
failure class this design already hit twice (a hard guard that silently did
nothing, and a rule delivered via a README that bound nobody).

Three options were weighed -- accept the residual, add one narrow block, or
drop the digest -- and the narrow block was chosen. This hook is that block, and
nothing more: it denies the common direct writes to ONE directory (best effort,
see SCOPE). It does not gate normal work.

SCOPE: BEST EFFORT, NOT A SECURITY BOUNDARY
------------------------------------------
This guard is a speed bump against an ACCIDENTAL direct write to the digest by
the model. It is not a security boundary: a command that sets out to write the
digest can, in the ways listed under NOT COVERED. Commands are read with bash
semantics; zsh is not modelled, although zsh is the default login shell on
macOS and Claude Code runs Bash-tool commands in it when $SHELL is zsh.

Denies, for the digest directory only:
  - Write / Edit / NotebookEdit whose target path is inside it
  - Bash commands redirecting into it (`>`, `>>`, `>|`, `&>`, `&>>`, `>&`,
    `<>`, any of them fd-prefixed, also when glued to a control operator as
    in `;>` or `&&>`, and inside an UNQUOTED `$(...)` or backticks) or
    passing it to `tee` (spelled `tee`, `/path/tee`, quoted, any case; any
    argument up to the end of the tee command, past redirections and process
    substitutions; every word inside an unquoted `tee $(...)`)
  - the same forms behind a heredoc body or a nested substitution: every
    command is also read the way bash's parser reads it (strip_heredocs,
    _Reread): heredoc bodies taken out (`<<WORD`, `<<-`, quoted, `$'..'`
    words, several per line, inside `$(...)`, backticks and arithmetic),
    the substitutions of unquoted bodies kept, and `$(...)`, backticks and
    quote-holding `${...}` inside double quotes made run-time parts, so a
    quote there cannot pair with a later quote and hide the write. It tracks
    `case ... esac`, `$((cmd)...)` and old-style backticks (README "Heredocs
    and nested quotes" says exactly what is modelled). It runs three times,
    once per READING_MODES entry: `case` read as the reserved word only in
    command position, wherever it appears, and never (`esac` and `in` as the
    command-position reading reads them, `}` closing a group only in command
    position with one open); the command is checked on every reading
    (strip_heredocs_all). Past the readings' shared bounds (READER_NEST_LIMIT,
    one work budget for all three, Python's recursion limit), with a quote,
    substitution or arithmetic still open at the end of the text it sits in in
    the command-position reading, with a word where bash versions disagree
    (`coproc`, `time --`, `echo esac` in a case), with a `}` in command
    position and no group open,
    past GLOB_ENTRY_LIMIT, PATTERN_TOKEN_LIMIT or GUARD_TIME_BUDGET_S, a
    command whose text holds a write (has_write_text) is denied: fail closed.
    Other constructs are read as shlex reads them
  - Bash commands shlex cannot tokenize, when they hold a write and a word
    that could name the digest or a path under the state directory
    (untokenizable_hits: fail closed)

HARD LIMIT: the analysis runs in a child process (this script with
ANALYSE_FLAG) that main() kills after CHILD_TIME_LIMIT_S; a command over
CMD_SIZE_LIMIT bytes is not analysed. Without an answer from the child, the
hook denies when has_write_text() (linear in the command's length) finds a
write, and allows otherwise. So the hook answers well inside its own 10 s
timeout, past which Claude Code would not block the call.

Paths are compared case-insensitively, because the default filesystems on
macOS (APFS) and Windows (NTFS) are, and there a case variant of the path names
the real digest directory. A redirect or `tee` word is read as bash reads it:
quote removal (incl. ANSI-C `$'...'` and backslash-newline, see
shell_normalise), brace expansion, tilde and parameter expansion against the
hook's environment and the session cwd (`${VAR:-w}`, `${VAR%p}`, `~+`, `$PWD`,
...), then pathname expansion with `*`, `?` and simple `[...]` classes
(word_hits_digest). A part that cannot be resolved is treated as any text
(_matches_dir).

NOT COVERED (allowed, and the write lands; each pinned by a `limit` row in
tests/test_digest_guard_live.py):
  - a write inside a DOUBLE-QUOTED command substitution, `"$(...)"` or
    "`...`"
  - bracket-expression globs: `[[:class:]]`, `[^x]`, `[[=x=]]`, `[[.x.]]`
  - zsh-specific syntax: `>!`, `>>!`, `>&!`, `&>|`, `>>|`, `=cmd`, `${:-x}`,
    `(a|b)` and `dig(e)st` globs, `**`, `(#i)`, `hash -d` named directories
  - `tee` reached by a glob or brace spelling (`te?`, `t[e]e`, `te{e,}`,
    `{t,}ee`), a variable or parameter (`$T`, `${x:-tee}`, `t${x}ee`) or a
    command substitution as the command name (`$(echo tee)`)
  - eval-like forms: `bash -c`, `sh -c`, `zsh -c`, `eval`, `source <(...)`,
    array-subscript evaluation (`printf -v`, `declare`, `let`, `[[ -v ]]`)
  - `cd` / `pushd` / `$OLDPWD` / `~-` / `$PWD` after a directory change in the
    same command
  - a known variable reassigned by the command (`HOME=...; > $HOME/...`), and
    a whole path component in a variable the command sets
  - targets known only at run time (`> $(echo ...)`, backticks, `tee "$(...)"`)
  - a symlink made by the same command; extended globs it enables
  - other writers: `cp`, `mv`, `dd`, `install`, `sed -i`, `touch`, an
    interpreter's own file I/O (`python3 -c`)

KNOWN OVER-BLOCKS (denied, nothing written to the digest): any word `tee`
makes the later words of its command count (`grep -c tee <digest>/e.md`);
every word inside an unquoted `tee $(...)` counts; an untokenizable command
(heredoc with an unpaired apostrophe) that writes ANY file under the state
directory, or that writes elsewhere and names the digest; any `>` (also
`$((3 > 2))`) with the cwd inside the digest; a quoted `~`; a word over the
bounds; a command over CMD_SIZE_LIMIT, whose analysis does not answer in
CHILD_TIME_LIMIT_S, past the second reading's bounds, with a construct left
open or a word where bash versions disagree (`coproc`, `time --`), past the
glob or pattern bound or past the in-process clock, whose text holds any
write (also `> /dev/null`, `tee` in a word such as `tee.log`, or more than
CHEAP_SCAN_LIMIT `>` or backslashes);
heredoc body text that spells a write into the digest (the command is also
read as written); a run-time word with literal text of the name between
run-time parts (`> ${A}/${B}-${B}.log`).

The Bash test tokenizes the command (`bash_targets`) instead of pattern-matching
it, so a command that only *mentions* the digest path -- a quoted JSON payload,
a doc example, a grep -- is allowed. An earlier regex-only version denied those,
and blocked a legitimate diagnostic.

It does NOT interfere with `orchestrator_digest_append.py`, which writes via
Python file I/O rather than the Write tool and so never reaches a PreToolUse
matcher.

FAIL OPEN
---------
An unparseable payload or an unexpected shape allows the call. A guard that
wedges the session is worse than the gap it closes. An error inside the
analysis of a Bash command (the child process) falls back to the HARD LIMIT
rule: deny only when the command's text holds a write.
"""

import fnmatch
import glob
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path


def claude_config_dir() -> Path:
    """Claude Code's config directory: `$CLAUDE_CONFIG_DIR` when set, else `~/.claude`.

    Every state path this plugin touches lives under it, so a user who relocates
    Claude Code's config directory relocates the orchestrator state with it.
    """
    configured = (os.environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return Path(os.path.expanduser(configured)) if configured else Path.home() / ".claude"


def display_path(p: Path) -> str:
    """`p` as an operator would type it: `~/...` under $HOME, else absolute.

    Control characters are dropped and the length is capped, because this string
    is the one environment-derived value that reaches model-visible text.
    """
    try:
        text = "~/" + str(Path(p).relative_to(Path.home()))
    except ValueError:
        text = str(p)
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:240]

DIGEST_DIR = claude_config_dir() / "state" / "orchestrator-digest"
# The chokepoint ships next to this guard, both in the plugin (hooks/) and in
# the optional managed install (install.sh copies all five scripts together).
CHOKEPOINT = display_path(
    Path(os.path.abspath(__file__)).parent / "orchestrator_digest_append.py")

WRITE_TOOLS = {"Write", "Edit", "NotebookEdit"}

# Characters shlex (punctuation_chars) groups into operator tokens. A newline is
# one of them, because in bash it ends a command just as `;` does.
_PUNCT = "();<>|&\n"
# Bash's control and redirection operators, longest first. shlex returns a RUN
# of punctuation as one token, so `echo x;>f` arrives as `;>`, `true&&>f` as
# `&&>` and `(>f)` as `(>`; split_operators() cuts such a run the way bash's
# lexer does, longest operator first.
_OPERATORS = (";;&", "&>>", "<<<", ";;", ";&", "&&", "||", "|&", ">>", ">|",
              ">&", "&>", "<<", "<>", "<&", ";", "&", "|", ">", "<", "(", ")",
              "\n")
# Operators that open their operand as a file for writing (an fd prefix such
# as the `2` in `2>` is a separate word token). `<` is input and is not a
# write, so it is deliberately absent; `<>` opens read-write and creates the
# file.
REDIRECT_OPS = (">", ">>", ">|", "&>", "&>>", "<>")
# `>&` (and `n>&`) duplicates a descriptor when its operand is a digit or `-`,
# and otherwise redirects stdout and stderr into the named file.
DUP_OPS = (">&",)
# Input redirections: their operand is not written, and it is not a tee file.
INPUT_OPS = ("<", "<<", "<<<", "<&")
# Tokens that end a simple command, so a following word is not a tee argument.
COMMAND_BREAKS = (";;&", ";;", ";&", "&&", "||", "|&", ";", "&", "|", "(", ")", "\n")
_OPERATOR_SET = set(_OPERATORS)

# has_write_text(): the `tee` word in a reading of the text, case-folded, with
# no letter, digit or `_` on either side. No quantifier, so each position costs
# at most five character tests: the search is linear in the text.
_TEE_RE = re.compile(r"(?<![a-z0-9_])tee(?![a-z0-9_])")
# A text with more than this many `>` or backslashes counts as holding a write
# (has_write_text), without reading each one.
CHEAP_SCAN_LIMIT = 100_000
_UNQUOTE = str.maketrans("", "", "\\'\"")
# Characters that may end the operand of a descriptor duplication (`2>&1`).
_DUP_END = frozenset(" \t\n;&|()<>")

DENY_MSG = (
    "BLOCKED: direct writes to the findings digest are not permitted.\n"
    "\n"
    "The digest is written by exactly one program, which sanitizes untrusted "
    "agent text, re-asserts the bullet caps after sanitizing, validates the "
    "session id, and mints the provenance marker itself so a forged "
    "'[verified]' in agent output cannot survive.\n"
    "\n"
    f"Use the chokepoint instead:\n"
    f"  printf '%s' \"$DIGEST_BLOCK\" | python3 {CHOKEPOINT} \\\n"
    f"      --session <session_id> --agent <scout|verifier|worker> \\\n"
    f"      --task <slug> --provenance <relayed|unverified>\n"
    "\n"
    "This guard covers one directory only and does not restrict any other path."
)


def allow() -> None:
    # Emit NOTHING, not "{}".
    #
    # This hook may run after other PreToolUse(Bash) hooks, for example one
    # that allows a call with an `updatedInput` rewrite (such as piping output
    # through a secret redactor). An empty hookSpecificOutput envelope from a
    # later hook can discard an earlier hook's `updatedInput`.
    #
    # A hook with no opinion must produce no stdout.
    sys.exit(0)


def deny(reason: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    sys.exit(0)


def targets_digest(raw_path: str) -> bool:
    """True if raw_path resolves inside the digest directory.

    Compared case-folded: on a case-insensitive filesystem (the macOS and
    Windows defaults) `.../ORCHESTRATOR-DIGEST/x.md` IS the digest, and
    `resolve()` does not normalise case. On a case-sensitive filesystem this
    over-blocks only paths that differ from the digest directory by case.
    """
    if not raw_path:
        return False
    try:
        p = Path(os.path.expanduser(os.path.expandvars(str(raw_path))))
        if not p.is_absolute():
            p = Path.cwd() / p
        # resolve() collapses ../ so a traversal path cannot sneak past.
        target = str(p.resolve()).casefold()
        digest = str(DIGEST_DIR.resolve()).casefold()
        return target == digest or target.startswith(digest.rstrip(os.sep) + os.sep)
    except Exception:
        return False


def is_tee(tok: str) -> bool:
    """`tee`, however it is spelled on the command line (`/usr/bin/tee`).

    Case-folded: on a case-insensitive filesystem `TEE` finds `/usr/bin/tee`.
    """
    return tok.rsplit("/", 1)[-1].casefold() == "tee"


# Bash's ANSI-C escapes that map to one fixed character.
_ANSI_C_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
    "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_HEX = "0123456789abcdefABCDEF"


def _ansi_c_decode(body: str) -> str:
    """The value bash gives the ANSI-C string `$'<body>'`.

    A NUL ends the string, as it does in bash (`$'ab\\0cd'ef` is `abef`).
    """
    out = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = body[i + 1]
        i += 2
        if e in _ANSI_C_SIMPLE:
            out.append(_ANSI_C_SIMPLE[e])
        elif e in "01234567":
            j = i
            while j < n and j - i < 2 and body[j] in "01234567":
                j += 1
            out.append(chr(int(e + body[i:j], 8) & 0xFF))
            i = j
        elif e in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[e]
            j = i
            while j < n and j - i < width and body[j] in _HEX:
                j += 1
            if j == i:
                out.append("\\" + e)
            else:
                try:
                    out.append(chr(int(body[i:j], 16)))
                except (ValueError, OverflowError):
                    out.append("�")
                i = j
        elif e == "c" and i < n:
            out.append(chr(ord(body[i]) & 0x1F))
            i += 1
        else:
            out.append("\\" + e)
    text = "".join(out)
    nul = text.find("\0")
    return text if nul < 0 else text[:nul]


# Characters after which an unquoted `#` starts a comment in bash.
_WORD_START = set(" \t\n;&|()<>")


def shell_normalise(cmd: str):
    """Rewrite `cmd` so that shlex's quote removal matches bash's.

    shlex already removes `'...'`, `"..."` and backslash quoting the way bash
    does. Where the two differ, this pass rewrites the text first:
      - `$'...'` (ANSI-C) becomes the single-quoted decoded value, so
        `$'orchestrator\\x2ddigest'` reaches shlex as `'orchestrator-digest'`;
      - `$"..."` (locale string) becomes `"..."`;
      - backslash-newline (line continuation) is removed, outside single quotes;
      - a comment (`#` at the start of a word, outside quotes) is dropped, so
        the caller can turn shlex's own comment handling off: shlex also treats
        a mid-word `#` as a comment, which bash does not (`a#b` is one word).
    Returns None when the quoting is unbalanced.
    """
    out = []
    i, n = 0, len(cmd)
    at_word_start = True
    while i < n:
        c = cmd[i]
        if c == "\\":
            if i + 1 < n and cmd[i + 1] == "\n":
                i += 2
                continue
            out.append(cmd[i:i + 2])
            i += 2
            at_word_start = False
            continue
        if c == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                return None
            out.append(cmd[i:j + 1])
            i = j + 1
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "'":
            j = i + 2
            while j < n and cmd[j] != "'":
                j += 2 if cmd[j] == "\\" else 1
            if j >= n:
                return None
            value = _ansi_c_decode(cmd[i + 2:j])
            out.append("'" + value.replace("'", "'\\''") + "'")
            i = j + 1
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == '"':
            i += 1  # `$"..."` is "..." to everything but gettext
            continue
        if c == '"':
            buf = ['"']
            j = i + 1
            while j < n and cmd[j] != '"':
                if cmd[j] == "\\" and j + 1 < n:
                    if cmd[j + 1] != "\n":
                        buf.append(cmd[j:j + 2])
                    j += 2
                    continue
                buf.append(cmd[j])
                j += 1
            if j >= n:
                return None
            buf.append('"')
            out.append("".join(buf))
            i = j + 1
            at_word_start = False
            continue
        if c == "#" and at_word_start:
            j = cmd.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(c)
        at_word_start = c in _WORD_START
        i += 1
    return "".join(out)


def _heredoc_word(cmd: str, i: int):
    """(delimiter, quoted, end) for the heredoc word at cmd[i], else None.

    The word runs to the first blank or metacharacter (`>` included, as in
    `cat <<EOF>f`). The delimiter is the word after quote removal, with
    `$'...'` decoded and `$"..."` read as `"..."`; any quoting makes the body
    literal (no expansion), as in bash.
    """
    out, quoted, j, n = [], False, i, len(cmd)
    while j < n and cmd[j] not in " \t\n;&|()<>":
        ch = cmd[j]
        if ch == "\\" and cmd[j + 1:j + 2] == "\n":
            j += 2  # line continuation: not part of the word, not quoting
        elif ch == "\\" and j + 1 < n:
            out.append(cmd[j + 1])
            quoted, j = True, j + 2
        elif ch == "$" and cmd[j + 1:j + 2] == "'":
            k = j + 2
            while k < n and cmd[k] != "'":
                k += 2 if cmd[k] == "\\" else 1
            if k >= n:
                return None
            out.append(_ansi_c_decode(cmd[j + 2:k]))
            quoted, j = True, k + 1
        elif ch == "$" and cmd[j + 1:j + 2] == '"':
            j += 1
        elif ch in "'\"":
            k = cmd.find(ch, j + 1) if ch == "'" else _dq_end(cmd, j + 1)
            if k < 0:
                return None
            out.append(cmd[j + 1:k])
            quoted, j = True, k + 1
        else:
            out.append(ch)
            j += 1
    return ("".join(out), quoted, j) if j > i else None


def _dq_end(text: str, i: int) -> int:
    """Index of the `"` that closes a double-quoted string whose body starts at
    text[i] (backslash escapes only), or -1."""
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            return i
        i += 1
    return -1


class _GuardLimit(Exception):
    """One of the guard's own bounds was reached (the time budget, the glob
    bound, the pattern bound, the second reading's bounds). analyse() then
    denies the command when has_write_text() finds a write in it, and allows
    it otherwise."""


class _ReaderLimit(_GuardLimit):
    """The second reading went past READER_NEST_LIMIT or its work budget, or
    ended inside a construct it never saw closed."""


# The hard limit. A PreToolUse hook that runs past its 10 s timeout does not
# block the call, so the guard never relies on finishing its analysis: main()
# runs it in a child process (this script with ANALYSE_FLAG, the command on
# stdin) and kills the child after CHILD_TIME_LIMIT_S seconds. A command longer
# than CMD_SIZE_LIMIT bytes (UTF-8) is not analysed at all. In both cases, and
# when the child crashes or answers anything but "allow" or "deny", the hook
# decides with has_write_text() alone: deny when the text holds a write, else
# allow.
CHILD_TIME_LIMIT_S = 3.0
CMD_SIZE_LIMIT = 16 * 1024
ANALYSE_FLAG = "--analyse"

# Inside the child, the analysis also watches its own clock and fails closed
# (_GuardLimit) past GUARD_TIME_BUDGET_S, before the parent's hard limit.
# _clock is a module attribute so the tests can drive the deadline without
# waiting.
GUARD_TIME_BUDGET_S = 2.0
_clock = time.monotonic
_deadline = [None]


def _check_time() -> None:
    d = _deadline[0]
    if d is not None and _clock() > d:
        raise _GuardLimit("time")


# The second reading's bounds. A command nested deeper than READER_NEST_LIMIT
# constructs, or whose reading takes more than READER_WORK_FACTOR steps per
# character plus READER_WORK_BASE (a nested heredoc re-reads its body once per
# level), is not read further: main() then denies it when it holds a write
# (fail closed). No ordinary command comes near either bound; the work bound
# keeps the worst case well inside the hook's timeout.
READER_NEST_LIMIT = 100
READER_WORK_FACTOR = 4
READER_WORK_BASE = 200_000

_KEYWORD_RE = re.compile(r"[A-Za-z_!{][A-Za-z0-9_]*")
# Reserved words after which the next word is again in command position.
_CMD_PREFIX_WORDS = frozenset(("then", "do", "else", "elif", "if", "while", "until",
                               "!", "{", "time", "done", "fi"))
# The three ways the second reading reads `case`, `in` and `esac` (strip_heredocs
# runs all three): "model", the command-position model; "always", every `case`
# and `esac` word is the reserved word wherever it appears; "never", none is.
READING_MODES = ("model", "always", "never")


class _Budget:
    """Work and nesting shared by a reading and every reading nested in it."""

    def __init__(self, length: int):
        self.left = READER_WORK_FACTOR * length + READER_WORK_BASE
        self.spent = 0
        self.depth = 0
        # A quote, `$(`, `${`, backtick or arithmetic left open at the end of
        # the text it is read in (the command, a backtick body, a heredoc
        # body). Bash rejects such a command, or skips that substitution at
        # run time and runs the rest; this reading cannot tell what it hid.
        self.open = False
        self.mode = "model"  # how `case`, `in` and `esac` are read (READING_MODES)

    def spend(self, n: int = 1) -> None:
        self.left -= n
        if self.left < 0:
            raise _ReaderLimit("work")
        self.spent += n
        if self.spent & 0xFFF < n:  # about every 4,096 steps
            _check_time()

    def enter(self) -> None:
        self.depth += 1
        if self.depth > READER_NEST_LIMIT:
            raise _ReaderLimit("nesting")

    def leave(self) -> None:
        self.depth -= 1


def _backtick_end(text: str, i: int) -> int:
    """Index of the backtick that ends an old-style substitution whose body
    starts at text[i]: the first one not escaped by a backslash, quotes or not
    (bash finds the end first and parses the body after), or -1."""
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "`":
            return i
        i += 1
    return -1


def _backtick_body(raw: str, in_dq: bool) -> str:
    """The command text of an old-style substitution: a backslash before `$`,
    a backtick or a backslash (and `"` inside double quotes) is removed."""
    keep = "$`\\" + ('"' if in_dq else "")
    out, i = [], 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw) and raw[i + 1] in keep:
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


class _Reread:
    """One pass over a command the way bash's parser reads it, for strip_heredocs.

    The parts that make shlex pair the wrong quotes are rewritten:
      - a heredoc body is taken out. It runs from the line after the newline
        that ends its `<<WORD` line to the line that is exactly the delimiter
        (`<<-`: after removing leading tabs only), or to the end. Inside a
        `$(...)` a line that is the delimiter followed by `)` also ends it, as
        in bash 5. An unquoted body is expanded by bash, so each `$(...)` and
        backtick substitution in it is kept, on a line of its own (itself read
        this way, so a heredoc inside it is taken out too);
      - inside double quotes, `$(...)`, backticks and a `${...}` that holds a
        quote, a backtick or `$(` become ANY (a run-time part): bash parses
        them as nested commands, shlex sees their quotes as the string's end.
    `'...'`, `$'...'`, `${...}`, `$[...]`, `$((...))`, `((...))` (at a command
    start), `<<<` and comments are copied as they are and never open a heredoc.
    `$(...)` and backticks are read recursively, so a heredoc inside them is
    taken out too. Nesting follows bash: the `)` of a `case` pattern does not
    close a `$(...)`; `$((` and `((` are arithmetic only when the inner `(`
    closes right before another `)`, otherwise a substitution or subshell
    starting with `(`; an old-style backtick ends at the first unescaped
    backtick, and its body is read after removing the escapes bash removes.
    Every reading shares one _Budget: past it, _ReaderLimit is raised.
    """

    def __init__(self, text: str, budget=None):
        self.s, self.n = text, len(text)
        self.pending = []
        self.changed = False
        self.budget = budget if budget is not None else _Budget(len(text))

    def _sub(self, text: str) -> "_Reread":
        return _Reread(text, self.budget)

    def _inner_close(self, j: int) -> int:
        """Index of the `)` matching the `(` at s[j], skipping quoted text, or -1."""
        s, n, depth = self.s, self.n, 0
        while j < n:
            self.budget.spend()
            ch = s[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "'":
                k = s.find("'", j + 1)
                if k < 0:
                    return -1
                j = k + 1
                continue
            if ch == '"':
                k = _dq_end(s, j + 1)
                if k < 0:
                    return -1
                j = k + 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return j
            j += 1
        return -1

    def is_arith(self, j: int) -> bool:
        """For `((` with its second `(` at s[j]: arithmetic (the `)` matching it
        is followed by `)`), or a substitution or subshell that starts with `(`."""
        k = self._inner_close(j)
        return k < 0 or self.s[k + 1:k + 2] == ")"

    def backtick(self, i: int, in_dq: bool):
        """(command text, index past the closing backtick) for the old-style
        substitution whose body starts at s[i]."""
        j = _backtick_end(self.s, i)
        end = self.n if j < 0 else j
        if j < 0:
            self.budget.open = True
        sub = self._sub(_backtick_body(self.s[i:end], in_dq))
        text, _ = sub.unquoted(0)
        self.changed = self.changed or sub.changed
        return text, (self.n if j < 0 else j + 1)

    def arith(self, i: int, open_ch: str, close_ch: str, depth: int):
        """(text, index past the close) for arithmetic text from s[i], `depth`
        brackets already open. Quotes mean nothing here, but a `$(...)`,
        backtick or `${...}` inside is read like any other (a heredoc in it
        is taken out)."""
        s, n, out = self.s, self.n, []
        self.budget.enter()
        try:
            while i < n:
                self.budget.spend()
                c = s[i]
                if c == "$" and s[i + 1:i + 2] == "(" and not s.startswith("$((", i):
                    text, i = self.unquoted(i + 2, ")")
                    out.append("$(" + text + ")")
                    continue
                if c == "`":
                    text, i = self.backtick(i + 1, in_dq=False)
                    out.append("`" + text + "`")
                    continue
                if c == "$" and s[i + 1:i + 2] == "{":
                    text, i = self.unquoted(i + 2, "}", param=True)
                    out.append("${" + text + "}")
                    continue
                if c == open_ch:
                    depth += 1
                elif c == close_ch:
                    depth -= 1
                    if depth == 0:
                        out.append(c)
                        return "".join(out), i + 1
                out.append(c)
                i += 1
            self.budget.open = True
            return "".join(out), n
        finally:
            self.budget.leave()

    def unquoted(self, i: int, term=None, param=False):
        """(text, index past the terminator) for unquoted text from s[i] up to
        `term` (`)` or `}`), or the end. In a `${...}` (param) a `#` or `<<` is
        plain text."""
        self.budget.enter()
        try:
            return self._unquoted(i, term, param)
        finally:
            self.budget.leave()

    def _unquoted(self, i: int, term, param):
        s, n, out = self.s, self.n, []
        at_word_start, depth = True, 0
        cmd_pos = True      # the next word is in command position
        # `case` nesting, innermost last: "subject" (its word not read yet),
        # "subject1", "pstart" (where a pattern list or `esac` may start),
        # "pattern" or "body".
        cases = []
        dbl = False         # inside `[[ ... ]]`: words and operators only
        arr = 0             # inside `name=( ... )`: words only
        forst = None        # `for`/`select`: "name", "after" (the name) or "list"
        fn = 0              # `function`: 1 = its name is next, 2 = inside the name
        timeopt = False     # after `time` in command position: `-p` may follow
        grp = 0             # `{ ... }` groups open: a `{` read as the reserved word
        budget = self.budget
        while i < n:
            budget.spend()
            c = s[i]
            nxt = s[i + 1:i + 2]
            top = cases[-1] if cases else None
            if fn == 1 and at_word_start and c not in " \t\n":
                fn = 2  # a `function` name, whatever characters bash allows in it
            if timeopt and at_word_start and c not in " \t":
                timeopt = False
                if c == "-" and not param:
                    j = i
                    while j < n and s[j] not in " \t\n;&|()<>":
                        j += 1
                    word = s[i:j]
                    if word in ("-p", "--"):
                        # `time -p` keeps the next word in command position in
                        # bash 5.3 and 3.2; after `time --` only 5.3 does: give
                        # up (fail closed).
                        if word == "--":
                            budget.open = True
                        out.append(word)
                        i, at_word_start, cmd_pos, timeopt = j, False, True, word == "-p"
                        continue
            if (top in ("subject", "pstart") and at_word_start and not param
                    and c not in " \t\n#(" and not (c.isalpha() or c in "_!{")):
                # a subject or pattern word that does not start with a letter
                cases[-1] = top = "subject1" if top == "subject" else "pattern"
            if c == ")" and top in ("pstart", "pattern") and not arr and not dbl:
                cases[-1] = "body"  # the `)` that ends a case pattern
                out.append(c)
                i, at_word_start, cmd_pos = i + 1, True, True
                continue
            if term is not None and c == term and depth == 0:
                return "".join(out), i + 1
            if (not param and at_word_start and cmd_pos and not dbl and not arr
                    and s.startswith("[[", i) and (i + 2 >= n or s[i + 2] in " \t\n")):
                dbl = True
                out.append("[[")
                i, at_word_start, cmd_pos = i + 2, True, False
                continue
            if (dbl and at_word_start and s.startswith("]]", i)
                    and (i + 2 >= n or s[i + 2] in " \t\n;&|)")):
                dbl = False
                out.append("]]")
                # bash accepts a reserved word after `]]` (`if [[ a ]] then`)
                i, at_word_start, cmd_pos = i + 2, False, True
                continue
            if not param and at_word_start and (c.isalpha() or c in "_!{"):
                m = _KEYWORD_RE.match(s, i)
                end = m.end() if m else i + 1
                word = s[i:end]
                if end >= n or s[end] in " \t\n;&|()<>":
                    # A whole word. Reserved words count only where bash reads
                    # them: in command position, `in` after a case subject or a
                    # for name, `esac` where a pattern list may start. Never
                    # inside `[[ ]]`, an array, a for list, a pattern or as an
                    # argument.
                    consumed, nxt_cmd = False, False
                    mode = budget.mode
                    if mode == "always" and word == "case":
                        # `in` after the subject and `esac`: the branches below
                        cases.append("subject")
                        consumed = True
                    elif dbl or arr:
                        pass
                    elif top == "subject":
                        cases[-1] = "subject1"
                    elif top == "subject1" and word == "in":
                        cases[-1] = "pstart"
                        consumed = True
                    elif top == "pstart" and word == "esac":
                        cases.pop()
                        consumed, nxt_cmd = True, True
                    elif top in ("pstart", "pattern"):
                        cases[-1] = "pattern"
                    elif forst == "name":
                        forst = "after"
                    elif forst == "after" and word in ("in", "do"):
                        forst = "list" if word == "in" else None
                        consumed, nxt_cmd = True, word == "do"
                    elif forst == "list":
                        pass
                    elif fn == 2:
                        fn, nxt_cmd = 0, True  # `function NAME`: a body follows
                    elif cmd_pos:
                        if word == "case":
                            if mode != "never":
                                cases.append("subject")
                            consumed = True
                        elif word == "esac" and top == "body":
                            cases.pop()
                            consumed, nxt_cmd = True, True
                        elif word in ("for", "select"):
                            forst, consumed = "name", True
                        elif word == "function":
                            fn, consumed = 1, True
                        elif word == "coproc":
                            # bash 5 reads a command or compound command after
                            # it (`coproc NAME { ...; }`); bash 3.2 has no
                            # coproc: give up (fail closed).
                            budget.open = True
                        elif word not in ("in", "esac"):
                            nxt_cmd = word in _CMD_PREFIX_WORDS
                            timeopt = word == "time"
                            grp += word == "{"
                    if mode == "model" and not consumed and cases and (
                            word == "esac"
                            or (word in ("case", "in")
                                and top in ("subject", "subject1", "pstart", "pattern"))):
                        # Where bash versions disagree (`echo esac` in a case
                        # body, `a|case)`, `case esac in`): give up (fail closed).
                        budget.open = True
                    out.append(word)
                    i, at_word_start, cmd_pos = end, False, nxt_cmd
                    continue
                # a longer word (`a*`, `x=1`, `f.txt`): never a reserved word
                if top == "subject":
                    cases[-1] = top = "subject1"
                elif top == "pstart":
                    cases[-1] = top = "pattern"
                elif forst == "name":
                    forst = "after"
            if c == "\\":
                out.append(s[i:i + 2])
                i += 2
                at_word_start = cmd_pos = False
                continue
            if c == "'":
                k = s.find("'", i + 1)
                if k < 0:
                    budget.open = True
                    k = n - 1
                out.append(s[i:k + 1])
                i, at_word_start, cmd_pos = k + 1, False, False
                continue
            if c == "$" and nxt == "'":
                k = i + 2
                while k < n and s[k] != "'":
                    k += 2 if s[k] == "\\" else 1
                if k >= n:
                    budget.open = True
                out.append(s[i:k + 1])
                i, at_word_start, cmd_pos = k + 1, False, False
                continue
            if c == '"' or (c == "$" and nxt == '"'):
                start = i + (2 if c == "$" else 1)
                text, i = self.dquoted(start)
                out.append(('$"' if c == "$" else '"') + text + '"')
                at_word_start = cmd_pos = False
                continue
            if c == "$" and s.startswith("$((", i) and self.is_arith(i + 2):
                text, i = self.arith(i + 3, "(", ")", 2)
                out.append("$((" + text)
                at_word_start = cmd_pos = False
                continue
            if c == "$" and nxt == "[":
                text, i = self.arith(i + 2, "[", "]", 1)
                out.append("$[" + text)
                at_word_start = cmd_pos = False
                continue
            if c == "$" and nxt == "(":
                text, i = self.unquoted(i + 2, ")")
                out.append("$(" + text + ")")
                at_word_start = cmd_pos = False
                continue
            if c == "$" and nxt == "{":
                text, i = self.unquoted(i + 2, "}", param=True)
                out.append("${" + text + "}")
                at_word_start = cmd_pos = False
                continue
            if c == "`":
                text, i = self.backtick(i + 1, in_dq=False)
                out.append("`" + text + "`")
                at_word_start = cmd_pos = False
                continue
            if param:
                out.append(c)
                i += 1
                continue
            if c == "#" and at_word_start:
                j = s.find("\n", i)
                j = n if j < 0 else j
                out.append(s[i:j])
                i = j
                continue
            if at_word_start and s.startswith("((", i) and self.is_arith(i + 1):
                if forst == "name":
                    forst = None  # `for ((...))`
                text, i = self.arith(i + 2, "(", ")", 2)
                out.append("((" + text)
                at_word_start, cmd_pos = False, True
                continue
            if s.startswith("<<<", i):  # a here-string, not a heredoc
                out.append("<<<")
                i, at_word_start, cmd_pos = i + 3, True, False
                continue
            if s.startswith("<<", i) and not dbl:
                j = i + 2
                strip_tabs = s.startswith("-", j)
                j += 1 if strip_tabs else 0
                while j < n and s[j] in " \t":
                    j += 1
                word = _heredoc_word(s, j)
                if word is not None:
                    delim, quoted, end = word
                    self.pending.append((delim, strip_tabs, quoted))
                    out.append(s[i:end])
                    i, at_word_start, cmd_pos = end, False, False
                    continue
            if c == "\n" and self.pending:
                out.append("\n")
                i = self.bodies(i + 1, out, in_cmdsub=(term == ")"))
                at_word_start = cmd_pos = True
                forst = None
                continue
            if top == "body" and c == ";" and nxt in (";", "&"):
                op = ";;&" if s.startswith(";;&", i) else s[i:i + 2]
                cases[-1] = "pstart"
                out.append(op)
                i, at_word_start, cmd_pos = i + len(op), True, False
                continue
            if top == "pstart" and c == "(" and at_word_start:
                cases[-1] = "pattern"
                out.append(c)  # the optional `(` before a pattern
                i += 1
                continue
            if c == "(" and not dbl and (arr or (i > 0 and s[i - 1] == "=")):
                arr += 1  # `name=(` or `name+=(`: an array's words
                depth += 1 if term == ")" else 0
                out.append(c)
                i, at_word_start, cmd_pos = i + 1, True, False
                continue
            if c == ")" and arr:
                arr -= 1
                depth -= 1 if term == ")" else 0
                out.append(c)
                i, at_word_start, cmd_pos = i + 1, True, False
                continue
            if c == "(" and forst == "list":
                budget.open = True  # `for x in (...)`: bash versions disagree
            if term == ")" and c == "(":
                depth += 1
            elif term == ")" and c == ")":
                depth -= 1
            out.append(c)
            # `}` is the reserved word only in command position: it closes a
            # group then. As an argument (`echo }`) it is a word like any other.
            closes_group = (c == "}" and at_word_start and cmd_pos and not param
                            and not dbl and not arr
                            and (i + 1 >= n or s[i + 1] in " \t\n;&|()<>"))
            if closes_group:
                if grp:
                    grp -= 1
                else:
                    budget.open = True  # no group open: bash rejects it; give up
            at_word_start = c in _WORD_START
            if closes_group:
                cmd_pos = True
            elif fn == 2 and c in " \t\n(":
                fn, cmd_pos = 0, True  # the end of a `function` name
            elif c in ";&|()\n":
                cmd_pos = True
                if c in ";&\n":
                    forst = None
            elif c not in " \t":
                cmd_pos = False
            i += 1
        if term is not None:
            budget.open = True
        return "".join(out), n

    def dquoted(self, i: int):
        """(text, index past the closing quote) for a double-quoted body from s[i]."""
        self.budget.enter()
        try:
            return self._dquoted(i)
        finally:
            self.budget.leave()

    def _dquoted(self, i: int):
        s, n, out = self.s, self.n, []
        while i < n:
            self.budget.spend()
            c = s[i]
            nxt = s[i + 1:i + 2]
            if c == '"':
                return "".join(out), i + 1
            if c == "\\":
                out.append(s[i:i + 2])
                i += 2
                continue
            if c == "$" and s.startswith("$((", i) and self.is_arith(i + 2):
                text, i = self.arith(i + 3, "(", ")", 2)
                out.append("$((" + text)
                continue
            if c == "$" and nxt == "(":
                _text, i = self.unquoted(i + 2, ")")
                out.append(ANY)
                self.changed = True
                continue
            if c == "`":
                _text, i = self.backtick(i + 1, in_dq=True)
                out.append(ANY)
                self.changed = True
                continue
            if c == "$" and nxt == "{":
                start = i
                _text, i = self.unquoted(i + 2, "}", param=True)
                raw = s[start:i]
                if any(t in raw[2:] for t in ("'", '"', "`", "$(")):
                    out.append(ANY)
                    self.changed = True
                else:
                    out.append(raw)
                continue
            out.append(c)
            i += 1
        self.budget.open = True
        return "".join(out), n

    def bodies(self, pos: int, out, in_cmdsub: bool) -> int:
        """Consume the bodies of the pending heredocs from s[pos]; return the
        index where command text resumes."""
        s, n = self.s, self.n
        for delim, strip_tabs, quoted in self.pending:
            body = []
            while pos < n:
                eol = s.find("\n", pos)
                eol = n if eol < 0 else eol
                self.budget.spend(eol - pos + 1)
                line = s[pos:eol]
                check = line.lstrip("\t") if strip_tabs else line
                if check == delim:
                    pos = eol + 1
                    break
                if in_cmdsub and check.startswith(delim) and check[len(delim):].lstrip(" \t").startswith(")"):
                    pos += (len(line) - len(check)) + len(delim)  # resume at the `)`
                    break
                body.append(line)
                pos = eol + 1
            if not quoted:
                out.extend(sub + "\n" for sub in _body_substitutions("\n".join(body), self.budget))
        self.pending = []
        self.changed = True
        return min(pos, n)


def _body_substitutions(body: str, budget=None):
    """The `$(...)` and backtick substitutions of an unquoted heredoc body,
    each read by _Reread (bash runs them when it expands the body). In a body,
    quotes are plain text; `\\` escapes only `$`, a backtick and `\\`."""
    r = _Reread(body, budget)
    subs, i, n = [], 0, len(body)
    while i < n:
        r.budget.spend()
        ch = body[i]
        if ch == "\\":
            i += 2
            continue
        if body.startswith("$((", i) and r.is_arith(i + 2):
            i += 3  # arithmetic: a `$(` inside it is found by going on
            continue
        if ch == "$" and body[i + 1:i + 2] == "(":
            text, i = r.unquoted(i + 2, ")")
            subs.append("$(" + text + ")")
            continue
        if ch == "`":
            text, i = r.backtick(i + 1, in_dq=False)
            subs.append("`" + text + "`")
            continue
        i += 1
    return subs


def strip_heredocs(cmd: str):
    """`cmd` read the way bash's parser reads it (see _Reread): heredoc bodies
    taken out, and nested substitutions inside double quotes made run-time
    parts. None when nothing was rewritten. Raises _ReaderLimit (or
    RecursionError) past the reading's bounds, or when a construct is left
    open (_Budget.open); the caller then fails closed.

    shlex knows neither heredocs nor nesting inside `"..."`, so a quote in a
    body, or in `"$(echo "'")"`, pairs with a later quote and hides the real
    redirect between them. The caller checks this text IN ADDITION to the
    command as written.
    """
    texts = strip_heredocs_all(cmd)
    return texts[0] if texts else None


def strip_heredocs_all(cmd: str):
    """The second reading of `cmd` under each of READING_MODES: the distinct
    texts that differ from `cmd` (an empty list when no reading rewrote
    anything). The three readings share one _Budget of three times a single
    reading's work. A construct left open in the command-position reading
    raises _ReaderLimit: the caller then fails closed. One left open in the
    "always" or "never" reading does not: that text is returned and checked
    like the others (when it does not tokenize, as with an open quote,
    untokenizable_hits applies). If bash read the command that way, an open
    quote or substitution would be a syntax error and nothing from it on
    would run. So a `case` keyword bash reads in
    a position the command-position model does not name, or a `case` word the
    model reads as the keyword where bash does not, is read right by one of
    the three."""
    budget = _Budget(len(cmd))
    budget.left *= len(READING_MODES)
    out = []
    for mode in READING_MODES:
        budget.mode = mode
        r = _Reread(cmd, budget)
        text, _ = r.unquoted(0)
        if budget.open:
            if mode == "model":
                raise _ReaderLimit("open")
            budget.open = False
            if text not in out:
                out.append(text)
            continue
        if r.changed and text != cmd and text not in out:
            out.append(text)
    return out


def _decode_ansi_c(cmd: str) -> str:
    """`cmd` with each closed ANSI-C string `$'...'` replaced by its value. One
    pass: every character is looked at once."""
    out, i, n = [], 0, len(cmd)
    while True:
        j = cmd.find("$'", i)
        if j < 0:
            out.append(cmd[i:])
            break
        k = j + 2
        while k < n and cmd[k] != "'":
            k += 2 if cmd[k] == "\\" else 1
        if k >= n:  # not closed: the rest stays as written
            out.append(cmd[i:])
            break
        out.append(cmd[i:j])
        out.append(_ansi_c_decode(cmd[j + 2:k]))
        i = k + 1
    return "".join(out)


def _unquote(text: str) -> str:
    """`text` with every quote character, backslash and `$` before a quote removed."""
    return text.replace("$'", "'").replace('$"', '"').translate(_UNQUOTE)


def _write_variants(cmd: str, normalised=None):
    """`cmd` as written, with ANSI-C `$'...'` decoded in place, and (if given)
    shell_normalise()d; each with backslash-newline removed, and each of those
    with every quote character and backslash removed too."""
    variants = []
    for text in [cmd, _decode_ansi_c(cmd)] + ([normalised] if normalised else []):
        text = text.replace("\\\n", "")
        variants += [text, _unquote(text)]
    return list(dict.fromkeys(variants))


def _escape_len(text: str, i: int) -> int:
    """Length of the backslash escape at text[i] as `$'...'` reads it: at most
    10 characters (`\\U` and 8 hex digits)."""
    n = len(text)
    if i + 1 >= n:
        return 1
    e = text[i + 1]
    j = i + 2
    if e in "01234567":
        while j < n and j - i < 4 and text[j] in "01234567":
            j += 1
    elif e in "xuU":
        width = {"x": 2, "u": 4, "U": 8}[e]
        while j < n and j - i - 2 < width and text[j] in _HEX:
            j += 1
    elif e == "c" and j < n:
        j += 1
    return j - i


def _escapes_decoded(text: str):
    """(`text` with every backslash escape read as `$'...'` reads it, True if
    one of them is `>`). This reading finds a `tee` spelled with escapes
    whether or not the guard can tell that they sit in `$'...'` (`$'\\x74'ee`,
    `t$'\\145'e`, `$'\\U00000074'ee`). A numeric escape (`\\x`, `\\u`, `\\U`, octal)
    becomes its character; any other becomes a blank, which ends a word as the
    character it stands for would (`\\n`, `\\t`, `\\'`). One pass: str.find
    jumps from one backslash to the next, and an escape is at most 10
    characters."""
    out, i, gt = [], 0, False
    while True:
        j = text.find("\\", i)
        if j < 0:
            out.append(text[i:])
            break
        k = _escape_len(text, j)
        out.append(text[i:j])
        e = text[j + 1:j + 2]
        ch = " "
        try:
            if e in ("x", "u", "U") and k > 2:
                ch = chr(int(text[j + 2:j + k], 16))
            elif e and e in "01234567":
                ch = chr(int(text[j + 1:j + k], 8) & 0xFF)
        except (ValueError, OverflowError):
            ch = " "
        gt = gt or ch == ">"
        out.append(ch)
        i = j + k
    return "".join(out), gt


def _has_redirect(text: str) -> bool:
    """True when `text` holds a `>` that does not start a descriptor duplication
    (`>&2`, `2>&1`, `>&-`, `>& 2`): any output redirection, also `<>`, `&>`,
    `>(...)` and `{fd}>`. One pass: str.find jumps from one `>` to the next,
    and the characters looked at after a `>` hold no `>`."""
    n, i = len(text), 0
    while True:
        i = text.find(">", i)
        if i < 0:
            return False
        j = i + 1
        if j < n and text[j] == "&":
            j += 1
            while j < n and text[j] in " \t":
                j += 1
            k = j
            while k < n and text[k] in "0123456789":
                k += 1
            if k < n and text[k] == "-":
                k += 1
            if k > j and (k >= n or text[k] in _DUP_END):
                i = k
                continue
        return True


def has_write_text(cmd: str) -> bool:
    """The cheap write check: True when the text of `cmd` holds an output
    redirection (_has_redirect) or the word `tee` in any case, in any of three
    readings, each with backslash-newline removed: as written; with every quote
    character, backslash and `$` before a quote removed; and with every
    backslash escape decoded as in `$'...'`, then unquoted (_escapes_decoded).
    So `t\\<newline>ee`,
    `$'\\x74'ee`, `t$'\\145'e`, `$'\\u0074ee'`, `'t'"ee"`, `t$''ee`, `$"tee"`,
    `\\tee`, `te\\e` and `TeE` all count, and so does `tee` next to `.`, `-` or
    `/`. It decides every command the full analysis does not: one over
    CMD_SIZE_LIMIT, one whose analysis did not finish (CHILD_TIME_LIMIT_S) or
    crashed, and one past an in-process bound. Its cost is linear in the
    length of the text: str.replace, translate, lower and find are single
    passes, each loop advances on every step, and _TEE_RE has no quantifier.
    The only per-character Python loops run once per `>` and once per
    backslash, and a text with more than CHEAP_SCAN_LIMIT of either counts as
    holding a write without them, so the check stays fast at any size."""
    text = cmd.replace("\\\n", "")
    if text.count(">") > CHEAP_SCAN_LIMIT or text.count("\\") > CHEAP_SCAN_LIMIT:
        return True
    if _has_redirect(text):
        return True
    decoded, gt = _escapes_decoded(text)
    if gt:
        return True
    return any(_TEE_RE.search(t.lower()) is not None
               for t in (text, _unquote(text), _unquote(decoded)))


# A redirect or tee word yielding more than this many brace alternatives is
# denied rather than expanded without bound: past the bound the guard cannot
# tell whether one of them is the digest. No ordinary command writes to
# thousands of files through one `>` or `tee` word (bash refuses a redirect
# that expands to more than one word: "ambiguous redirect").
BRACE_LIMIT = 4096
# Brace expansion of one word reads at most this many characters in all (each
# alternative is a new word to read); past it the word is denied, as past
# BRACE_LIMIT.
BRACE_WORK_LIMIT = 1_000_000
_SEQ_RE = re.compile(r"(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?")


def _brace_split(word: str):
    """(prefix, alternatives, suffix) for the first expandable `{...}`, else None.

    One pass pairs every brace with a stack and records each depth-1 comma, so
    a deeply nested word costs time linear in its length, not one scan per
    `{`. A `{` whose pair is missing ends the search, as before."""
    close, commas, stack = {}, {}, []
    for j, ch in enumerate(word):
        if ch == "{":
            stack.append(j)
        elif ch == "}":
            if stack:
                close[stack.pop()] = j
        elif ch == "," and stack:
            commas.setdefault(stack[-1], []).append(j)
    start = 0
    while True:
        i = word.find("{", start)
        if i < 0:
            return None
        if i > 0 and word[i - 1] == "$":  # `${var}` is a parameter, not a brace
            start = i + 1
            continue
        j = close.get(i)
        if j is None:
            return None
        if i in commas:
            bounds = [i] + commas[i] + [j]
            alts = [word[a + 1:b] for a, b in zip(bounds, bounds[1:])]
            return word[:i], alts, word[j + 1:]
        m = _SEQ_RE.fullmatch(word, i + 1, j)
        if m:
            lo, hi, step = m.group(1), m.group(2), abs(int(m.group(3) or 1)) or 1
            if lo.lstrip("-").isdigit() and hi.lstrip("-").isdigit():
                a, b = int(lo), int(hi)
                rng = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
                if len(rng) > BRACE_LIMIT:
                    return word[:i], [None], word[j + 1:]
                alts = [str(v) for v in rng]
            elif lo.isalpha() and hi.isalpha():
                a, b = ord(lo), ord(hi)
                rng = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
                alts = [chr(v) for v in rng]
            else:
                start = i + 1
                continue
            return word[:i], alts, word[j + 1:]
        start = i + 1


def brace_expand(word: str):
    """The words bash's brace expansion makes of `word`; None past BRACE_LIMIT.

    Quoting has already been removed, so a quoted brace is expanded too. That
    can only over-block, which is the safe direction for this guard.
    """
    pending, done, work = [word], [], 0
    while pending:
        _check_time()
        w = pending.pop()
        work += len(w)
        if work > BRACE_WORK_LIMIT:
            return None
        split = _brace_split(w)
        if split is None:
            done.append(w)
        else:
            pre, alts, post = split
            if None in alts:
                return None
            pending.extend(pre + a + post for a in alts)
        if len(done) + len(pending) > BRACE_LIMIT:
            return None
    return done


GLOB_LIMIT = 1000


def _glob_escape(text: str) -> str:
    """`text` with every glob character made literal (`[*]`, `[?]`, `[[]`)."""
    return re.sub(r"([*?\[])", r"[\1]", text)


# The directory entries all of one command's pathname expansion may read. Past
# it the guard stops (_GuardLimit) and fails closed: `tee /*/*/*/*/*/x` would
# otherwise walk the whole filesystem, past the hook's timeout.
GLOB_ENTRY_LIMIT = 20_000
_GLOB_WORK = {"entries": 0, "calls": 0}
_MAGIC_RE = re.compile(r"[*?\[]")
# A glob character that was quoted or escaped on the command line is literal in
# bash. mark_quoted_globs() replaces it with one of these before tokenizing.
_QUOTED_GLOB = {"*": "\ue001", "?": "\ue002", "[": "\ue003"}
_GLOB_LITERAL = str.maketrans({v: k for k, v in _QUOTED_GLOB.items()})
_GLOB_ESCAPED = str.maketrans({v: "[" + k + "]" for k, v in _QUOTED_GLOB.items()})


def mark_quoted_globs(text: str, commenters: str = "#") -> str:
    """`text` with each `*`, `?` and `[` that shlex (posix) will read as quoted
    or escaped replaced by a _QUOTED_GLOB stand-in, so the word it ends up in
    is not globbed. Follows shlex's own rules: `\\` escapes any character
    outside quotes and only `"` or `\\` inside double quotes, single quotes
    have no escapes, and a commenter outside quotes ends the line."""
    out, i, n, q = [], 0, len(text), None
    while i < n:
        c = text[i]
        if q is None:
            if c == "\\" and i + 1 < n:
                out += [c, _QUOTED_GLOB.get(text[i + 1], text[i + 1])]
                i += 2
                continue
            if c in commenters:
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(text[i:j])
                i = j
                continue
            if c in "'\"":
                q = c
            out.append(c)
        elif q == "'":
            if c == "'":
                q = None
            out.append(_QUOTED_GLOB.get(c, c))
        else:
            if c == "\\" and i + 1 < n and text[i + 1] in '"\\':
                out += [c, text[i + 1]]
                i += 2
                continue
            if c == '"':
                q = None
            out.append(_QUOTED_GLOB.get(c, c))
        i += 1
    return "".join(out)


# Operator characters inside `${...}` are part of the word in bash
# (`${HOME//<</x}`); shlex would cut the word there. mark_param_punct() replaces
# each with one of these before tokenizing, and bash_targets() puts it back.
_PARAM_PUNCT = {c: chr(0xE010 + k) for k, c in enumerate(";<>|&")}
_PARAM_PUNCT_BACK = str.maketrans({v: k for k, v in _PARAM_PUNCT.items()})
# A `${` is kept whole only when it starts like a parameter name and reaches its
# `}` before any of these: a quote, a backslash, a backtick, `$`, `(`, `)`, a
# brace or a blank. So a nested command (`$(...)`, a backtick, `<(...)`) and
# bash 5.3's `${ cmd; }` and `${| cmd; }` are never kept whole: their
# operators stay operators.
_PARAM_STOP = frozenset("'\"`\\$(){} \t\n")
_PARAM_FIRST = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_#!@*?-")


def mark_param_punct(text: str) -> str:
    """`text` with each `;`, `<`, `>`, `|` and `&` inside a plain `${...}`
    replaced by a _PARAM_PUNCT stand-in, so shlex keeps the word whole. Plain:
    the `${` is where shlex reads unquoted or double-quoted text (quotes and
    backslashes followed as in mark_quoted_globs), is not the `{` after `$$`,
    starts like a parameter (_PARAM_FIRST) and reaches its `}` on the same
    line before any _PARAM_STOP character. Anything else is left as it is, so
    it is read exactly as before. Where bash reads such text as literal (in
    `$'...'`, a comment or a heredoc body) nothing in it runs, so keeping it
    whole hides no write. Linear: each look-ahead stops at the next `$`."""
    out, i, n, q = [], 0, len(text), None
    while i < n:
        c = text[i]
        if q == "'":
            q = None if c == "'" else q
            out.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if text.startswith("$$", i):
            out.append("$$")
            i += 2
            continue
        if text.startswith("${", i):
            j = i + 2
            while j < n and text[j] not in _PARAM_STOP:
                j += 1
            if j < n and text[j] == "}" and j > i + 2 and text[i + 2] in _PARAM_FIRST:
                out.append("${" + "".join(_PARAM_PUNCT.get(ch, ch) for ch in text[i + 2:j]) + "}")
                i = j + 1
                continue
            out.append("${")
            i += 2
            continue
        if c == "'" and q is None:
            q = "'"
        elif c == '"':
            q = None if q == '"' else '"'
        out.append(c)
        i += 1
    return "".join(out)


def _glob_tick() -> None:
    _GLOB_WORK["entries"] += 1
    if _GLOB_WORK["entries"] > GLOB_ENTRY_LIMIT:
        raise _GuardLimit("glob")
    if _GLOB_WORK["entries"] & 0xFF == 0:
        _check_time()


def _glob_walk(root: str, pattern: str):
    """What glob.glob(root/pattern) finds, `root` taken literally, reading at
    most GLOB_ENTRY_LIMIT directory entries for the whole command."""
    comps = pattern.split("/")
    if pattern.startswith("/"):
        current, comps = ["/"], comps[1:]
    else:
        current = [root]
    trailing = bool(comps) and comps[-1] == ""
    comps = [c for c in comps if c]
    for k, comp in enumerate(comps):
        dirs_only = k < len(comps) - 1 or trailing
        nxt = []
        for base in current:
            if not _MAGIC_RE.search(comp):
                _glob_tick()
                p = os.path.join(base, comp)
                if os.path.isdir(p) if dirs_only else os.path.lexists(p):
                    nxt.append(p)
                continue
            try:
                entries = os.scandir(base)
            except OSError:
                continue
            with entries:
                for e in entries:
                    _glob_tick()
                    if e.name.startswith(".") and not comp.startswith("."):
                        continue
                    if not fnmatch.fnmatch(e.name, comp):
                        continue
                    try:
                        if dirs_only and not e.is_dir():
                            continue
                    except OSError:
                        continue
                    nxt.append(os.path.join(base, e.name))
        current = nxt
        if not current:
            return []
    return [p + "/" for p in current] if trailing else current


def _glob_hits(path: str, cwds):
    """Existing files the pattern `path` matches; a relative one against each cwd.

    Pathname expansion: an unquoted `*`, `?` or `[` that matches an existing
    file replaces the word with that file. (The caller keeps the literal word
    too, because a pattern that matches nothing is used as is.) A quoted one
    (a _QUOTED_GLOB stand-in) is literal. Bounded by GLOB_ENTRY_LIMIT.
    """
    if not _MAGIC_RE.search(path):
        return []
    _GLOB_WORK["calls"] += 1
    pattern = path.translate(_GLOB_ESCAPED)
    roots = ["/"] if os.path.isabs(path) else list(cwds)
    hits = []
    for root in roots:
        hits += _glob_walk(root, pattern)[:GLOB_LIMIT]
    return hits


# --- parameter and tilde expansion -----------------------------------------
#
# ANY marks the part of a word that is known only at run time: a variable the
# hook's environment does not hold, a command substitution, `${VAR/pat/rep}`.
# It may stand for any text, `/` included. A word holding ANY is checked by
# _matches_dir, which denies it when the rest of the word could still put the
# write in the digest AND the word itself spells part of the digest's name.
ANY = "\ue000"  # a private-use character; no real command holds one
# A word with more alternatives than this (`${A:-x}${B:-y}...`) is denied: past
# the bound the guard cannot tell whether one of them is the digest.
EXPANSION_LIMIT = 256
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SPECIAL_PARAMS = "0123456789@*#?$!-"


def _closing(text: str, i: int, open_ch: str, close_ch: str) -> int:
    """Index of the `close_ch` that matches the `open_ch` at text[i], or -1."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def _variable(name: str, cwds):
    """(values, known) for `$name`.

    `$PWD` is the directory the command runs in. Any other variable has its
    value in the hook's environment, or is unknown (ANY) when unset there,
    because the shell that runs the command may set it.
    """
    if name == "PWD":
        values = list(cwds)
        env_pwd = os.environ.get("PWD")
        if env_pwd and env_pwd not in values:
            values.append(env_pwd)
        return values, True
    if name in os.environ:
        return [os.environ[name]], True
    return [ANY], False


def _strip_pattern(value: str, pattern: str, op: str) -> str:
    """`${VAR#pat}`, `${VAR##pat}`, `${VAR%pat}` or `${VAR%%pat}` of a known value."""
    n = len(value)
    if op in ("#", "##"):
        for k in (range(n + 1) if op == "#" else range(n, -1, -1)):
            if fnmatch.fnmatchcase(value[:k], pattern):
                return value[k:]
    else:
        for k in (range(n, -1, -1) if op == "%" else range(n + 1)):
            if fnmatch.fnmatchcase(value[k:], pattern):
                return value[:k]
    return value


def _parameter(inner: str, cwds):
    """The values `${inner}` can take; None past EXPANSION_LIMIT."""
    if not inner or inner[0] in "!#":
        return [ANY]  # ${!indirect}, ${#length}, ${#}
    m = _NAME_RE.match(inner)
    if m:
        rest = inner[m.end():]
        values, known = _variable(m.group(), cwds)
    elif inner[0] in _SPECIAL_PARAMS:
        k = 1
        while inner[0].isdigit() and k < len(inner) and inner[k].isdigit():
            k += 1
        rest, values, known = inner[k:], [ANY], False
    else:
        return [ANY]
    if not rest:
        return values
    for op in (":-", ":=", ":?", ":+", "##", "%%", "-", "=", "?", "+", "#", "%"):
        if rest.startswith(op):
            break
    else:
        return [ANY]  # ${VAR:offset}, ${VAR/pat/rep}, ${VAR^^}, ...: not modelled
    word = rest[len(op):]
    colon = op.startswith(":")
    if op in ("?", ":?"):
        return values
    if op in (":-", ":=", "-", "=", ":+", "+"):
        alts = _expand(word, cwds, tilde=True)
        if alts is None:
            return None
        use_word = (lambda v: v == "") if op in (":-", ":=") else \
                   (lambda v: False) if op in ("-", "=") else \
                   (lambda v: v != "") if op == ":+" else (lambda v: True)
        if not known:
            # Set or unset at run time: either branch is possible.
            return [ANY] + alts if op in (":-", ":=", "-", "=") else alts + [""]
        out = []
        for v in values:
            if use_word(v):
                out.extend(alts)
            else:
                out.append("" if op in (":+", "+") else v)
        return out
    if not known:
        return [ANY]
    patterns = _expand(word, cwds, tilde=False)
    if patterns is None:
        return None
    return [ANY if ANY in p else _strip_pattern(v, p, op) for v in values for p in patterns]


def _tilde(text: str, cwds):
    """(values, rest) for a tilde-prefix at the start of `text`, else None."""
    if not text.startswith("~"):
        return None
    end = text.find("/")
    prefix = text[1:] if end < 0 else text[1:end]
    rest = "" if end < 0 else text[end:]
    if prefix == "":
        return [os.path.expanduser("~")], rest
    if prefix == "+":
        return list(cwds), rest
    if prefix == "-":
        oldpwd = os.environ.get("OLDPWD")
        return ([oldpwd] if oldpwd else [ANY]), rest
    if re.fullmatch(r"[+-]?\d+", prefix):
        return [ANY], rest  # a directory-stack entry
    if re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._-]*", prefix):
        # An unknown user is left as written, by bash and by expanduser.
        return [os.path.expanduser("~" + prefix)], rest
    return None


def _expand(text: str, cwds, tilde: bool):
    """The words bash's tilde and parameter expansion can make of `text`.

    Returns a list of alternatives (ANY marks a run-time part), or None past
    EXPANSION_LIMIT. Handles `~`, `~user`, `~+`, `~-`, `$VAR`, `${VAR}`,
    `${VAR:-w}`, `${VAR-w}`, `${VAR:=w}`, `${VAR:+w}`, `${VAR:?w}`, `${VAR#p}`,
    `${VAR##p}`, `${VAR%p}`, `${VAR%%p}` and `$PWD`; `$(...)`, backticks,
    `$((...))` and every other form are ANY.
    """
    results = [""]

    def extend(values) -> bool:
        nonlocal results
        results = list(dict.fromkeys(r + v for r in results for v in values))
        return len(results) <= EXPANSION_LIMIT

    i, n = 0, len(text)
    if tilde:
        t = _tilde(text, cwds)
        if t is not None:
            if not extend(t[0]):
                return None
            i = n - len(t[1])
    while i < n:
        c = text[i]
        if c == "$" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "{":
                j = _closing(text, i + 1, "{", "}")
                values = [ANY] if j < 0 else _parameter(text[i + 2:j], cwds)
                if values is None:
                    return None
                i = n if j < 0 else j + 1
            elif nxt in "([":
                j = _closing(text, i + 1, nxt, ")" if nxt == "(" else "]")
                values, i = [ANY], (n if j < 0 else j + 1)
            else:
                m = _NAME_RE.match(text, i + 1)
                if m:
                    values, i = _variable(m.group(), cwds)[0], m.end()
                elif nxt in _SPECIAL_PARAMS:
                    values, i = [ANY], i + 2
                else:
                    values, i = ["$"], i + 1
        elif c == "`":
            j = text.find("`", i + 1)
            values, i = [ANY], (n if j < 0 else j + 1)
        else:
            j = i + 1
            while j < n and text[j] not in "$`":
                j += 1
            values, i = [text[i:j]], j
        if not extend(values):
            return None
    return results


# --- matching a word that is only partly known ------------------------------

# A partly known word reads as at most this many pattern tokens (after a run
# of `*` and run-time parts is collapsed into one); past it the guard stops and
# fails closed (_GuardLimit). No real path comes near it (macOS PATH_MAX is
# 1024).
PATTERN_TOKEN_LIMIT = 4096


def _wildcard(out, kind: str) -> None:
    """Append ANY or STAR to `out`, merging a run: ANY then STAR (or the other
    way round) is ANY, STAR then STAR is STAR. The set of strings matched is
    the same, and _matches_dir's state set stays small."""
    if out and out[-1][0] in ("ANY", "STAR"):
        if kind == "ANY":
            out[-1] = ("ANY",)
        return
    out.append((kind,))


def _pattern_tokens(text: str, globbing: bool):
    """Tokens of a (case-folded) word: ('L', ch), ('ANY',), ('STAR',), ('Q',), ('C', class)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == ANY:
            _wildcard(out, "ANY")
        elif globbing and c == "*":
            _wildcard(out, "STAR")
        elif globbing and c == "?":
            out.append(("Q",))
        elif globbing and c == "[":
            j = i + 1
            if j < n and text[j] in "!^":
                j += 1
            if j < n and text[j] == "]":
                j += 1
            j = text.find("]", j)
            if j >= 0:
                cls = text[i:j + 1]
                out.append(("C", "[!" + cls[2:] if cls.startswith("[^") else cls))
                i = j + 1
                continue
            out.append(("L", c))
        else:
            out.append(("L", c))
        i += 1
    return out


def _closure(states, toks):
    out, stack = set(states), list(states)
    while stack:
        idx, flag = stack.pop()
        if idx < len(toks) and toks[idx][0] in ("ANY", "STAR"):
            s = (idx + 1, flag)
            if s not in out:
                out.add(s)
                stack.append(s)
    return out


def _can_end_or_descend(toks, idx) -> bool:
    """True if toks[idx:] can produce "" or a string that starts with `/`."""
    while idx < len(toks):
        kind = toks[idx][0]
        if kind == "ANY":
            return True
        if kind == "L":
            return toks[idx][1] == "/"
        if kind != "STAR":
            return False  # `?` or `[...]`: one character, never `/`
        idx += 1
    return True


def _matches_dir(pattern: str, directory: str, globbing: bool) -> bool:
    """True if `pattern` can name `directory` or a path inside it, with part
    of the directory's last component spelled by literal text of the pattern.

    `pattern` is an absolute, lexically normalised word in which ANY stands for
    any text and, when `globbing`, `*`, `?` and `[...]` are glob patterns. The
    literal-text requirement keeps a word that is entirely run-time (`> $OUT`,
    `> $DIR/x.md`) allowed, while `orchestrator-${X}` or `${X}/orchestrator-digest/f`
    is denied.
    """
    toks = _pattern_tokens(pattern.casefold(), globbing)
    d = directory.casefold().rstrip("/")
    last = d.rfind("/") + 1
    if len(toks) > PATTERN_TOKEN_LIMIT:
        raise _GuardLimit("pattern")
    states = _closure({(0, False)}, toks)
    for k, ch in enumerate(d):
        _check_time()
        in_last = k >= last
        nxt = set()
        for idx, flag in states:
            if idx >= len(toks):
                continue
            tok = toks[idx]
            kind = tok[0]
            if kind == "ANY":
                nxt.add((idx, flag))
            elif kind == "STAR":
                if ch != "/":
                    nxt.add((idx, flag))
            elif kind == "Q":
                if ch != "/":
                    nxt.add((idx + 1, flag))
            elif kind == "C":
                if ch != "/" and fnmatch.fnmatchcase(ch, tok[1]):
                    nxt.add((idx + 1, flag))
            elif tok[1] == ch:
                nxt.add((idx + 1, flag or in_last))
        states = _closure(nxt, toks)
        if not states:
            return False
    return any(flag and _can_end_or_descend(toks, idx) for idx, flag in states)


def _lexical_norm(path: str) -> str:
    """`path` with `//`, `/./` and `x/..` collapsed (not across an ANY part)."""
    absolute = path.startswith("/")
    parts = []
    for comp in path.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if parts and parts[-1] != ".." and ANY not in parts[-1]:
                parts.pop()
                continue
            if absolute and not parts:
                continue
        parts.append(comp)
    return ("/" if absolute else "") + "/".join(parts)


def _absolute_patterns(word: str, cwds, globbing: bool):
    """Absolute forms of the partly known word `word`, for _matches_dir.

    A relative word is joined to each cwd; a word that starts with ANY may be
    either. The literal directory prefix is also resolved, so a pre-existing
    symlink to the digest is followed.
    """
    if word.startswith("/"):
        bases = [""]
    elif word.startswith(ANY):
        bases = [""] + [_glob_escape(c) + "/" for c in cwds]
    else:
        bases = [_glob_escape(c) + "/" for c in cwds]
    wild = ANY + ("*?[" if globbing else "")
    out = []
    for base in bases:
        p = _lexical_norm(base + word)
        out.append(p)
        comps = p.split("/")
        k = next((i for i, c in enumerate(comps) if any(ch in wild for ch in c)), len(comps))
        prefix = "/".join(comps[:k])
        if prefix.startswith("/") and k < len(comps):
            try:
                real = os.path.realpath(prefix)
            except (OSError, ValueError):
                continue
            out.append(_glob_escape(real) + "/" + "/".join(comps[k:]))
    return list(dict.fromkeys(out))


def _dir_forms(d: Path):
    """The spellings of directory `d` a path can match: as configured and resolved."""
    forms = [os.path.abspath(str(d))]
    try:
        forms.append(str(d.resolve()))
    except (OSError, RuntimeError):
        pass
    return list(dict.fromkeys(forms))


def _inside(path: str, cwds, directory: Path) -> bool:
    """True if the fully expanded `path` resolves inside `directory`, against any cwd."""
    try:
        root = str(directory.resolve()).casefold().rstrip(os.sep)
    except (OSError, RuntimeError):
        return False
    for base in ([None] if os.path.isabs(path) else cwds):
        try:
            p = Path(path) if base is None else Path(base) / path
            target = str(p.resolve()).casefold()
        except (OSError, ValueError, RuntimeError):
            continue
        if target == root or target.startswith(root + os.sep):
            return True
    return False


STATE_DIR = DIGEST_DIR.parent


def word_hits_digest(word: str, cwds, strict: bool = False) -> bool:
    """True when the redirect or `tee` word `word` may open a file in the digest.

    The word is read as bash reads it: brace expansion, then tilde and
    parameter expansion against the hook's environment and cwd, then pathname
    expansion against existing files. A word with a part known only at run
    time is denied when the rest could still name the digest and the word
    spells part of the digest's name (_matches_dir).

    `strict` is the fail-closed reading for a command shlex cannot tokenize,
    whose word boundaries are guessed: glob characters always count as
    patterns, and a word that starts with `~`, `$` or `/` and can name the state
    directory (`~/.claude/state/...`) is a hit too.
    """
    try:
        braces = brace_expand(word)
        if braces is None:
            return True
        for b in braces:
            alts = _expand(b, cwds, tilde=True)
            if alts is None:
                return True
            dirs = [DIGEST_DIR]
            if strict and b[:1] in ("~", "$", "/"):
                dirs.append(STATE_DIR)
            for a in alts:
                _check_time()
                lit = a.translate(_GLOB_LITERAL)
                if ANY not in a:
                    for p in [lit] + _glob_hits(a, cwds):
                        if any(_inside(p, cwds, d) for d in dirs):
                            return True
                if ANY in a or strict:
                    for cand in _absolute_patterns(a.translate(_GLOB_ESCAPED), cwds,
                                                   globbing=True):
                        if any(_matches_dir(cand, f, globbing=True)
                               for d in dirs for f in _dir_forms(d)):
                            return True
        return False
    except RecursionError:
        return True  # nested past Python's stack: deny rather than fail open


def bash_targets(cmd: str, commenters: str = "#"):
    """Yield the target of every real write-redirection in a Bash command.

    Tokenized rather than pattern-matched. shlex returns a quoted string as ONE
    word token, so a path that merely *appears* inside quotes never produces a
    `>` operator token and therefore never yields a target. That distinction is
    the whole point: the previous regex matched redirect text anywhere in the
    command, so passing a JSON payload that quoted a redirect -- a test harness,
    a doc example, this hook's own test suite -- was denied as if it were a real
    write.

    Returns None (not an empty list) when the command cannot be tokenized, so
    the caller can tell "parsed, found nothing" from "could not parse".
    """
    lex = shlex.shlex(mark_param_punct(mark_quoted_globs(cmd, commenters)), posix=True,
                      punctuation_chars=_PUNCT)
    lex.whitespace_split = True
    lex.whitespace = " \t"  # bash's blanks; a newline is an operator token
    lex.commenters = commenters
    tokens = []
    try:
        for k, tok in enumerate(lex):
            if k & 0x3FF == 0:
                _check_time()
            tokens.extend(t.translate(_PARAM_PUNCT_BACK) for t in split_operators(tok))
    except ValueError:
        return None  # unbalanced quotes -- caller uses untokenizable_hits

    n = len(tokens)

    def word_at(j):
        """The word at tokens[j], or None for an operator. `$` then `(` is a
        command substitution, read as `$()`: known only at run time."""
        if j >= n or tokens[j] in _OPERATOR_SET:
            return None
        if tokens[j].endswith("$") and j + 1 < n and tokens[j + 1] == "(":
            return tokens[j] + "()"
        return tokens[j]

    def skip_word(j):
        """Index just past the word (or `(...)` group) at tokens[j]."""
        if j < n and tokens[j] == "(":
            return _group_end(tokens, j)
        if j < n and tokens[j].endswith("$") and j + 1 < n and tokens[j + 1] == "(":
            return _group_end(tokens, j + 1)
        return j + 1

    targets = []
    for i, tok in enumerate(tokens):
        if tok in REDIRECT_OPS:
            w = word_at(i + 1)
            if w is not None:
                targets.append(w)
        elif tok in DUP_OPS:
            w = word_at(i + 1)
            if w is not None and not w.rstrip("-").isdigit() and w != "-":
                targets.append(w)
        elif is_tee(tok):
            # tee writes to every file argument up to the end of its command.
            # Flags may precede them, and redirections may sit between them:
            # `tee >/dev/null FILE`, `tee 2>&1 FILE`, `tee >(cat) FILE`. A
            # redirection's operand is skipped here (the loop above checks
            # it), and the scan goes on to the next word.
            j = i + 1
            while j < n:
                cand = tokens[j]
                if cand in COMMAND_BREAKS:
                    break
                if cand in REDIRECT_OPS or cand in DUP_OPS or cand in INPUT_OPS:
                    j = skip_word(j + 1)
                    continue
                w = word_at(j)
                if w is not None and not w.startswith("-"):
                    targets.append(w)
                if cand.endswith("$") and j + 1 < n and tokens[j + 1] == "(":
                    # `tee $(...)`: the file name is the substitution's output,
                    # so every word inside it counts as a tee file too
                    # (`tee $(echo <digest>/f)`). Over-blocks
                    # `tee $(cat <digest>/list)`.
                    end = _group_end(tokens, j + 1)
                    targets.extend(t for t in tokens[j + 2:end] if t not in _OPERATOR_SET)
                j = skip_word(j)
    return targets


def split_operators(tok: str):
    """A run of punctuation cut into bash operators, longest first.

    shlex returns `;>`, `&&>`, `|>`, `||>` and `(>` as one token; bash reads
    each as a control operator followed by `>`. Any other token is returned
    as it is.
    """
    if not tok or any(ch not in _PUNCT for ch in tok):
        return [tok]
    out, i = [], 0
    while i < len(tok):
        op = next(o for o in _OPERATORS if tok.startswith(o, i))
        out.append(op)
        i += len(op)
    return out


def _group_end(tokens, j: int) -> int:
    """Index just past the `)` that closes the `(` at tokens[j]."""
    depth = 0
    for k in range(j, len(tokens)):
        if tokens[k] == "(":
            depth += 1
        elif tokens[k] == ")":
            depth -= 1
            if depth == 0:
                return k + 1
    return len(tokens)


def untokenizable_hits(cmd: str, normalised, cwds) -> bool:
    """Fail-closed check for a command shlex cannot tokenize.

    shlex cannot read every command bash runs: a heredoc whose body holds an
    apostrophe, or nested quotes inside `$(...)`. For such a command the word
    boundaries are unknown, so this check does not try to find the redirect
    targets. It denies when BOTH hold:
      - the text has a write: an output redirection (`>` in any form, after
        removing descriptor duplications such as `2>&1` and `>&-`) or a `tee`
        word, case-folded;
      - some word of the text could resolve to the digest. The text is read as
        written, with ANSI-C `$'...'` decoded, with backslash-newline removed,
        and with its quote characters removed; it is cut into words at blanks,
        operators, quotes and `=`; and every word goes through
        word_hits_digest(strict=True): brace expansion, tilde and parameter
        expansion, glob characters read as patterns, and a word that starts
        with `~`, `$` or `/` and resolves to the state directory
        (`~/.claude/state/...`, `$HOME/.claude/state/...`) counts too.
    A command whose cwd is inside the digest and that has a write is denied.
    """
    if not (has_write_text(cmd) or (normalised is not None and has_write_text(normalised))):
        return False
    variants = _write_variants(cmd, normalised)
    if any(_inside(c, [], DIGEST_DIR) for c in cwds):
        return True
    for v in variants:
        words = set()
        for w in re.split(r"[\s;&|()<>`'\"]+", v):
            if w:
                words.add(w)
                words.update(p for p in w.split("=") if p)
        for w in words:
            if word_hits_digest(w, cwds, strict=True):
                return True
    return False


def check_bash(cmd: str, cwds) -> bool:
    """True when a reading of `cmd` finds a write into the digest.
    Raises _GuardLimit past one of the guard's bounds."""
    for text in [cmd] + strip_heredocs_all(cmd):
        _check_time()
        normalised = shell_normalise(text)
        raw_targets = bash_targets(text)
        norm_targets = None if normalised is None else bash_targets(normalised, commenters="")
        if raw_targets is None or norm_targets is None:
            # Untokenizable: fail closed (see untokenizable_hits).
            if untokenizable_hits(text, normalised, cwds):
                return True
        for target in (raw_targets or []) + (norm_targets or []):
            if word_hits_digest(target, cwds):
                return True
    return False


def analyse(cmd: str, cwds) -> str:
    """The full analysis of one Bash command, in this process: "deny" or
    "allow". Past one of the guard's bounds (README "Bounds"): the in-process
    time budget, the glob or pattern bound, the second reading's bounds or a
    construct it saw left open, it fails closed: "deny" when the text holds a
    write (has_write_text)."""
    _deadline[0] = _clock() + GUARD_TIME_BUDGET_S
    _GLOB_WORK.update(entries=0, calls=0)
    try:
        return "deny" if check_bash(cmd, cwds) else "allow"
    except (_GuardLimit, RecursionError):
        return "deny" if has_write_text(cmd) else "allow"


def child_main() -> None:
    """The child process: {"command", "cwds"} on stdin, "deny" or "allow" on
    stdout. Anything else (an exception, a kill) makes the parent fall back."""
    req = json.loads(sys.stdin.read())
    cwds = [c for c in req.get("cwds", []) if isinstance(c, str)]
    sys.stdout.write(analyse(str(req["command"]), cwds) + "\n")


def decide_bash(cmd: str, cwds) -> bool:
    """True to deny the Bash command `cmd`. The full analysis runs in a child
    process killed after CHILD_TIME_LIMIT_S; a command over CMD_SIZE_LIMIT
    bytes is not analysed. Without an answer from the child the decision is
    has_write_text(cmd), which is linear in the length of the command."""
    if len(cmd.encode("utf-8", "surrogatepass")) > CMD_SIZE_LIMIT:
        return has_write_text(cmd)
    verdict = ""
    try:
        p = subprocess.run([sys.executable, "-I", "-B", os.path.abspath(__file__), ANALYSE_FLAG],
                           input=json.dumps({"command": cmd, "cwds": cwds}), capture_output=True,
                           text=True, timeout=CHILD_TIME_LIMIT_S)
        if p.returncode == 0:
            verdict = p.stdout.strip()
    except (subprocess.TimeoutExpired, OSError, ValueError):
        verdict = ""  # subprocess.run has killed the child on a timeout
    if verdict in ("deny", "allow"):
        return verdict == "deny"
    return has_write_text(cmd)


def _cwds(data):
    """The directories a relative path in the command may be relative to: the
    session cwd from the payload and the hook's own cwd."""
    out = []
    c = data.get("cwd")
    if isinstance(c, str) and os.path.isabs(c) and os.path.isdir(c):
        out.append(c)
    try:
        here = os.getcwd()
    except OSError:
        here = None
    if here and here not in out:
        out.append(here)
    return out


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            allow()
        data = json.loads(raw)
    except Exception:
        allow()

    try:
        tool = data.get("tool_name") or ""
        inp = data.get("tool_input") or {}
        if not isinstance(inp, dict):
            allow()

        if tool in WRITE_TOOLS:
            for key in ("file_path", "filepath", "path", "notebook_path"):
                if targets_digest(str(inp.get(key) or "")):
                    deny(DENY_MSG)

        elif tool == "Bash":
            cmd = str(inp.get("command") or "")
            # No cheap text precheck: bash removes quoting before it opens the
            # file, so `orchestrator\-digest`, `orch""estrator-digest` and
            # `$'orchestrator\x2ddigest'` all name the digest without the text
            # containing it. Every command is tokenized twice -- as shlex reads
            # it, and after shell_normalise() has made shlex's quote removal
            # match bash's -- and denied if either finds a write into it.
            # Each command is also checked as bash's parser reads it
            # (strip_heredocs): heredoc bodies taken out and nested
            # substitutions in double quotes made run-time parts, so a quote
            # there cannot pair with a later one and hide a redirect.
            # The analysis runs in a child process with a hard time limit
            # (decide_bash, README "Bounds"), so the hook always answers well
            # inside its own 10 s timeout.
            if decide_bash(cmd, _cwds(data)):
                deny(DENY_MSG)
    except Exception:
        allow()

    allow()


if __name__ == "__main__":
    if sys.argv[1:] == [ANALYSE_FLAG]:
        child_main()
    else:
        main()
