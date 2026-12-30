# Changelog

All notable changes to bulletproof-orchestrator. Versions follow semver;
`.claude-plugin/plugin.json` is the single version source.

## Unreleased

### Changed
- The README says which release the picture, deck, video and briefing describe, and that the
  suite versions they name are older.

## 0.3.0 — 2026-12-07

The context skill is split in two, so an operator can supply their environment without
taking over the return contract.

### Changed behaviour
- **New skill `orchestrator-environment`** (`skills/orchestrator-environment/SKILL.md`)
  holds the operator-environment template that was in `orchestrator-context`: "Hot
  infrastructure facts", "Memory protocol" and "Fragile-host rules", with the same blank
  placeholders. Its first section tells operators how to supply their own copy.
- **`orchestrator-context` is now the contract only**: untrusted-input framing, the return
  contract (RC-1..RC-8, C1–C4), honest uncertainty and what a subagent cannot do. It points
  subagents at `orchestrator-environment` for environment facts and tells them to treat
  unfilled `<placeholders>` as unknown.
- `scout`, `verifier` and `worker` preload `skills: [orchestrator-context,
  orchestrator-environment]` (before: `[orchestrator-context]`). The verifier's SSH-port
  pointer names `orchestrator-environment`.
- Why: the agents preload skills by bare name, and a user- or project-scope skill with that
  name replaces the plugin's skill as a whole. With one skill, an operator who filled in
  their environment that way also replaced, and froze, the contract. Now they override
  `orchestrator-environment` only (`~/.claude/skills/orchestrator-environment/SKILL.md`
  or `<project>/.claude/skills/orchestrator-environment/SKILL.md`), and contract changes
  keep arriving with plugin updates.
- The skills no longer assert that the operator's `MEMORY.md` "did not load" into a
  subagent. Whether a subagent receives `CLAUDE.md` or a memory index depends on the
  setup; the text now says so and does not assume either way.

### Migration
- If you populated `orchestrator-context` (in a fork, or as your own skill of that name),
  move its three environment sections into your own `orchestrator-environment` copy, then
  drop your `orchestrator-context` change so the upstream contract applies. A leftover
  override of `orchestrator-context` still replaces the contract, as before.

### Tests
- `tests/test_manifest.py`: T1-05 expects the two-skill list; T1-12 checks the contract
  skill's four headings; new T1-24 to T1-31 check the environment skill's frontmatter and
  headings, a size cap on each skill (6,000 chars) and on both together (7,500), that the
  contract appears only in `orchestrator-context` and the environment placeholders only in
  `orchestrator-environment`, the override paths, the verifier's pointer, and that no
  skill asserts the operator's memory did not load. T1-15 (no raw IPv4) covers every skill.
- New `tests/test_environment_override_live.py` (T20, opt-in with
  `ORCHESTRATOR_LIVE_CLAUDE=1`, SKIP otherwise): runs `claude -p --plugin-dir <repo>`
  in a plain temp project and in one with its own `orchestrator-environment`, and reads
  the scout's transcript to check which skill files were preloaded. Subscription login
  only: the run fails unless the session reports `apiKeySource: none`.

### Fixed
- The digest chokepoint (`hooks/orchestrator_digest_append.py`) also strips HTML comments
  that end with `--!>`, and a stray `--!>`, which HTML treats as a comment end like `-->`
  (CodeQL `py/bad-tag-filter`). New `tests/test_digest_append.py` T16-41 and T16-42.

### Documentation
- README: the "What ships" table lists both skills; install step 1 replaces the "private
  fork" advice with the override path and a migration note; the Tests section documents T20.

## 0.2.13 — 2026-11-14 security triage fix

One fix from the 2026-11-13 triage of the 2026-11-10 org security review, and a CI runner
change.

### Security
- **Installer keeps the mode of `settings.json` (triage row 20, #4).** `hooks/install.sh`
  rewrote `settings.json` through a temp file created under `umask 022`, so a
  `settings.json` kept at 0600 (its `env` block often holds tokens) became 0644 after an
  install. The temp file is now created 0600 and given the original file's mode before any
  content is written to it, then moved into place.

### Changed behaviour
- After an install the rewritten `settings.json` has the mode the original had: a file
  that was 0644 stays 0644, one that was 0600 stays 0600 (before: every mode became 0644).
  Nothing else about the installer changes.

### Tests
- `tests/test_install_drift.py` T7-09: the rewritten `settings.json` keeps its mode, with
  originals at 0600, 0640 and 0644.

### CI
- The `tests` job (Python 3.9 and 3.15) runs on the self-hosted runner named by the
  repository variable `BP_RUNNER_LINUX_SUDO`, and falls back to `ubuntu-24.04` when the
  variable is not set (#3).

### Documentation
- README "What ships" reads v0.2.13.

## 0.2.12 — 2026-11-10 security review fix

One fix from the 2026-11-10 org security review, the repository's first CI workflow, and
link updates. The digest write guard (`hooks/digest_write_guard.py`) is unchanged, so
the known limitations listed under 0.2.11 still apply.

### Security
- **Digest append: the sanitiser runs its strip rules to a fixed point.** At 0.2.11
  `sanitize_untrusted` (`hooks/orchestrator_digest_append.py`) ran the rules once, and one
  pass could assemble what it strips: `[ver[verified]ified]` lost its inner marker and the
  halves rejoined as `[verified]`, and ``` ``<!--x-->` ``` lost its comment and became a
  code fence. So text returned by a subagent could put a provenance marker, a fence or an
  HTML-comment delimiter on a digest line. The rules now repeat until the text stops
  changing (at most 8 passes), and the result is checked directly: if it is still changing
  at the bound, or a marker, fence or comment delimiter is left, the append is rejected
  (exit 2, nothing written) with `REJECTED — bullet: ...` or `REJECTED — --task: ...` on
  stderr. The same applies to `--task`.

### Changed behaviour
- A digest append whose bullet or `--task` nests marker text deeper than 8 passes can
  undo is now rejected, where 0.2.11 wrote a line. Ordinary bullets, the word "verified"
  in prose and inline code are written exactly as before (T16-39, T16-40).

### Tests
- `tests/test_digest_append.py` T16-28 to T16-40: nested and split markers with every
  bracket pair, a fence and a comment delimiter rebuilt by stripping, nesting past the
  bound (rejected, no file), a nested forgery in `--task`, and two rows showing ordinary
  text is untouched.
- `tests/test_digest_guard_live.py` (harness only): the temp directory name avoids `zz`
  (a 1-in-200 flake), deep-nesting rows get the time they need on Linux, and six landing
  conditions (case-insensitive filesystem, bash version) come from the platform instead of
  assuming macOS.

### CI
- New `.github/workflows/ci.yml`: on every pull request and push to `main`, compile all
  Python, parse every JSON manifest and run `tests/run_all.sh` (all 15 suites) on
  ubuntu-24.04 with Python 3.9 and 3.15, with zsh installed. Before this the repository
  had no workflow.

### Documentation
- Repository links and install commands (README, SECURITY.md, `plugin.json` homepage)
  point at the `BulletproofSoftwareAI` organization.
- README "What ships" reads v0.2.12.

## 0.2.11 — 2026-11-06 release fix round 11

### Known limitations

The final independent re-verify of 0.2.11 found three shell forms that write the digest and are
allowed; no further fix ships in this release, and README "Not covered" lists them: `\\${` inside
an old-style backtick substitution (which earlier versions denied), a word made of one of the
private-use characters the guard uses internally for operators (which earlier versions denied),
and a `${...}` holding a blank (allowed in every version). The README's `won't` example now says
it is denied only from the state directory.

### Security
- **Digest write guard: `}` closes a group only as the reserved word.** At
  0.2.10 any word `}` put the next word in command position, also an
  argument (`echo }`). So `echo } case x in y)` or `echo } esac` inside a
  case misled the command-position and "always" readings, and a real case
  elsewhere misled the "never" reading: 12 commands with a later digest
  write were allowed, and the write landed in bash 5.3 (denied at 0.2.9).
  Now the second reading counts `{ ... }` groups like `case ... esac`: a `}`
  ends a group only in command position with a group open; anywhere else
  it is a plain word; in command position with no group open the reading
  gives up (bash rejects it). The "always" reading now reads `in` and
  `esac` as the model does (it still opens a case at every word `case`, and
  only the model gives up where bash versions disagree); `esac` is the reserved word only where a
  pattern list may start or in command position inside a case body, so an
  `esac` argument inside a case makes the command-position reading give up
  as README says.
- **Digest write guard: a plain `${...}` keeps its operator characters.** A
  `<`, `>`, `;`, `|` or `&` inside `${...}` cut the word in two, so
  `> ${HOME//<</x}/.claude/state/orchestrator-digest/f`, the `//<`, `//>`,
  `//&`, `//;` and `//|` forms and `tee ${HOME//<</x}/…` were allowed
  although README said such a word is denied (every earlier version allowed
  them; the write lands in bash 5.3 and 3.2). They stay one word now and are
  denied (7 such commands in T18). Only a plain `${NAME...}` is kept whole: one holding a quote,
  backslash, backtick, `$`, parenthesis, brace or blank, bash 5.3's
  `${ cmd; }` and `${|cmd;}`, and the `{` after `$$` are read as before, so
  a write glued inside a nested command (`${x:-$(echo y>f)}`, `<(...)`,
  `` `...` ``) still counts.
- **Over-block removed.** An ordinary `echo "$(case a in a) echo "it's" ;;
  esac)" > out.txt` was denied at 0.2.10 because the "never" reading left
  the apostrophe open. An open "always" or "never" reading is now checked
  as a text (when it does not tokenize, the untokenizable rule applies)
  instead of failing closed; an open command-position reading still fails
  closed. `r="$(case … "won't" …)"; echo "$r" > f` stays denied when run
  from the home or state directory (that text does not tokenize) and is
  listed under the known over-blocks.
- **Docs.** README states the `}` rule, the `esac` rule, the open-reading
  rule and the `${...}` word rule as the code has them; the residue line
  adds a word wrongly put in command position.
- **T18** grows to 804 rows (+52: 38 deny, 4 over, 10 allow), and the
  open-`case` row from 0.2.10 is now `allow`. Of these 53 rows, 25 fail at
  0.2.10 and 7 at 0.2.9 (decision only); the 12 `}`/`esac` commands and
  the 7 `${...}` commands above are among the 0.2.10 failures. The 9
  nested-command `${...}` rows (writes glued inside `$(...)`, a backtick,
  `<(...)`, `${ cmd; }`, `${|cmd;}` and after `$$`) pass at 0.2.10 and pin
  that they stay denied.
- **T19** grows to 159 checks: B12 pins the open-reading rule and an
  `esac` argument in the "always" reading; B14 the `}` rule, including
  that an `esac` ending a case puts the next word in command position in
  the "always" reading too; B15 the plain-`${...}` rule and the `${` forms
  that keep their operators. At 0.2.10 the new T19 fails 13 checks and
  then stops at B15 (`mark_param_punct` does not exist there).
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.11`.

## 0.2.10 — 2026-11-06 release fix round 10

### Security
- **Digest write guard: `case` words read three ways.** At 0.2.9 a `case`
  after `then`, `do` or `{` that follow `((...))`, `]]`, `}`, `esac`, `done`
  or `fi` was not read as the keyword (bash reads all of these as command
  position), so a `"'"` in its pattern body hid a later digest write: 14
  such commands inside `"$(...)"` were allowed, and the write landed in bash
  5.3 (denied at 0.2.7). Now:
  - the second reading runs three times: `case`, `in` and `esac` read in
    command position only (the model), as reserved words wherever they
    appear, and never. The command is checked on each distinct text and
    denied if any holds a digest write; a construct left open in any of the
    three fails closed. The three readings share one work budget of three
    times a single reading's, so their total work is at most three times
    0.2.9's bound, inside the same 2 s clock and 3 s child limit;
  - the model itself now puts the next word in command position after a
    `((...))` command, `]]`, a `}` that ends a group, `esac`, `done` and
    `fi`.
- **Over-blocks added.** A `case` that bash reads as an argument opens a case
  in the "always" reading: with a `"'"` after it, a digest write bash never
  runs is denied (7 commands, e.g. `$(echo time case a in a) …`), and
  an argument `case` that never closes (`echo "$(echo case a in x)" >
  out.txt`) is denied with any write. 30 ordinary case scripts and the 20
  ordinary commands that write other files stay allowed.
- **Docs.** README "Heredocs and nested quotes" states the three readings,
  the shared budget and the fail-closed rule, and the full command-position
  list; the "outside the model" line now names the residue (a mix of keyword
  and argument `case` words that none of the three readings matches); the
  known over-blocks add the "always" reading.
- **T18** grows by 119 rows: 80 commands with a `case` after each of these
  positions (75 deny, 5 over), 30 ordinary case scripts (allow), 8 commands
  around `time`, assignments and redirections whose decision changed, and
  one open-`case` over row. Of these, 25 fail at 0.2.9 and 0.2.8, 6 at
  0.2.7, 48 at 0.2.6 and 49 at 0.2.5 (decision only).
- **T19** grows to 134 checks: B12 pins the three readings (each distinct on
  a crafted command, the order, one shared budget of three times, an open
  reading raises); B13 pins that the command-position reading alone opens a
  `case` after `time -p`, `((...))`, `]]`, `}`, `)`, `esac` (after `;;` and
  without it), `done`, `fi`, `for ((...))`, `while ((...))`,
  `function my-f {` and `function .f` (9 of these 13 fail at 0.2.9), so the position fixes do not lean on the other
  two readings; B5 pins that `tee.log`, `my-tee`, `a.tee` and `x-tee-y`
  count as the word `tee` in the cheap check, as README says; B7 pins that a
  child exiting non-zero is not believed (allow with a write denies; deny
  without one allows).
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.10`.

## 0.2.9 — 2026-11-06 release fix round 9

### Security
- **Digest write guard: a hard time limit.** 0.2.8 checked its clock only at
  some points, and work between them ran past the hook's 10 s timeout (after
  which Claude Code does not block the call), so the write landed: deeply
  nested plain braces (`tee {{{…}}}`, quadratic in `_brace_split`), a long run
  of `*` after a run-time part (`_matches_dir`), and a long digit run (the
  fail-closed check's own regular expression, `\d*>&`, quadratic). Now:
  - the hook runs the analysis in a child process (the same script with
    `--analyse`, the command on stdin) and kills it after 3 s;
  - a command over 16 KB (UTF-8 bytes) is not analysed at all;
  - without an answer from the child (killed, crashed, no Python) the hook
    denies when the command's text holds a write and allows otherwise. The
    check is linear in the command's length: single passes and one regular
    expression with no quantifier. It reads the text as written, unquoted,
    and with every backslash escape decoded as `$'...'` decodes it, and
    counts a `>` that is not a descriptor duplication, or the word `tee` in
    any case. A text with more than 100,000 `>` or backslashes counts as
    holding a write without reading each one;
  - inside the child, the analysis still watches its clock (now 2 s) and
    fails closed the same way; `_brace_split` pairs braces in one pass and
    brace expansion reads at most 1,000,000 characters per word; a run of `*`
    and run-time parts is one pattern part, and a partly known word of more
    than 4,096 parts fails closed. The quadratic `_DUP_TEXT_RE` is gone.
- **Digest write guard: command position after `coproc`, `time -p` and
  `function NAME`.** At 0.2.8 `coproc C { case …; }`, `coproc C while case …`
  and `time -p { case …; }` inside `$(...)` hid a later write (denied at
  0.2.7; the write landed in bash 5.3). `time -p` now keeps the next word in
  command position; `coproc` in command position (bash 3.2 has none) and
  `time --` (bash versions disagree) make the second reading give up, so the
  command is denied when it holds a write. A `function` name may hold any
  characters bash allows (`function my-f {`, `function my.f {`).
- **Docs.** README "The hard limit" states the child-process limit, the size
  cap and the exact fallback rule; "Not covered" adds `{t,}ee`, `${x:-tee}`,
  `t${x}ee` and `$(echo tee)` as the tee name; the known over-blocks add a
  command over 16 KB or past 3 s with any write, `coproc`, `time --`, and
  `$(((1)); case …)`. An error inside the analysis now falls back to the
  cheap check instead of allowing.
- **T18** grows from 533 to 633 rows: the round-8 re-verifier's n2 (`case`
  in every command position, including the three regressions and the Y9 and
  Y14 shapes), n3's 20 ordinary commands, n6 (`coproc`, `time -p`,
  `function` forms), n7 (the Y10 `function my-f` shapes) and r9 rows; six
  `limit` rows for the tee names in "Not covered"; seven rows with a
  `function` name of non-identifier characters, also starting with one, and
  a body with or without a brace (`function my-f case …`, `function .f case
  …`, `function .g { case …; }`, which bash 5.3 accepts; 0.2.8 allowed the
  three that start with a non-letter, and the write landed); and two `over`
  rows for `time --` and `coproc` with a write elsewhere. Of the 100 new
  rows, 10 fail at 0.2.8, 9 at 0.2.7, 62 at 0.2.6 and 72 at 0.2.5 (decision
  only; a guard past the 10 s timeout counts as allowing).
- **T19** is rewritten (108 checks): the hard limit with a stubbed child
  process (killed, crashed, nonsense, not started; the timeout passed; the
  answer used; the size cap in bytes) and with a real child killed after
  1 ms; each in-process clock check on its own (driven clock); the glob,
  pattern and brace bounds and their constants; the cheap check's spellings;
  and generous wall-clock rows: the cheap check on 1 MB and 5 MB inputs built
  to be slow, and the real hook on the round-7 and round-8 re-verifiers'
  slowest commands, each denied in under 8 s.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.9`.

## 0.2.8 — 2026-11-06 release fix round 8

### Security
- **Digest write guard: it no longer fails open by running out of time.**
  A `PreToolUse` hook that runs past its 10 s timeout does not block the
  call. At 0.2.7, a `tee` to the digest after 10 quoted `'/*/*/*/*/*/x'`
  words took the guard 30.7 s, and after 20 words 39.5 s: bash does not glob
  a quoted word, but the guard did, walking the filesystem for each. With 6
  words (12.6 s) the write landed. No test pinned the work budget either:
  removing it slowed the 405 KB nested heredoc from 0.3 s to 5.7 s and
  failed nothing. Now:
  - the guard measures its own time and, past 3 s, denies a command whose
    text holds a write and allows the rest;
  - a quoted or backslash-escaped `*`, `?` or `[` is literal, as in bash, and
    no directory is read for it;
  - pathname expansion reads at most 20,000 directory entries per command,
    then the guard fails closed the same way.
  The 20-word case, 10 unquoted `/*/*/*/*/*` words and the 405 KB nested
  heredoc are now denied in 0.2 to 0.6 s.
- **Digest write guard: the fail-closed check sees the spellings the main
  reading decodes.** At 0.2.7 a command past the bounds whose only write was
  `t\`-newline-`ee`, `$'\x74'ee`, `t$'\145'e`, `$'\u0074ee'`, `'t'"ee"` or
  `te\e` was allowed. `has_write_text` now checks the text as written, with
  ANSI-C `$'...'` decoded, with backslash-newline removed, and with every
  quote character and backslash removed.
- **Digest write guard: `case`, `in` and `esac` count as reserved words
  only in command position.** At 0.2.7 an `esac` inside `[[ ]]`, an array
  assignment, a `for` list, a here-string or an argument (`echo esac`)
  closed the case early in the second reading, and a quote then hid a
  write. The reader now tracks command position (after `;`, `&`, `|`, `&&`,
  `||`, `(`, a newline, `then`/`do`/`else`/`elif`/`if`/`while`/`until`, `!`,
  `{`, `time`, `coproc` and `function NAME`), `[[ ... ]]`, `name=( )` and
  `name+=( )`, and `for`/`select` names and lists. Where bash 5.3 and 3.2
  read the word differently (an `esac` that is not the reserved word inside
  a case, `case` or `in` as a subject or pattern word, a `(` in a `for`
  list), the second reading gives up and the command is denied when its text
  holds a write.
- **Docs.** The README now calls the guard a speed bump, not a boundary,
  says exactly which bash constructs the second reading models, states the
  time and glob bounds and the exact fail-closed write check, and lists the
  classes known not to be covered. It no longer says the reader nests "as
  bash does", that the fail-closed check looks for "a `tee` word", or that
  no command hiding a write is known.
- **T18** grows from 417 to 533 rows: 97 rows from the round-7
  re-verifier's m1-m6, m8 and m9 cases, 16 ordinary commands that must stay
  allowed (`case` in command position, arrays, `[[ ]]`, here-strings,
  `for` loops, quoted globs), and three `for`-loop rows. Of the 116 new
  rows, 34 fail at 0.2.7, 25 at 0.2.6 and 62 at 0.2.5 (decision only; a
  guard past the hook's 10 s timeout counts as allowing).
- **T19** (`tests/test_digest_guard_bounds.py`, new, 28 checks) pins the
  work budget, the glob bound and the time budget by counters and a driven
  clock, not by the machine's speed; the quoted-glob rule; the fail-closed
  write spellings; and, as one generous wall-clock row, that the real hook
  decides the three worst cases above in under 8 s. T19 fails at 0.2.7.
- The known over-blocks grow: past the glob bound or the 3 s budget, or with
  a reserved word where bash versions disagree, a command with any write
  (even `> /dev/null`) or the word `tee` is denied.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.8`.

## 0.2.7 — 2026-11-06 release fix round 7

### Security
- **Digest write guard: the second reading fails closed at its bounds.**
  0.2.6 caught a `RecursionError` from the second reading and dropped that
  reading, so a deeply nested prefix (`${x:-` 1000 deep, `"$(echo "` 600 deep,
  `$(echo ` 1000 deep) followed by a heredoc and a write was allowed, and the
  write landed in bash 5.3 and 3.2. The README "Bounds" item already promised
  the opposite. The reading now stops at 100 levels of nesting, at a work
  budget of 4 steps per character plus 200,000, or at Python's recursion
  limit, and the command is then denied when it holds any write (`>` other
  than a descriptor duplication, or a `tee` word). A 405 KB command of 290
  nested heredocs, 9.7 s at 0.2.6, is now decided in 0.23 s (1.1 s at a
  1-minute load of 111; 18.6 s there without the work bound).
- **Digest write guard: a construct left open fails closed.** A quote,
  `$(`, `${`, backtick or arithmetic still open at the end of the text it
  sits in (the command, a backtick body, an unquoted heredoc body) now makes
  the second reading give up, and the command is denied when it holds any
  write. Bash skips such a substitution at run time and runs the rest, so
  `` echo `echo it's` >/dev/null; echo x > <digest>/f # ' ``, a heredoc body
  holding `$(echo it's` or `` `echo it's ``, and four similar shapes were
  allowed while the write landed, at 0.2.6, at 0.2.5 and in this round's
  first draft (found by this round's own probes).
- **Three constructs nest as in bash.** Each was allowed, and its write
  landed:
  - the `)` of a `case` pattern inside `$(...)`, with or without the leading
    `(`;
  - `$((echo a); echo "'")`, which bash reads as `$( (...`;
  - an old-style backtick inside double quotes holding a quote
    (`` "`echo "'`" ``). Bash ends it at the first unescaped backtick and
    removes `\$`, `` \` ``, `\\` (and `\"` in double quotes) before
    reading its body.
- **T18** grows from 305 to 417 rows:
  - the round-6 re-verifier's k1, k4 and k5 cases;
  - the deep k2/k3 shapes (built by `nest()` and `nested_hd()`);
  - bound rows: past the bounds with `> /dev/null` is an `over`, and with no
    write is `allow`;
  - two rows for `case` used as a plain word;
  - three rows with an escaped backtick or `\$(` and a quote in a heredoc
    body (these pass at 0.2.6 too; they kill mutant R4);
  - ten `R7 open` rows: seven shapes whose write landed, two that bash
    rejects (`over`), and one with no write (`allow`);
  - eight `over` rows: each kind of construct left open, with a write to
    another file;
  - eight `allow` rows: closed constructs the reader must not take for open
    ones (a quoted heredoc body holding `$(` or an odd backtick, escaped
    backticks and `\$(` in a body, `case (a)` in `$(...)`, `\\'` in a
    backtick body, `case` as an argument).
  The 405 KB nested-heredoc case is decision-only (`DECISION_ONLY_CASES`):
  it is never run in a shell. T18's shell runs now start each bash in its
  own session and kill its process group afterwards, so a nested command
  leaves no processes behind. Of the 112 new rows, 27 fail at 0.2.6 and 41
  at 0.2.5. They kill the re-verifier's surviving mutant R1 (paren depth
  ignored inside `$(...)`), and R4 and R5, which the open-construct rule
  had turned into over-blocks.
- Two known over-blocks are added: a command past the reader's bounds, or
  with a construct left open, with any write; and a `$((` that bash cannot
  parse, which the guard reads as `$( (`.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.7`.

## 0.2.6 — 2026-11-05 release fix round 6

### Security
- **Digest write guard: the heredoc shapes 0.2.5 missed are closed.** The
  round-5 re-verify found commands that 0.2.5 (and 0.2.4) allowed while the
  write landed in bash 5.3 and/or 3.2:
  - a `<<` that is not a heredoc (`$[1<<2]`, `${HOME//<</x}`,
    `${HOME:1<<1}`, `${X:-<<E}`) before a real heredoc: the fake opener
    swallowed the rest of the command in the second reading;
  - a `<<$'EOF'` delimiter (read as `$EOF`);
  - a heredoc inside a double-quoted `$(...)` whose body holds a `"`;
  - `EOF)` ending a heredoc inside `$(...)` on the same line (bash 5);
  - a heredoc nested in a `$(...)` of an unquoted body;
  - with no heredoc at all, `"$(echo "'")"` and similar nested quotes in
    double quotes, before a write and a comment quote.
  `strip_heredocs` is now a small recursive reader (`_Reread`) that reads
  `$(...)`, backticks, `${...}`, `$[...]`, `$((...))`, `((...))` and double
  quotes with their own nesting, finds heredocs inside all of them, decodes
  `$'..'` and `$"..."` delimiters, honours a backslash-newline inside the
  delimiter word, ends a body at `DELIM)` inside `$(...)`, and turns
  `$(...)`, backticks and quote-holding `${...}` inside double quotes into
  run-time parts. It runs on every command, not only on commands with a
  heredoc. The reading as written is still checked as well. Two more shapes
  found this round are closed the same way: `<<E\`-newline-`OF`, and a
  heredoc inside `(( $(...) ))`.
- **The README says exactly what is modelled.** The "Heredocs and nested
  quotes" item lists the constructs the second reading models. After "Not
  covered", a paragraph says that any other construct is read as shlex reads
  it, so a quote there may still pair with a later one, and that no such
  command is known.
- **T18** grows from 220 to 305 rows: 78 deny and 7 allow (`R6`). They are
  the re-verifier's c1, c2 and c3 cases and this round's own c4 and c5. At
  0.2.5, 20 of them fail. The c2 rows kill the re-verifier's surviving
  mutants N2, N3, N5, N6, N8 and N9; on each mutant the row is allowed and
  lands in bash 5.3 and 3.2. One c1 row, `>(cat <<EOF ...)`, is not in T18:
  its write landed in only some runs, and T18 holds only deterministic rows.
  The guard denies it.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.6`.

## 0.2.5 — 2026-11-05 release fix round 5

### Security
- **Digest write guard: a heredoc body no longer hides a later write.**
  shlex does not know heredocs, so a quote in a body (`don't`, `he said "hi`)
  paired with a later quote (in a comment, in a second heredoc) and turned
  the real `>` or `tee` between them into part of one quoted word. Six such
  commands were allowed at 0.2.2, 0.2.3 and 0.2.4, and the write landed in
  bash 5.3 and 3.2. A command with a heredoc is now also read with the
  bodies taken out (`strip_heredocs`): `<<WORD`, `<<-WORD`, `<<'WORD'`,
  `<<"WORD"`, `<<\WORD`, several per line, a heredoc inside an unquoted
  `$(...)`. An unquoted body keeps its `$(...)` and backtick substitutions,
  which bash runs. The reading as written is kept too, so nothing 0.2.4
  denied is allowed. *Correction (0.2.6):* this did not close every shape,
  and a wrong guess in the new reading could leave a write allowed (not only
  over-block); the shapes it missed are listed under 0.2.6.
- **`tee` with a prefix before `$(...)`** (`tee ./$(echo <digest>/f)`,
  `tee ~/$(...)`) was already denied, but no test pinned it: the
  re-verifier's mutant O3 (`cand == "$"`) survived and let it through. Two
  T18 rows now kill it.
- **Docs.** The README and the guard's docstring list heredocs under what the
  guard blocks, and two more known over-blocks: heredoc body text that spells
  a write into the digest (also under a quoted delimiter), and a run-time
  word with literal text of the name between run-time parts
  (`> ${A}/${B}-${B}.log`, `> ${OUT}t/f`). The fail-closed item now says an
  *unpaired* quote, which is when a heredoc body makes a command
  untokenizable.
- T18 grows from 203 to 220 rows: 12 deny, 2 allow and 3 over. At 0.2.4, 10
  of the new rows fail (the 6 re-verifier rows and 4 more heredoc forms).
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.5`.

## 0.2.4 — 2026-11-05 release fix round 4

### Security
- **Digest write guard: the 0.2.3 regression is fixed.**
  `echo x | tee $(echo <digest>/f)` was denied by 0.2.2, allowed by 0.2.3,
  and the write landed in bash 5.3 and 3.2. The cause: 0.2.3 read a `$(...)`
  tee argument as one run-time word and skipped the words inside it. Every
  word inside an unquoted `tee $(...)` now counts as a tee file again. As a
  side effect, `tee $(cat <digest>/list)` is denied too (an over-block, now
  listed).
- **The docs now say what the guard is.** It is a speed bump against an
  accidental direct write by the model, **not a security boundary**, and it
  reads commands with bash semantics. The README and the guard's docstring
  give three lists:
  - the forms the guard blocks;
  - the forms it does **not** cover:
    - writes inside double-quoted command substitution;
    - bracket-expression globs (`[[:class:]]`, `[^x]`, `[[=x=]]`, `[[.x.]]`);
    - zsh-specific syntax, although zsh is the default Bash-tool shell on macOS;
    - `tee` reached by a glob, a brace spelling or a variable;
    - eval-like forms (`sh -c`, `zsh -c`, `source <(...)`, array-subscript
      evaluation, besides `bash -c` and `eval`);
    - the `cd`/`pushd`/`$OLDPWD`/`~-` family;
    - reassigned known variables;
    - run-time-only targets;
    - writers other than redirections and `tee`;
  - the over-blocks it is known to cause:
    - any word `tee`;
    - an untokenizable command that writes any file under the state directory;
    - `$((3 > 2))` with the cwd inside the digest.
- The 0.2.3 README sentence "`tee` (however it is spelled)" was false and is
  gone.
- T18 (`tests/test_digest_guard_live.py`) grows from 144 to 203 rows. It now
  has two new row types: `over` (denied, and nothing lands) and zsh rows
  (run in zsh only). The 59 new rows are:
  - the regression;
  - 6 rows for guard parts no earlier row exercised: the unknown-variable
    `${VAR:-w}` branch, `${VAR%p}` stripping, cwd joining for a word that
    starts with a run-time part, the `=` split in the fail-closed check,
    the end-or-descend check, and `~-` from `$OLDPWD`;
  - the two bounds (256 expansion alternatives; recursion depth);
  - 5 over-blocks;
  - 32 bash and 13 zsh documented limits.
  At 0.2.3, 2 of the 203 rows fail: the regression and its over-block.
  Re-run mutants of the guard: 18 of 19 are killed, and the one survivor is
  equivalent. 4 of the 18 killed had survived round 3 and opened a hole:
  `EXPANSION_LIMIT` removed, RecursionError allowed, the unknown-variable
  `:-` branch, and `${VAR%p}` stripping.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.4`.

## 0.2.3 — 2026-11-05 release fix round 3

### Security
- **Digest write guard: four more ways past it are closed.** In 0.2.2 each
  of these was allowed and the write landed in the digest under bash 5.3 and
  3.2:
  - *Glued operators.* shlex returns `;>`, `&&>`, `|>`, `||>` and `(>` as one
    token, so `echo x;>f`, `true&&>f`, `(>f)` and `echo $(>f)` were not seen as
    redirections. Runs of punctuation are now cut into bash's operators, and
    a newline ends a command.
  - *`tee` files after a redirection.* The `tee` scan stopped at the first
    redirection, missing `tee >/dev/null FILE`, `tee 2>/dev/null FILE`,
    `tee 2>&1 FILE` and `tee >(…) FILE`. It now reads every word to the end of
    the tee command, skipping redirections with their operands and process
    substitutions. `tee` is matched case-insensitively (`TEE` runs it on
    APFS).
  - *Commands shlex cannot tokenize* (a heredoc whose body has an apostrophe;
    nested quotes in `$(…)`) fell back to a text regex without ANSI-C, brace
    or glob handling. They now fail closed: denied when the text has an
    output redirection or `tee` AND a word, read as written, ANSI-C-decoded or
    quote-stripped, could name the digest or names `<config-dir>/state/`
    through `~`, `$…` or an absolute path.
  - *Expansions.* `${VAR:-w}`, `${VAR-w}`, `${VAR:=w}`, `${VAR:+w}`,
    `${VAR#p}`, `${VAR%p}` (and `##`, `%%`), `~+`, `~-` and `$PWD` (the
    session cwd) are expanded. A part that cannot be resolved (a variable
    the hook's environment lacks, `$(…)`, backticks, other `${…}` forms) is
    treated as any text, and the word is denied when the rest could still name
    the digest and the word spells part of `orchestrator-digest`. A word with
    more than 256 expansion alternatives is denied.
- New T18 (`tests/test_digest_guard_live.py`): 144 rows. The round-2
  re-verifier's 72-row probe, plus 72 rows of our own. Each row is decided by
  the guard and then run in every bash found under a throwaway `HOME`. Of
  the 144: 106 deny rows (each must also really land, except 7 noted rows: an empty append, a write a platform tool refuses, or a fail-closed over-block),
  31 allow controls (must not land), and 7 documented-limit rows, pinned
  (allowed, and they land). At 0.2.2 the suite gives 92 passed, 52 failed. Every T14 row still passes
  (80/80). One 0.2.2 over-block is fixed: `tee FILE < digest` is no longer
  denied.
  Not every 0.2.2 denial was kept: `tee $(echo <digest>/f)` was denied
  by 0.2.2 and allowed by 0.2.3, and the write landed (a regression found by
  the round-3 re-verify, fixed in 0.2.4).
- Documented limits gain two: a symlink created by the same command and then
  written through (`ln -s <digest> L; > L/f`), and extended globs enabled by
  the same command (`shopt -s extglob`).
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.3`.

## 0.2.2 — 2026-11-04 release fix round 2

### Security
- **Digest write guard reads redirect targets the way bash does.** 0.2.1
  matched the raw command text before quote removal, so a redirect or `tee`
  into the digest was allowed when the directory name was spelled with
  ordinary shell quoting: `orchestrator\-digest`, `orchestrator-""digest`,
  `orchestrator-'digest'`, `$'orchestrator-digest'`, `$'orchestrator\x2ddigest'`
  and `tee …/orch""estrator-digest/…` all wrote into the digest. The guard now
  tokenizes every Bash command twice, as before and after a pass that makes
  shlex's quote removal match bash's (ANSI-C `$'…'` decoded, `$"…"`,
  backslash-newline, comments only at the start of a word), applies brace
  expansion and pathname expansion against existing files to each redirect and
  `tee` word, and denies if any result is in the digest. A word that
  brace-expands past 4,096 words is denied. Every form 0.2.1 denied is still
  denied (T14 46 → 80 rows). The README names `bash -c` / `eval` strings as
  one of the documented run-time-path limits.
- The marketplace pin moves to `bulletproof-orchestrator--v0.2.2`.

## 0.2.1 — 2026-11-04 release fix round

### Security
- **Digest write guard closes its bypasses.** It now denies every Bash
  redirection that opens the digest for writing: `>|`, `&>`, `&>>`, `>& file`
  and `<>` were allowed before (shlex emits each as one token that never
  matched `>`/`>>`), as was `tee` spelled by path (`/usr/bin/tee`) and a path
  written with `$HOME` or `${HOME}`. Paths are compared case-insensitively, so
  `.../ORCHESTRATOR-DIGEST/...`, which on the default macOS and Windows
  filesystems is the digest directory, is denied too. Descriptor duplication
  (`2>&1`, `>&2`) is still allowed. The README now states that the guard is a
  guard-rail, not a sandbox (`cp`, `sed -i` and interpreters are not
  intercepted).
- **`scout` is read-only again.** `agents/scout.md` no longer sets `memory:`.
  With auto-memory on (the Claude Code default) a `memory` key makes Claude
  Code add `Read`, `Edit` and `Write` to the agent's tools, so `scout` had
  write access. T1-23 keeps the key out.

### Fixed
- `hooks/install.sh` shell-quotes the registered hook commands, so a prefix
  containing a space no longer registers four commands that cannot start.
  Paths without special characters register byte-identical commands, and
  earlier unquoted or `-B`-less entries still count as already registered.
- `hooks/install.sh` pre-flights `digest_write_guard.py` as well, so the
  pre-flight covers all four registered hooks.
- `hooks/install.sh` registers the interpreter it pre-flighted with (`PYTHON`,
  default `python3`) instead of always `python3`.
- Delegation nudge N4 no longer counts Reads with a `limit` at their full file
  size, which overstated "KB of file text read".
- The digest size notice (over 200 lines) no longer tells the orchestrator to
  truncate the digest, which the write guard denies. The digest is
  append-only.

### Changed (documentation)
- README, `plugin.json`: the citation contract is enforced for digest bullets
  only; RC-1..RC-6 are guidance. The router hint is two lines; the injector
  runs on every `SessionStart`; plugin subagents log a warning for ignored
  frontmatter keys; agent memory for `verifier`/`worker` lives in
  `<project>/.claude/agent-memory/`; `claude plugin update` overwrites edits
  to the installed `SKILL.md`; where the tests live after a marketplace
  install; `install.sh` needs an existing `settings.json` and has
  `--check-name`; the 15,000-token description budget is this project's
  assumption, not a Claude Code limit.
- The context skill's memory protocol is now a template: this plugin ships no
  memory server and no memory hook. `verifier.md` no longer names guards the
  plugin does not ship.
- `SECURITY.md`: fixes land on `main` and the next tagged release; the project
  has no third-party runtime dependencies.
- Comments, docstrings and fixtures no longer describe one machine's setup.

## 0.2.0 — 2026-10-29 dogfood port

### Added
- **Plugin-registered hooks.** `hooks/hooks.json` registers the router
  (`UserPromptSubmit`), delegation nudge (`PreToolUse` `Grep|Read`), posture
  injector (`SessionStart`) and digest write guard (`PreToolUse`
  `Write|Edit|NotebookEdit|Bash`). Installing or updating the plugin now
  installs or updates the hooks; no settings.json edit is needed.
- `BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS=off` silences the plugin's hooks, for
  users who run the optional managed install instead. `off`, `0`, `false` and
  `no` are accepted in any case (`OFF`, `False`, `NO`, ...); any other value,
  or unset, leaves the hooks on. Earlier builds of this branch accepted only
  the exact lowercase `off`, so a mis-cased value silently left every hook
  running beside a managed install.
- `BULLETPROOF_ORCHESTRATOR_HEADLESS_MARKERS`: operator-defined substrings that
  label prompts from your own headless loops in the shadow log.
- `CLAUDE_CONFIG_DIR` is honoured everywhere: state, the installer prefix and
  the test suites.
- `config.example`, a Configuration section in the README.
- Opt-in **live environment test group**, enabled with
  `ORCHESTRATOR_LIVE_CHECKS=1`: T7-40 (installed-hook drift) and the T12
  transcript-corpus replay. Without the flag both print a SKIPPED line with the
  reason, so `tests/run_all.sh` passes on a clean machine. With the flag a
  missing precondition fails; T7-40 now also fails when an installed copy is
  missing (`absent=[...]`), where it used to report `drift=none`.
- Tests: digest-guard Bash tokenizer matrix (T14), hooks.json checks (T1-16..19),
  plugin.json/marketplace.json version agreement (T1-20), headless markers
  (T4-55/56), `CLAUDE_CONFIG_DIR` relocation and chokepoint location (T17-60/61).
- T1-19 now feeds each hook a payload that makes it act (a delegate-shaped
  prompt, a SessionStart, a broad Grep, a Write into the digest) and asserts
  silence for every accepted kill-switch spelling; new T1-21 is the positive
  control (the same payloads are NOT silent when the switch is unset or `on`).
  The T14 guard suite now also asserts the guard prints **nothing** (not `{}`,
  not an empty envelope) when it has no opinion.

### Changed
- **Digest write guard tokenizes Bash commands** with `shlex`, so a command that
  only mentions the digest path (quoted JSON, `grep`, `<` input) is no longer
  denied; real `>`, `>>` and `tee` writes still are. It also exits silently
  when it has no opinion, so it can no longer discard another hook's
  `updatedInput` rewrite.
- `scout` is pinned to `model: sonnet`; `verifier` and `worker` still inherit.
- The posture injector and the guard's deny message name the digest chokepoint
  **next to the running hook** (plugin `hooks/` dir, or the managed install
  directory) instead of a hardcoded `~/.claude/scripts/governance/` path.
- `hooks/install.sh` is now documented as the optional managed/hardened path.
  It defaults to `${CLAUDE_CONFIG_DIR:-~/.claude}` and writes hook timeouts in
  **seconds** (10). Earlier versions wrote 2000/3000/5000, which Claude Code
  reads as seconds.
- `tests/test_install_drift.py` seeds its sandbox from your real settings.json
  when one exists, else from `tests/fixtures/settings.sample.json`, so the suite
  runs on a machine that has never configured Claude Code.
- README rewritten to describe what ships (the old "Phase 2 only" status was
  stale).

### Fixed
- **Python 3.9.** The managed installer's stdlib-collision check (H-6b) used
  `sys.stdlib_module_names`, which exists only on Python 3.10+. On Apple's
  `/usr/bin/python3` (3.9) every managed install failed with a misleading
  "collides with a stdlib module name". On 3.9 the check now resolves the name
  with `importlib.util.find_spec` and counts it as stdlib when it is built in
  or lives in the stdlib directory (not site-packages). A check that cannot
  run now says so (`--check-name` exits 2) instead of reporting a collision.
- **No bytecode litter.** Every hook command (`hooks/hooks.json` and the ones
  `hooks/install.sh` registers) runs `python3 -B`, so hooks no longer write
  bytecode caches into `$HOME/Library/Caches` under Apple's Python. The test
  suites start scripts the same way, which fixes the "writes nothing" cases
  that failed on that interpreter.
- New tests: T1-22 (hook commands use `-B`), T7-08 (legacy entries are not
  duplicated), T7-23 (a check that cannot run is not reported as a
  collision). T7-20..22 now assert exact exit codes and cover all five
  shipped basenames.

### Removed
- `hooks/subagent_completion_gate.py` and `tests/test_subagent_completion_gate.py`.
  The SubagentStop completion gate belongs to **bulletproof-validation-gate**.
  The stale references to it in `install.sh`'s stdlib-collision error and in
  the orchestrator-context skill are gone too.

### Migration
- **Managed installs (`hooks/install.sh`) from earlier builds** registered
  plain `python3 <dir>/<hook>.py`. Re-running the 0.2.0 installer treats those
  entries as already registered and does not add `python3 -B` duplicates. To
  get `-B` on a managed install, change those command strings by hand, or
  remove them and re-run the installer.
- **If you ran `hooks/install.sh` with 0.1.0:** your settings.json has hook
  timeouts of 2000/3000/5000. Either re-run `install.sh` from 0.2.0 after
  removing the four old entries, or edit those four timeouts to `10`. If you
  now also enable the plugin, set `BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS=off`
  or uninstall the copied hooks, or every hook fires twice.
- **If you only enabled the plugin:** the hooks are new for you and start in
  shadow mode (log only). Set `ORCHESTRATOR_MODE=live` when ready. The digest
  write guard is active immediately; it only blocks direct writes to
  `<config-dir>/state/orchestrator-digest/`.

## 0.1.0 — 2026-07-27

- Initial release: `scout`, `verifier`, `worker` subagents, the
  `orchestrator-context` skill, the digest chokepoint, Phase 3 hook scripts and
  the `install.sh` copy-installer.
