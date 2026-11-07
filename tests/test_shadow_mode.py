#!/usr/bin/env python3
"""T14 — shadow mode across ALL THREE hooks (architecture.md §9.6, SA-1).

The claim shadow mode makes is load-bearing: the operator approved global scope,
threshold 2 and a third global hook partly on the strength of "in shadow, the
headless loops receive nothing from any of the three hooks". An earlier revision
made that claim while the SessionStart injector sat outside shadow control, so
the loops would in fact have received its full payload on every session. A
stated protection that does not exist is worse than a known gap.

This suite is that claim, asserted rather than documented. It runs the same
matrix against all three shipped hooks:

  - shadow is the DEFAULT (no variable set at all)
  - an unrecognized value means shadow, not live -- failure goes the safe way
  - live emits AND logs
  - precedence *_DISABLED -> *_SKIP_HEADLESS -> ORCHESTRATOR_MODE, verified by
    setting the higher-precedence switch WHILE live, which must still be silent
  - one variable governs all three: a single ORCHESTRATOR_MODE=live flips
    every hook, so they cannot drift into mixed states
  - the log lands 0700/0600 even under umask 000
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HOOKS = Path(__file__).resolve().parent.parent / "hooks"
SESSION = "sess-abcdefgh12"

# (label, script, disabled_var, skip_var, payload)
TARGETS = [
    ("route", HOOKS / "orchestrator_route.py",
     "ORCHESTRATOR_ROUTE_DISABLED", "ORCHESTRATOR_ROUTE_SKIP_HEADLESS",
     {"session_id": SESSION, "prompt": "find the config loader"}),
    ("nudge", HOOKS / "delegate_nudge.py",
     "DELEGATE_NUDGE_DISABLED", "DELEGATE_NUDGE_SKIP_HEADLESS",
     {"session_id": SESSION, "tool_name": "Grep",
      "tool_input": {"pattern": "err", "output_mode": "content"}}),
    ("session_context", HOOKS / "orchestrator_session_context.py",
     "ORCHESTRATOR_CONTEXT_DISABLED", "ORCHESTRATOR_CONTEXT_SKIP_HEADLESS",
     {"session_id": SESSION, "source": "startup"}),
]


def run(script, payload, env_extra=None, umask=None):
    root = Path(tempfile.mkdtemp(prefix="t14-home-"))
    try:
        env = dict(os.environ)
        env["HOME"] = str(root)
        env.pop("CLAUDE_CONFIG_DIR", None)  # state must land in the sandbox HOME
        for key in list(env):
            if key.startswith(("ORCHESTRATOR_", "DELEGATE_NUDGE_")):
                del env[key]
        env.update(env_extra or {})
        kwargs = {}
        if umask is not None:
            kwargs["preexec_fn"] = lambda: os.umask(umask)
        proc = subprocess.run(
            [sys.executable, "-B", str(script)], input=json.dumps(payload), env=env,
            capture_output=True, text=True, timeout=30, **kwargs
        )
        logdir = root / ".claude" / "state" / "orchestrator-shadow"
        rows, logfile = [], None
        if logdir.is_dir():
            for p in sorted(logdir.glob("*.jsonl")):
                logfile = p
                for line in p.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        rows.append(json.loads(line))
        return {
            "rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
            "rows": rows, "row": rows[-1] if rows else None,
            "dirmode": oct(logdir.stat().st_mode & 0o777) if logdir.is_dir() else "-",
            "filemode": oct(logfile.stat().st_mode & 0o777) if logfile else "-",
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def p_shadow(c):
    """Logged, but absolutely nothing on stdout."""
    return (f"rows={len(c['rows'])} mode={(c['row'] or {}).get('mode')} "
            f"stdout={'empty' if not c['stdout'] else 'NONEMPTY'}")


def p_live(c):
    """Logged AND emitted, and the emission is a well-formed envelope."""
    ok = "no"
    try:
        env = json.loads(c["stdout"])
        hso = env["hookSpecificOutput"]
        ok = "yes" if hso.get("additionalContext") and hso.get("hookEventName") else "no"
    except Exception:
        ok = "no"
    return f"rows={len(c['rows'])} mode={(c['row'] or {}).get('mode')} envelope={ok}"


def p_perms(c):
    return f"dir={c['dirmode']} file={c['filemode']}"


# (suffix, want, env, probe, umask)
MATRIX = [
    ("default is shadow", "rows=1 mode=shadow stdout=empty", {}, p_shadow, None),
    ("explicit shadow", "rows=1 mode=shadow stdout=empty",
     {"ORCHESTRATOR_MODE": "shadow"}, p_shadow, None),
    ("unrecognized value is shadow", "rows=1 mode=shadow stdout=empty",
     {"ORCHESTRATOR_MODE": "bogus"}, p_shadow, None),
    ("empty value is shadow", "rows=1 mode=shadow stdout=empty",
     {"ORCHESTRATOR_MODE": ""}, p_shadow, None),
    ("'1' is shadow, not live", "rows=1 mode=shadow stdout=empty",
     {"ORCHESTRATOR_MODE": "1"}, p_shadow, None),
    ("'livewire' is shadow", "rows=1 mode=shadow stdout=empty",
     {"ORCHESTRATOR_MODE": "livewire"}, p_shadow, None),
    ("live emits and logs", "rows=1 mode=live envelope=yes",
     {"ORCHESTRATOR_MODE": "live"}, p_live, None),
    ("' LIVE ' normalises to live", "rows=1 mode=live envelope=yes",
     {"ORCHESTRATOR_MODE": " LIVE "}, p_live, None),
    ("DISABLED beats live", "rows=0 mode=None stdout=empty",
     {"ORCHESTRATOR_MODE": "live", "@DISABLED": "1"}, p_shadow, None),
    ("SKIP_HEADLESS beats live", "rows=0 mode=None stdout=empty",
     {"ORCHESTRATOR_MODE": "live", "@SKIP": "1"}, p_shadow, None),
    ("DISABLED + SKIP together", "rows=0 mode=None stdout=empty",
     {"ORCHESTRATOR_MODE": "live", "@DISABLED": "1", "@SKIP": "1"}, p_shadow, None),
    ("DISABLED=0 does not disable", "rows=1 mode=shadow stdout=empty",
     {"@DISABLED": "0"}, p_shadow, None),
    ("log dir 0700 / file 0600", "dir=0o700 file=0o600", {}, p_perms, None),
    ("0600 even under umask 000", "dir=0o700 file=0o600", {}, p_perms, 0o000),
]


def main() -> int:
    npass = nfail = 0
    for label, script, disabled_var, skip_var, payload in TARGETS:
        for suffix, want, env, probe, umask in MATRIX:
            env = dict(env)
            if "@DISABLED" in env:
                env[disabled_var] = env.pop("@DISABLED")
            if "@SKIP" in env:
                env[skip_var] = env.pop("@SKIP")
            name = f"T14 {label}: {suffix}"
            try:
                got = probe(run(script, payload, env_extra=env, umask=umask))
            except Exception as exc:
                got = f"EXC {exc.__class__.__name__}: {exc}"
            ok = got == want
            print(f"  {'PASS' if ok else 'FAIL'}  {name:56s} want={want:40s} got={got}")
            npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)

    # One variable governs all three (§9.6.1): a single ORCHESTRATOR_MODE=live
    # must flip every hook. A hook that stayed silent here would be the mixed
    # state the single-variable rule exists to prevent.
    emitted = []
    for label, script, _d, _s, payload in TARGETS:
        c = run(script, payload, env_extra={"ORCHESTRATOR_MODE": "live"})
        if c["stdout"].strip():
            emitted.append(label)
    got = ",".join(emitted)
    want = "route,nudge,session_context"
    ok = got == want
    print(f"  {'PASS' if ok else 'FAIL'}  {'T14 one variable governs all three':56s} "
          f"want={want:40s} got={got}")
    npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)

    print(f"\nRESULT: {npass} passed, {nfail} failed")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
