#!/usr/bin/env python3
"""T7 — installer, drift, and the fail-closed sequence (§11.1 H-6a, §11.2 H-6b).

§11.1 calls the settings.json mutation "the one place in the entire design where
fail-open is the WRONG answer": a settings.json can carry dozens of hook entries, and a malformed
file degrades every interactive session AND every scheduled headless session at
once. A gate with no failure action is documentation, not a control -- so this
suite exercises the failure action.

It runs the REAL `install.sh` against a SANDBOX prefix with a real copy of the
operator's settings.json (or tests/fixtures/settings.sample.json when there is
none), never against the live config directory. Nothing in this file
touches the live configuration.

Drift (repo hook == installed hook, T7-40) depends on the machine, not on the
repo, so it belongs to the opt-in LIVE ENVIRONMENT group. Without
ORCHESTRATOR_LIVE_CHECKS=1 it prints a SKIP line with the reason. With the flag
it requires every hook to be installed under <config-dir>/scripts/governance and
byte-identical to the repo: a missing copy (`absent`) is a FAIL, because a check
the operator asked for must not pass on an empty machine.
"""
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INSTALL = REPO / "hooks" / "install.sh"
# The operator's config dir: $CLAUDE_CONFIG_DIR when set, else ~/.claude.
CONFIG_DIR = Path(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"])) \
    if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"
# Sandbox installs start from a REAL settings.json when one exists (the most
# realistic input), else from a synthetic fixture with pre-existing hooks, so the
# suite runs on a machine that has never configured Claude Code.
_REAL_SETTINGS = CONFIG_DIR / "settings.json"
SAMPLE_SETTINGS = REPO / "tests" / "fixtures" / "settings.sample.json"
LIVE_SETTINGS = _REAL_SETTINGS if _REAL_SETTINGS.is_file() else SAMPLE_SETTINGS
LIVE_GOV = CONFIG_DIR / "scripts" / "governance"
# Opt-in live environment group (README "Tests"). This is a test-harness switch:
# no hook reads it.
LIVE_CHECKS = os.environ.get("ORCHESTRATOR_LIVE_CHECKS", "").strip().lower() in (
    "1", "true", "yes", "on")

# install.sh is always given an explicit --prefix here; CLAUDE_CONFIG_DIR is
# cleared anyway so no code path can fall back to the live directory.
ENV = {k: v for k, v in os.environ.items() if k != "CLAUDE_CONFIG_DIR"}

SCRIPTS = [
    "orchestrator_route.py",
    "delegate_nudge.py",
    "orchestrator_session_context.py",
    "orchestrator_digest_append.py",
    "digest_write_guard.py",
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sandbox_install(extra_args=(), break_hook=None, settings_text=None,
                    prefix_name="claude", env=None, settings_mode=None):
    """Install into a throwaway prefix. Optionally sabotage one hook first."""
    root = Path(tempfile.mkdtemp(prefix="t7-"))
    prefix = root / prefix_name
    prefix.mkdir(parents=True)
    if settings_text is None:
        settings_text = LIVE_SETTINGS.read_text(encoding="utf-8")
    settings = prefix / "settings.json"
    settings.write_text(settings_text, encoding="utf-8")
    if settings_mode is not None:
        settings.chmod(settings_mode)
    before = settings.read_bytes()

    hooks_dir = REPO / "hooks"
    if break_hook:
        # Copy the real hooks directory and sabotage one file, so the pre-flight
        # is exercised against a hook that genuinely misbehaves.
        hooks_dir = root / "hooks"
        shutil.copytree(REPO / "hooks", hooks_dir)
        (hooks_dir / break_hook).write_text(
            "#!/usr/bin/env python3\nimport sys\nsys.exit(3)\n", encoding="utf-8")

    proc = subprocess.run(
        ["bash", str(hooks_dir / "install.sh"), "--prefix", str(prefix), *extra_args],
        capture_output=True, text=True, timeout=180, env=ENV if env is None else env,
    )
    return {"root": root, "prefix": prefix, "settings": settings,
            "before": before, "rc": proc.returncode,
            "stdout": proc.stdout, "stderr": proc.stderr}


def cleanup(res):
    shutil.rmtree(res["root"], ignore_errors=True)


def commands(doc):
    out = []
    for event, groups in (doc.get("hooks") or {}).items():
        for g in groups:
            for h in g.get("hooks") or []:
                out.append((event, g.get("matcher"), h.get("command"), h.get("timeout")))
    return out


# --- checks ------------------------------------------------------------------
def c_install_succeeds():
    res = sandbox_install()
    try:
        return f"rc={res['rc']}"
    finally:
        cleanup(res)


def c_checksums():
    res = sandbox_install()
    try:
        gov = res["prefix"] / "scripts" / "governance"
        bad = [s for s in SCRIPTS
               if not (gov / s).is_file() or sha256(gov / s) != sha256(REPO / "hooks" / s)]
        return f"installed={len(SCRIPTS) - len(bad)}/{len(SCRIPTS)} mismatched={bad or 'none'}"
    finally:
        cleanup(res)


def c_dirs():
    res = sandbox_install()
    try:
        modes = []
        for d in ("orchestrator-digest", "orchestrator-shadow", "orchestrator-nudge"):
            p = res["prefix"] / "state" / d
            modes.append(oct(p.stat().st_mode & 0o777) if p.is_dir() else "MISSING")
        return ",".join(modes)
    finally:
        cleanup(res)


def _seed(mode):
    """Live settings with ORCHESTRATOR_MODE forced to `mode` (None = absent)."""
    d = json.loads(LIVE_SETTINGS.read_text(encoding="utf-8"))
    env = d.setdefault("env", {})
    if mode is None:
        env.pop("ORCHESTRATOR_MODE", None)
    else:
        env["ORCHESTRATOR_MODE"] = mode
    return json.dumps(d, indent=2) + "\n"


def c_exactly_four_additions(seed_mode=None):
    """Four hook additions, nothing lost, and the mode the installer should leave.

    Seeded EXPLICITLY. The previous version installed from whatever the live
    settings.json happened to contain and asserted mode=="shadow", so it turned
    red the moment the operator legitimately went live (2026-07-26) -- reporting
    a correct installer as a failure. install.sh:262-266 sets shadow only when
    the key is absent and otherwise leaves an operator's choice alone; those are
    the two invariants worth pinning.
    """
    res = sandbox_install(settings_text=_seed(seed_mode))
    try:
        pre = commands(json.loads(res["before"].decode("utf-8")))
        post = commands(json.loads(res["settings"].read_text(encoding="utf-8")))
        added = [c for c in post if c not in pre]
        lost = [c for c in pre if c not in post]
        env_pre = json.loads(res["before"].decode("utf-8")).get("env", {})
        env_post = json.loads(res["settings"].read_text(encoding="utf-8")).get("env", {})
        env_added = sorted(set(env_post) - set(env_pre))
        return (f"hooks_added={len(added)} lost={len(lost)} "
                f"mode={env_post.get('ORCHESTRATOR_MODE')}")
    finally:
        cleanup(res)


def c_preexisting_byte_identical():
    res = sandbox_install()
    try:
        pre = json.loads(res["before"].decode("utf-8"))
        post = json.loads(res["settings"].read_text(encoding="utf-8"))
        pre_cmds = [c[2] for c in commands(pre)]
        post_cmds = [c[2] for c in commands(post)]
        missing = [c for c in pre_cmds if c not in post_cmds]
        other_keys_changed = [k for k, v in pre.items()
                              if k not in ("hooks", "env") and post.get(k) != v]
        env_changed = [k for k, v in (pre.get("env") or {}).items()
                       if (post.get("env") or {}).get(k) != v]
        return (f"missing={len(missing)} "
                f"keys_changed={other_keys_changed or 'none'} env_changed={env_changed or 'none'}")
    finally:
        cleanup(res)


def c_backup_created():
    res = sandbox_install()
    try:
        baks = sorted(res["prefix"].glob("settings.json.bak.*"))
        same = baks and baks[-1].read_bytes() == res["before"]
        return f"backups={len(baks)} matches_original={'yes' if same else 'no'}"
    finally:
        cleanup(res)


def c_idempotent():
    res = sandbox_install()
    try:
        first = res["settings"].read_bytes()
        proc = subprocess.run(
            ["bash", str(INSTALL), "--prefix", str(res["prefix"])],
            capture_output=True, text=True, timeout=180, env=ENV)
        second = res["settings"].read_bytes()
        return f"rc={proc.returncode} unchanged={'yes' if first == second else 'NO'}"
    finally:
        cleanup(res)


def c_settings_mode_kept(*modes):
    """The rewritten settings.json keeps the mode the operator gave the original.
    Its `env` block often holds tokens, so a 0600 file must not come back 0644
    (the installer runs under umask 022)."""
    out = []
    for mode in modes:
        res = sandbox_install(settings_mode=mode)
        try:
            if res["rc"] != 0:
                return f"rc={res['rc']} for mode {oct(mode)}"
            if res["settings"].read_bytes() == res["before"]:
                return f"settings.json was not rewritten for mode {oct(mode)}"
            out.append(oct(res["settings"].stat().st_mode & 0o7777))
        finally:
            cleanup(res)
    return "modes=" + ",".join(out)


def c_legacy_commands_not_duplicated():
    """Earlier versions registered plain `python3 <gov>/<hook>.py`. Re-running
    the installer over those must not add `python3 -B` duplicates (every hook
    would fire twice)."""
    res = sandbox_install()
    try:
        gov = str(res["prefix"] / "scripts" / "governance")
        text = res["settings"].read_text(encoding="utf-8")
        text = text.replace(f"python3 -B {gov}/", f"python3 {gov}/")
        res["settings"].write_text(text, encoding="utf-8")
        first = res["settings"].read_bytes()
        proc = subprocess.run(
            ["bash", str(INSTALL), "--prefix", str(res["prefix"])],
            capture_output=True, text=True, timeout=180, env=ENV)
        second = res["settings"].read_bytes()
        return (f"rc={proc.returncode} legacy={text.count(f'python3 {gov}/')} "
                f"unchanged={'yes' if first == second else 'NO'}")
    finally:
        cleanup(res)


def _added_commands(res):
    pre = {c[2] for c in commands(json.loads(res["before"].decode("utf-8")))}
    post = commands(json.loads(res["settings"].read_text(encoding="utf-8")))
    return [c[2] for c in post if c[2] not in pre]


def c_prefix_with_space_runs():
    """Claude Code runs a hook command through a shell. A prefix containing a
    space (e.g. a config dir under "Application Support") must still yield
    commands that start the hook: each registered string is run via /bin/sh -c
    with an empty-object payload under a throwaway HOME and must exit 0."""
    res = sandbox_install(prefix_name="with space/claude")
    try:
        if res["rc"] != 0:
            return f"install rc={res['rc']} {res['stderr'].strip()[-120:]}"
        added = _added_commands(res)
        home = res["root"] / "home"
        home.mkdir()
        env = {k: v for k, v in ENV.items() if k != "CLAUDE_CONFIG_DIR"}
        env["HOME"] = str(home)
        bad = []
        for cmd in added:
            p = subprocess.run(["/bin/sh", "-c", cmd], input="{}", capture_output=True,
                               text=True, timeout=60, env=env, cwd=str(home))
            if p.returncode != 0:
                bad.append(f"rc={p.returncode}")
        return f"registered={len(added)} failing={len(bad)}"
    finally:
        cleanup(res)


def c_preflight_covers_every_registered_hook():
    """Pre-flight must exercise all four registered hooks, the guard included."""
    root = Path(tempfile.mkdtemp(prefix="t7-pf-"))
    try:
        prefix = root / "claude"
        prefix.mkdir()
        (prefix / "settings.json").write_text(LIVE_SETTINGS.read_text(encoding="utf-8"))
        proc = subprocess.run(
            ["bash", str(INSTALL), "--prefix", str(prefix), "--dry-run"],
            capture_output=True, text=True, timeout=180, env=ENV)
        ok = sorted(ln.split()[-1] for ln in proc.stdout.splitlines()
                    if ln.startswith("  ok  "))
        return f"rc={proc.returncode} preflighted={','.join(ok)}"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def c_registers_the_preflighted_interpreter():
    """PYTHON selects the interpreter install.sh pre-flights with; the hooks it
    registers must run on that same interpreter, not on whatever `python3` is
    first on PATH."""
    env = dict(ENV)
    env["PYTHON"] = sys.executable
    res = sandbox_install(env=env)
    try:
        added = _added_commands(res)
        want = shlex.quote(sys.executable) + " -B "
        wrong = [c for c in added if not c.startswith(want)]
        return f"rc={res['rc']} registered={len(added)} other_interpreter={len(wrong)}"
    finally:
        cleanup(res)


def c_fail_closed(break_hook):
    """A hook that crashes on the pre-flight payloads must abort the install
    BEFORE settings.json is touched, and exit non-zero."""
    res = sandbox_install(break_hook=break_hook)
    try:
        after = res["settings"].read_bytes()
        gov = res["prefix"] / "scripts" / "governance"
        copied = len(list(gov.glob("*.py"))) if gov.is_dir() else 0
        return (f"rc={'nonzero' if res['rc'] != 0 else 'ZERO'} "
                f"settings_unchanged={'yes' if after == res['before'] else 'NO'} "
                f"scripts_copied={copied}")
    finally:
        cleanup(res)


def c_restore_on_bad_settings():
    """A settings.json that is valid JSON but structurally hostile must not
    leave a half-written file behind."""
    res = sandbox_install(settings_text='{"hooks": "not-a-dict", "env": {}}')
    try:
        after = res["settings"].read_bytes()
        try:
            json.loads(after.decode("utf-8"))
            parses = "yes"
        except Exception:
            parses = "NO"
        return f"rc={'nonzero' if res['rc'] != 0 else 'zero'} parses={parses}"
    finally:
        cleanup(res)


def c_check_name(*names, python=None):
    """Exact exit codes: 0 safe, 1 collides, 2 the check could not run. A bare
    "nonzero" would let a crashing check (rc 1 from an uncaught exception, as
    `sys.stdlib_module_names` gave on Python 3.9) pass as a refusal."""
    env = dict(ENV)
    if python:
        env["PYTHON"] = python
    out = []
    for name in names:
        proc = subprocess.run(["bash", str(INSTALL), "--check-name", name],
                              capture_output=True, text=True, timeout=60, env=env)
        if "Traceback" in proc.stderr:
            return f"{name}:rc={proc.returncode} the check crashed: {proc.stderr.strip()[-120:]}"
        if proc.returncode == 1 and "collides with a stdlib module name" not in proc.stderr:
            return f"{name}:rc=1 without the collision message: {proc.stderr.strip()[:120]}"
        if proc.returncode == 2 and "collides" in proc.stderr:
            return f"{name}:rc=2 but says collides: {proc.stderr.strip()[:120]}"
        out.append(proc.returncode)
    return "rc=" + ",".join(map(str, sorted(set(out))))


def c_dry_run_writes_nothing():
    root = Path(tempfile.mkdtemp(prefix="t7-dry-"))
    try:
        prefix = root / "claude"
        prefix.mkdir()
        (prefix / "settings.json").write_text(LIVE_SETTINGS.read_text(encoding="utf-8"))
        before = sorted(str(p.relative_to(prefix)) for p in prefix.rglob("*"))
        proc = subprocess.run(
            ["bash", str(INSTALL), "--prefix", str(prefix), "--dry-run"],
            capture_output=True, text=True, timeout=180, env=ENV)
        after = sorted(str(p.relative_to(prefix)) for p in prefix.rglob("*"))
        return f"rc={proc.returncode} unchanged={'yes' if before == after else 'NO'}"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def c_live_drift():
    """Repo hook vs INSTALLED hook. A missing installed copy is reported by name
    as `absent` and fails the case: the precondition (a managed install) is not
    met, and an empty machine must not read as `drift=none`."""
    drift, absent = [], []
    for s in SCRIPTS:
        target = LIVE_GOV / s
        if not target.is_file():
            absent.append(s)
        elif sha256(target) != sha256(REPO / "hooks" / s):
            drift.append(f"DRIFT:{s}")
    return f"drift={drift or 'none'} absent={absent or 'none'}"


CASES = [
    ("T7-01 sandbox install succeeds", "rc=0", c_install_succeeds),
    ("T7-02 installed == repo (sha256, 5 scripts)", "installed=5/5 mismatched=none", c_checksums),
    ("T7-03 state dirs created 0700", "0o700,0o700,0o700", c_dirs),
    ("T7-04a no mode set -> installer ships shadow, none lost",
     "hooks_added=4 lost=0 mode=shadow",
     lambda: c_exactly_four_additions(None)),
    ("T7-04b operator already live -> installer leaves it alone",
     "hooks_added=4 lost=0 mode=live",
     lambda: c_exactly_four_additions("live")),
    ("T7-05 pre-existing entries byte-identical",
     "missing=0 keys_changed=none env_changed=none", c_preexisting_byte_identical),
    ("T7-06 timestamped backup matches the original", "backups=1 matches_original=yes",
     c_backup_created),
    ("T7-07 second run is idempotent", "rc=0 unchanged=yes", c_idempotent),
    ("T7-08 legacy plain-python3 entries are not duplicated", "rc=0 legacy=4 unchanged=yes",
     c_legacy_commands_not_duplicated),
    ("T7-09 rewritten settings.json keeps its mode", "modes=0o600,0o640,0o644",
     lambda: c_settings_mode_kept(0o600, 0o640, 0o644)),
    ("T7-10 FAIL-CLOSED: broken router aborts before write",
     "rc=nonzero settings_unchanged=yes scripts_copied=0",
     lambda: c_fail_closed("orchestrator_route.py")),
    ("T7-11 FAIL-CLOSED: broken nudge aborts before write",
     "rc=nonzero settings_unchanged=yes scripts_copied=0",
     lambda: c_fail_closed("delegate_nudge.py")),
    ("T7-12 FAIL-CLOSED: broken injector aborts before write",
     "rc=nonzero settings_unchanged=yes scripts_copied=0",
     lambda: c_fail_closed("orchestrator_session_context.py")),
    ("T7-13 hostile settings.json leaves parseable JSON", "rc=nonzero parses=yes",
     c_restore_on_bad_settings),
    ("T7-20 H-6b refuses a stdlib basename (types)", "rc=1",
     lambda: c_check_name("types.py")),
    ("T7-21 H-6b refuses stdlib basenames (json, os, email, _io)", "rc=1",
     lambda: c_check_name("json.py", "os.py", "email.py", "_io.py")),
    ("T7-22 H-6b allows the shipped basenames", "rc=0",
     lambda: c_check_name(*SCRIPTS)),
    ("T7-23 H-6b check that cannot run says so, never 'collides'", "rc=2",
     lambda: c_check_name("types.py", python="/nonexistent/python3")),
    ("T7-30 --dry-run writes nothing", "rc=0 unchanged=yes", c_dry_run_writes_nothing),
    ("T7-31 prefix with a space: registered commands run", "registered=4 failing=0",
     c_prefix_with_space_runs),
    ("T7-32 pre-flight covers all four hooks",
     "rc=0 preflighted=delegate_nudge.py,digest_write_guard.py,orchestrator_route.py,orchestrator_session_context.py",
     c_preflight_covers_every_registered_hook),
    ("T7-33 PYTHON=<interp> registers that interpreter", "rc=0 registered=4 other_interpreter=0",
     c_registers_the_preflighted_interpreter),
]

# LIVE ENVIRONMENT group: these read the operator's machine, not the repo, and
# run only with ORCHESTRATOR_LIVE_CHECKS=1. Precondition: hooks/install.sh has
# been run against <config-dir>.
LIVE_CASES = [
    ("T7-40 live drift: repo vs <config-dir>/scripts/governance",
     "drift=none absent=none", c_live_drift),
]


def main() -> int:
    npass = nfail = nskip = 0
    cases = CASES + (LIVE_CASES if LIVE_CHECKS else [])
    for name, want, check in cases:
        try:
            got = check()
        except Exception as exc:
            got = f"EXC {exc.__class__.__name__}: {exc}"
        ok = got == want
        print(f"  {'PASS' if ok else 'FAIL'}  {name:52s} want={want:56s} got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    if not LIVE_CHECKS:
        for name, _want, _check in LIVE_CASES:
            nskip += 1
            print(f"  SKIP  {name:52s} SKIPPED: live environment check "
                  f"(compares the repo hooks with the copies installed in {LIVE_GOV}); "
                  "set ORCHESTRATOR_LIVE_CHECKS=1 to run it")
    print(f"\nRESULT: {npass} passed, {nfail} failed, {nskip} skipped")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
