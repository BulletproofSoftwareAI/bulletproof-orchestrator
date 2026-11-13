#!/usr/bin/env bash
# OPTIONAL "managed/hardened" installer for the orchestrator hooks
# (architecture.md §11.1, H-6a).
#
# YOU PROBABLY DO NOT NEED THIS. Installing the plugin already registers all four
# hooks through hooks/hooks.json, and `/plugin update` keeps them current. Use
# this script only when you want the hooks COPIED into
# <config-dir>/scripts/governance/ and registered in a settings.json you control
# (for example, so an administrator can make that directory root-owned and point
# managed settings at it). Copied hooks do NOT update with the plugin: re-run
# this script after every plugin upgrade.
#
# If you use this installer AND keep the plugin enabled, set
#   "env": { "BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS": "off" }
# in settings.json so the plugin's own copies stand down and nothing fires twice.
#
# WHY THIS IS THE ONE FAIL-CLOSED THING IN THE DESIGN
# ---------------------------------------------------
# Everywhere else in this project a failure means "a control did not fire", and
# fail-open is correct. Here a failure means "every session on this machine is
# broken": a settings.json can carry dozens of hook entries, and a malformed
# file degrades every interactive session AND every scheduled headless session
# simultaneously. It is the single highest-consequence action in the
# workflow, so it gets a backup, a pre-flight, a post-write validation, and an
# unconditional restore on any failure. No partial state. No "probably fine".
#
# SEQUENCE (§11.1)
#   1. Timestamped backup of settings.json.
#   2. Pre-flight EVERY hook before registering it: exists, executable, and --
#      fed empty stdin and malformed-JSON stdin -- exits 0 emitting nothing or
#      valid JSON. A hook that crashes on malformed input is a hook that will
#      crash in production, and all three land on high-traffic events.
#   3. Write.
#   4. Post-write validation: json.load the result; assert every pre-existing
#      hook command string is present byte-identical; assert exactly the
#      expected additions and nothing else.
#   5. On ANY failure at any step: restore the backup, exit non-zero, print the
#      backup path.
#
# H-6b (§11.2): refuses to install any basename that collides with
# a stdlib module name (sys.stdlib_module_names; a find_spec lookup on Python
# 3.9). Any hook in the target directory that does
# `sys.path.insert(0, GOV_DIR)` (a common way to share helpers between hooks)
# gives that directory precedence over the ENTIRE standard library. Nothing
# collides today; this protects the NEXT file, not this one.
#
# USAGE
#   ./install.sh                          # install into ${CLAUDE_CONFIG_DIR:-~/.claude}
#   ./install.sh --prefix /tmp/fake       # install into a sandbox (used by T7)
#   ./install.sh --dry-run                # pre-flight + report, write nothing
#   ./install.sh --without-digest-guard   # do NOT register the OQ-4 PreToolUse guard
#
# NOTE ON SCOPE: the default run registers four hooks (route, nudge,
# session_context, digest_write_guard) and adds env.ORCHESTRATOR_MODE=shadow
# when that key is absent. --without-digest-guard drops the guard registration;
# the guard script is copied into place either way. Timeouts are in SECONDS,
# matching hooks/hooks.json.

set -uo pipefail

REPO_HOOKS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${CLAUDE_CONFIG_DIR:-${HOME}/.claude}"
DRY_RUN=0
WITH_DIGEST_GUARD=1
CHECK_NAME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --without-digest-guard) WITH_DIGEST_GUARD=0; shift ;;
    --with-digest-guard) WITH_DIGEST_GUARD=1; shift ;;
    # Run ONLY the H-6b stdlib-collision check for one basename and exit.
    # Exists so an operator adding a sixth governance script can check it
    # before adding it, using the same code path the installer uses.
    --check-name) CHECK_NAME="$2"; shift 2 ;;
    -h|--help) sed -n '1,57p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "install: unknown argument: $1" >&2; exit 2 ;;
  esac
done

PY="${PYTHON:-python3}"
GOV_DIR="${PREFIX}/scripts/governance"
STATE_DIR="${PREFIX}/state"
SETTINGS="${PREFIX}/settings.json"
BACKUP=""

# Scripts copied into the governance directory. The first three are registered
# as hooks; the fourth is the digest chokepoint, invoked as a CLI, never a hook;
# the fifth is the OQ-4 guard, registered only with --with-digest-guard.
SCRIPTS=(
  orchestrator_route.py
  delegate_nudge.py
  orchestrator_session_context.py
  orchestrator_digest_append.py
  digest_write_guard.py
)

# Hooks fed synthetic stdin during pre-flight: every script registered as a
# hook. The guard is pre-flighted even with --without-digest-guard (it is
# copied either way, and it is silent on all four payloads).
PREFLIGHT=(orchestrator_route.py delegate_nudge.py orchestrator_session_context.py digest_write_guard.py)

die() {
  echo "install: FAILED — $*" >&2
  if [[ -n "${BACKUP}" && -f "${BACKUP}" ]]; then
    cp -p "${BACKUP}" "${SETTINGS}" \
      && echo "install: settings.json RESTORED from ${BACKUP}" >&2 \
      || echo "install: CRITICAL — restore failed. Backup is at ${BACKUP}" >&2
    echo "install: backup path: ${BACKUP}" >&2
  fi
  exit 1
}

# --- H-6b: stdlib shadowing refusal (§11.2) ---------------------------------
# Returns 0 when the basename is SAFE to install, 1 when it collides.
# Exit status: 0 = safe, 1 = collides, anything else = the check itself could
# not run (reported as such, never as a collision).
# sys.stdlib_module_names exists only on Python >= 3.10. On 3.9 (for example
# Apple's /usr/bin/python3) the name is resolved with importlib.util.find_spec
# and counted as stdlib when it is built in/frozen or its origin lies under
# sysconfig's stdlib/platstdlib directory and not under site-packages. -I keeps
# the current directory off sys.path so a local file cannot mask the answer.
check_stdlib_name() {
  local mod="${1%.py}"
  "${PY}" -I -B - "${mod}" <<'PYCHK'
import sys


def collides(name):
    names = getattr(sys, "stdlib_module_names", None)
    if names is not None:
        return name in names
    import importlib.util
    import os
    import sysconfig
    if name in sys.builtin_module_names:
        return True
    try:
        spec = importlib.util.find_spec(name)
    except (ImportError, ValueError):
        return False
    if spec is None:
        return False
    if spec.origin in ("built-in", "frozen"):
        return True
    paths = sysconfig.get_paths()
    std = {os.path.realpath(paths[k]) for k in ("stdlib", "platstdlib") if paths.get(k)}

    def in_stdlib(path):
        # Under a stdlib root, but not in a site-packages/dist-packages
        # directory that some builds (Apple's included) keep inside it.
        for root in std:
            if os.path.commonpath([path, root]) == root:
                first = os.path.relpath(path, root).split(os.sep)[0]
                if first not in ("site-packages", "dist-packages"):
                    return True
        return False

    locs = [spec.origin] if spec.origin else []
    locs += list(spec.submodule_search_locations or [])
    return any(in_stdlib(os.path.realpath(loc)) for loc in locs)


try:
    hit = collides(sys.argv[1])
except Exception as exc:  # noqa: BLE001 - must not read as "collides" (rc 1)
    print(f"stdlib-name check error: {type(exc).__name__}: {exc}", file=sys.stderr)
    sys.exit(3)
sys.exit(1 if hit else 0)
PYCHK
}

if [[ -n "${CHECK_NAME}" ]]; then
  check_stdlib_name "${CHECK_NAME}"; chk=$?
  case ${chk} in
    0) echo "install: '${CHECK_NAME}' is safe to install into the governance directory."
       exit 0 ;;
    1) echo "install: REFUSED — '${CHECK_NAME%.py}' collides with a stdlib module name." >&2
       exit 1 ;;
    *) echo "install: ERROR — the stdlib-name check could not run with ${PY}" \
            "(exit ${chk}); '${CHECK_NAME}' was NOT checked." >&2
       exit 2 ;;
  esac
fi

# --- step 0: source files exist ---------------------------------------------
for s in "${SCRIPTS[@]}"; do
  [[ -f "${REPO_HOOKS}/${s}" ]] || die "missing source file ${REPO_HOOKS}/${s}"
done

for s in "${SCRIPTS[@]}"; do
  check_stdlib_name "${s}"; chk=$?
  [[ ${chk} -le 1 ]] || die "the stdlib-name check could not run with ${PY} (exit ${chk})
     for '${s}'; nothing was installed."
  [[ ${chk} -eq 0 ]] || die "refusing to install '${s}': '${s%.py}' collides with a
     stdlib module name. Any hook in ${GOV_DIR} that inserts that directory at
     sys.path[0] gives it precedence over the ENTIRE standard library, so a file
     named types.py/queue.py/json.py/re.py there would silently break every such
     hook."
done

# --- step 2: PRE-FLIGHT, before anything is written -------------------------
# Two assertions per payload:
#   (a) exit 0, and stdout is empty or parses as JSON  -- true in ANY mode;
#   (b) under an explicit shadow env, stdout is EMPTY  -- the shipping default.
# (a) is stated deliberately rather than the document's "nothing or {}": in live
# mode the SessionStart injector legitimately emits a full JSON envelope on
# empty stdin, so "nothing or {}" would fail a correct hook. The invariant that
# actually matters is: never crash, never emit garbage.
preflight_one() {
  local script="$1" label="$2" payload="$3" out rc
  out="$("${PY}" -B "${script}" <<<"${payload}" 2>/dev/null)"; rc=$?
  [[ ${rc} -eq 0 ]] || { echo "  exit ${rc} on ${label}" >&2; return 1; }
  if [[ -n "${out}" ]]; then
    "${PY}" -c 'import json,sys; json.loads(sys.stdin.read())' <<<"${out}" >/dev/null 2>&1 \
      || { echo "  non-JSON stdout on ${label}" >&2; return 1; }
  fi
  out="$(ORCHESTRATOR_MODE=shadow "${PY}" -B "${script}" <<<"${payload}" 2>/dev/null)"; rc=$?
  [[ ${rc} -eq 0 ]] || { echo "  exit ${rc} on ${label} (shadow)" >&2; return 1; }
  [[ -z "${out}" ]] || { echo "  emitted output in SHADOW mode on ${label}" >&2; return 1; }
  return 0
}

echo "install: pre-flight"
PREFLIGHT_HOME="$(mktemp -d)"
trap 'rm -rf "${PREFLIGHT_HOME}"' EXIT
for s in "${PREFLIGHT[@]}"; do
  src="${REPO_HOOKS}/${s}"
  # Pre-flight runs against a throwaway HOME so it never writes a shadow row
  # into the operator's state directory.
  ( export HOME="${PREFLIGHT_HOME}"
    unset CLAUDE_CONFIG_DIR
    preflight_one "${src}" "${s}:empty" "" \
      && preflight_one "${src}" "${s}:malformed" '{"prompt": "unterminated' \
      && preflight_one "${src}" "${s}:not-an-object" '[1,2,3]' \
      && preflight_one "${src}" "${s}:empty-object" '{}'
  ) || die "pre-flight failed for ${s}"
  echo "  ok  ${s}"
done

if [[ ${DRY_RUN} -eq 1 ]]; then
  echo "install: --dry-run — pre-flight passed, nothing written."
  exit 0
fi

# --- step 1: backup ----------------------------------------------------------
mkdir -p "${GOV_DIR}" || die "cannot create ${GOV_DIR}"
if [[ -f "${SETTINGS}" ]]; then
  BACKUP="${SETTINGS}.bak.$(date -u +%Y-%m-%dT%H-%M-%SZ)"
  cp -p "${SETTINGS}" "${BACKUP}" || die "cannot back up ${SETTINGS}"
  echo "install: backup at ${BACKUP}"
else
  die "no settings.json at ${SETTINGS} — refusing to create one from scratch"
fi

# --- state directories, 0700 -------------------------------------------------
umask 077
for d in orchestrator-digest orchestrator-shadow orchestrator-nudge; do
  mkdir -p "${STATE_DIR}/${d}" || die "cannot create ${STATE_DIR}/${d}"
  chmod 0700 "${STATE_DIR}/${d}" || die "cannot chmod ${STATE_DIR}/${d}"
done
umask 022

# --- step 3a: copy the scripts ----------------------------------------------
for s in "${SCRIPTS[@]}"; do
  cp -p "${REPO_HOOKS}/${s}" "${GOV_DIR}/${s}" || die "cannot copy ${s}"
  chmod 0755 "${GOV_DIR}/${s}" || die "cannot chmod ${s}"
  a="$("${PY}" -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "${REPO_HOOKS}/${s}")"
  b="$("${PY}" -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "${GOV_DIR}/${s}")"
  [[ "${a}" == "${b}" ]] || die "checksum mismatch after copying ${s}"
done
echo "install: 5 scripts copied to ${GOV_DIR}"

# --- steps 3b + 4: register and post-validate --------------------------------
GOV_DIR="${GOV_DIR}" SETTINGS="${SETTINGS}" BACKUP="${BACKUP}" \
WITH_DIGEST_GUARD="${WITH_DIGEST_GUARD}" HOOK_PY="${PY}" "${PY}" <<'PYEOF' || die "registration/validation failed"
"""Additive-only registration plus the §11.1 step-4 post-write validation."""
import json
import os
import shlex
import sys

GOV = os.environ["GOV_DIR"]
SETTINGS = os.environ["SETTINGS"]
BACKUP = os.environ["BACKUP"]
WITH_GUARD = os.environ.get("WITH_DIGEST_GUARD") == "1"
# The interpreter the pre-flight ran the hooks with ($PYTHON, default python3).
# Registering a literal `python3` instead would let the hooks run on a
# different interpreter than the one that was checked.
HOOK_PY = os.environ.get("HOOK_PY") or "python3"


def hook_command(script, interp=None, flag="-B ", quote=True):
    """The shell command for one hook. Claude Code runs it through a shell, so
    the interpreter and the path are shell-quoted: a prefix containing a space
    (e.g. a config directory under "Application Support") must not split.
    shlex.quote leaves a path without special characters unchanged, so on such
    paths the command is byte-identical to what earlier versions registered."""
    path = f"{GOV}/{script}"
    interp = HOOK_PY if interp is None else interp
    if quote:
        return f"{shlex.quote(interp)} {flag}{shlex.quote(path)}"
    return f"{interp} {flag}{path}"


def known_forms(script):
    """Every command string this or an earlier version may have registered for
    `script`: with or without `-B` (pre-0.2.0 had none), quoted or not (pre-0.2.1
    never quoted), with this interpreter or plain `python3`. Any of them counts as
    already registered, so a re-run never double-registers a hook."""
    return {hook_command(script, interp, flag, quote)
            for interp in {HOOK_PY, "python3"}
            for flag in ("-B ", "")
            for quote in (True, False)}


# (event, matcher, script, timeout-in-seconds)
# `-B`: a hook must not leave bytecode caches behind. Apple's /usr/bin/python3
# otherwise writes them under $HOME/Library/Caches on every run.
ADDITIONS = [
    ("UserPromptSubmit", "", "orchestrator_route.py", 10),
    ("PreToolUse", "Grep|Read", "delegate_nudge.py", 10),
    ("SessionStart", "", "orchestrator_session_context.py", 10),
]
if WITH_GUARD:
    ADDITIONS.append(
        ("PreToolUse", "Write|Edit|NotebookEdit|Bash", "digest_write_guard.py", 10))


def commands(doc):
    """Every hook command string in the document, as a sorted multiset."""
    out = []
    for groups in (doc.get("hooks") or {}).values():
        if not isinstance(groups, list):
            continue
        for g in groups:
            for h in (g or {}).get("hooks") or []:
                if isinstance(h, dict) and "command" in h:
                    out.append(h["command"])
    return sorted(out)


with open(BACKUP, "r", encoding="utf-8") as fh:
    pre = json.load(fh)

post = json.loads(json.dumps(pre))  # deep copy
post.setdefault("hooks", {})
expected_new = []
for event, matcher, script, timeout in ADDITIONS:
    command = hook_command(script)
    forms = known_forms(script)
    groups = post["hooks"].setdefault(event, [])
    if any(h.get("command") in forms
           for g in groups for h in (g.get("hooks") or [])):
        print(f"  already registered, skipping: {event} -> {command}")
        continue
    groups.append({
        "matcher": matcher,
        "hooks": [{"type": "command", "command": command, "timeout": timeout}],
    })
    expected_new.append(command)

env = post.setdefault("env", {})
env_added = False
if "ORCHESTRATOR_MODE" not in env:
    env["ORCHESTRATOR_MODE"] = "shadow"   # SA-1: ship in shadow
    env_added = True
elif env["ORCHESTRATOR_MODE"] != "shadow":
    print(f"  env.ORCHESTRATOR_MODE already set to {env['ORCHESTRATOR_MODE']!r} — left alone")

tmp = SETTINGS + ".tmp.install"
# The rewritten file keeps the original's mode. settings.json often holds
# tokens in its env block, and this script runs under umask 022: a plain
# open() would turn a 0600 file into 0644. The temp file is created 0600 and
# given the original's mode before any content is written to it.
mode = os.stat(SETTINGS).st_mode & 0o7777
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    os.fchmod(fd, mode)
    json.dump(post, fh, indent=2)
    fh.write("\n")
os.replace(tmp, SETTINGS)

# ---- step 4: POST-WRITE VALIDATION, against the file that is now on disk ----
with open(SETTINGS, "r", encoding="utf-8") as fh:
    final = json.load(fh)

pre_cmds, final_cmds = commands(pre), commands(final)
missing = list(pre_cmds)
for c in final_cmds:
    if c in missing:
        missing.remove(c)
if missing:
    sys.exit(f"VALIDATION: {len(missing)} pre-existing hook command(s) lost or altered: {missing[:3]}")

surplus = list(final_cmds)
for c in pre_cmds:
    if c in surplus:
        surplus.remove(c)
if sorted(surplus) != sorted(expected_new):
    sys.exit(f"VALIDATION: unexpected hook additions. got={surplus} expected={expected_new}")

for key, value in pre.items():
    if key in ("hooks", "env"):
        continue
    if final.get(key) != value:
        sys.exit(f"VALIDATION: top-level key {key!r} was modified")

for key, value in (pre.get("env") or {}).items():
    if (final.get("env") or {}).get(key) != value:
        sys.exit(f"VALIDATION: pre-existing env key {key!r} was modified")
new_env = set(final.get("env") or {}) - set(pre.get("env") or {})
if new_env != ({"ORCHESTRATOR_MODE"} if env_added else set()):
    sys.exit(f"VALIDATION: unexpected env additions: {sorted(new_env)}")

n = len(expected_new) + (1 if env_added else 0)
print(f"install: registered {len(expected_new)} hook(s) + "
      f"{'1 env key' if env_added else '0 env keys'} = {n} addition(s)")
print(f"install: {len(pre_cmds)} pre-existing hook entries verified byte-identical")
PYEOF

echo "install: OK — shipped in SHADOW mode (env.ORCHESTRATOR_MODE=shadow)."
echo "install: backup retained at ${BACKUP}"
echo "install: to revert, restore that backup; to go live, set ORCHESTRATOR_MODE=live."
echo "install: if the bulletproof-orchestrator plugin is also enabled, set env"
echo "install: BULLETPROOF_ORCHESTRATOR_PLUGIN_HOOKS=off so its hooks do not fire twice."
exit 0
