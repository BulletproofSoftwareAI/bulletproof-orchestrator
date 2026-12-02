#!/usr/bin/env bash
# T9 — single entry point for the test suite (architecture.md §12).
#
# Runs every suite against SHIPPED DEFAULTS. It deliberately sets no
# ORCHESTRATOR_* or BULLETPROOF_ORCHESTRATOR_* environment variable: a suite that
# tunes the artifact it is testing is measuring something nobody ships.
#
# LIVE ENVIRONMENT group (opt-in): T7-40 (installed-hook drift) and the T12
# corpus replay read the operator's machine, not the repo. They print SKIP
# unless the CALLER sets ORCHESTRATOR_LIVE_CHECKS=1; with it set, a missing
# precondition FAILS. It is a test-harness switch that no hook reads.
#
# Suites start every hook and CLI as `python -B <script>`, the way hooks.json
# and hooks/install.sh register the hooks, so an interpreter that caches
# bytecode under HOME (Apple's /usr/bin/python3) cannot turn a "writes
# nothing" case into a false failure.
#
# Exits non-zero if any suite fails.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
PY="${PYTHON:-python3}"
rc=0

case "$(printf '%s' "${ORCHESTRATOR_LIVE_CHECKS:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')" in
  1|true|yes|on)
    echo "live environment checks: ON (T7-40 installed-hook drift, T12 corpus replay)" ;;
  *)
    echo "live environment checks: OFF — T7-40 and T12 replay will be SKIPPED" \
         "(set ORCHESTRATOR_LIVE_CHECKS=1 to run them)" ;;
esac
echo

# The SubagentStop completion gate and its T0 suite moved to
# bulletproof-validation-gate; the docs spec-mirror gate (T6) belongs to the
# governance plugin. Neither ships here.
SUITES=(
  "test_manifest.py"
  "test_description_budget.py"
  "test_return_contract.py"
  "test_citation_carry_through.py"
  "test_findings_digest.py"
  "test_digest_append.py"
  "test_digest_guard_bash.py"
  "test_digest_guard_live.py"
  "test_digest_guard_bounds.py"
  # Phase 3 hooks.
  "test_router.py"
  "test_nudge.py"
  "test_session_context.py"
  "test_shadow_mode.py"
  "test_install_drift.py"
  # T12 replays ~1,500 deduped prompts from the live transcript archive through
  # the real hook (~7s). It is a measurement as well as a test, and its DELEGATE
  # rate is a PROXY — deliberately not called a false-positive rate.
  "test_router_replay.py"
  # T20 runs the Claude Code CLI with this repo as a plugin; it prints SKIP
  # unless the caller sets ORCHESTRATOR_LIVE_CLAUDE=1 (spends model usage).
  "test_environment_override_live.py"
)

for suite in "${SUITES[@]}"; do
  echo "=== ${suite} ==="
  if ! "$PY" "${suite}"; then
    rc=1
    echo "!!! ${suite} FAILED"
  fi
  echo
done

if [[ ${rc} -ne 0 ]]; then
  echo "SUITE RESULT: FAILED"
else
  echo "SUITE RESULT: all suites passed"
fi
exit ${rc}
