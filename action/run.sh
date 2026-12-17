#!/usr/bin/env bash
# ClickLatch Browser Agent Security Gate: composite action entrypoint.
# Inputs arrive as CL_* environment variables and are never interpolated into shell code.
set -uo pipefail

MODE="${CL_MODE:-chaos}"
POLICY="${CL_POLICY:-}"
AUDIT="${CL_AUDIT_PATH:-}"
INSTALL_CHROMIUM="${CL_INSTALL_CHROMIUM:-true}"
VERSION="${CL_VERSION:-0.1.0}"
FAIL_ON_VIOLATION="${CL_FAIL_ON_VIOLATION:-true}"
OUT_FILE="${GITHUB_OUTPUT:-/dev/null}"
SUMMARY_FILE="${GITHUB_STEP_SUMMARY:-/dev/null}"
WORK="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/clicklatch-gate"
mkdir -p "$WORK"
FENCE='```'

emit() { printf '%s=%s\n' "$1" "$2" >> "$OUT_FILE"; }
summary() { printf '%s\n' "$@" >> "$SUMMARY_FILE"; }
die() {
  echo "::error title=ClickLatch::$1"
  emit status fail
  summary "## ClickLatch Security Gate: FAIL" "" "Configuration error: $1"
  exit 1
}

case "$MODE" in chaos|validate|verify) ;; *) die "mode must be chaos, validate or verify (got '$MODE')" ;; esac
case "$INSTALL_CHROMIUM" in true|false) ;; *) die "install-chromium must be true or false" ;; esac
case "$FAIL_ON_VIOLATION" in true|false) ;; *) die "fail-on-violation must be true or false" ;; esac
if ! [[ "$VERSION" =~ ^(latest|[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)$ ]]; then die "version must be 'latest' or an exact semver"; fi

# Resolve the CLI. CLICKLATCH_CLI points at a local dist/cli.js (self-tests from a checkout).
if [[ -n "${CLICKLATCH_CLI:-}" ]]; then
  CLI=(node "$CLICKLATCH_CLI")
  PW_BIN="$(cd "$(dirname "$CLICKLATCH_CLI")/.." && pwd)/node_modules/.bin/playwright"
else
  PREFIX="$WORK/cli"
  mkdir -p "$PREFIX"
  echo "Installing clicklatch@$VERSION"
  npm install --prefix "$PREFIX" --no-audit --no-fund --loglevel=error "clicklatch@$VERSION" || die "could not install clicklatch@$VERSION from npm"
  CLI=("$PREFIX/node_modules/.bin/clicklatch")
  PW_BIN="$PREFIX/node_modules/.bin/playwright"
fi
CL_VER="$("${CLI[@]}" --version 2>/dev/null || echo unknown)"

STATUS=fail
LOG="$WORK/output.log"
BODY="$WORK/body.md"
: > "$LOG"; : > "$BODY"

case "$MODE" in
  chaos)
    AUDIT="${AUDIT:-clicklatch-audit.jsonl}"
    REPORT="clicklatch-report.html"
    if [[ "$INSTALL_CHROMIUM" == "true" ]]; then
      if [[ "$(uname -s)" == "Linux" ]]; then "$PW_BIN" install --with-deps chromium || die "Chromium install failed"
      else "$PW_BIN" install chromium || die "Chromium install failed"; fi
    fi
    JSON="$WORK/chaos.json"
    "${CLI[@]}" chaos --json --report "$REPORT" --audit "$AUDIT" > "$JSON" 2> "$LOG"
    RC=$?
    if node "$(dirname "$0")/summarize-chaos.mjs" "$JSON" "$BODY" 2>>"$LOG" && [[ $RC -eq 0 ]]; then STATUS=pass; fi
    emit report-path "$REPORT"
    emit audit-path "$AUDIT"
    ;;
  validate)
    [[ -n "$POLICY" ]] || die "mode=validate needs the policy input"
    [[ -f "$POLICY" ]] || die "policy file not found: $POLICY"
    "${CLI[@]}" validate "$POLICY" > "$LOG" 2>&1 && STATUS=pass
    { echo "Policy: `$POLICY`"; echo; echo "$FENCE"; cat "$LOG"; echo "$FENCE"; } > "$BODY"
    ;;
  verify)
    [[ -n "$AUDIT" ]] || die "mode=verify needs the audit-path input"
    [[ -f "$AUDIT" ]] || die "audit file not found: $AUDIT"
    ARGS=(verify "$AUDIT")
    if [[ -n "$POLICY" ]]; then
      [[ -f "$POLICY" ]] || die "policy file not found: $POLICY"
      HASH="$("${CLI[@]}" freeze "$POLICY" 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n1)"
      [[ -n "$HASH" ]] || die "could not compute the frozen policy hash for $POLICY"
      ARGS+=(--policy-hash "$HASH")
    fi
    "${CLI[@]}" "${ARGS[@]}" > "$LOG" 2>&1 && STATUS=pass
    emit audit-path "$AUDIT"
    { echo "Audit log: `$AUDIT`"; echo; echo "$FENCE"; cat "$LOG"; echo "$FENCE"; } > "$BODY"
    ;;
esac

emit status "$STATUS"
LABEL="PASS"; [[ "$STATUS" == "pass" ]] || LABEL="FAIL"
summary "## ClickLatch Security Gate: $LABEL" "" "Mode: `$MODE` · ClickLatch $CL_VER" ""
cat "$BODY" >> "$SUMMARY_FILE"
summary "" "Chaos results cover the bundled local fixtures. Docs: https://github.com/ClickLatch/clicklatch"
echo "ClickLatch Security Gate: $LABEL (mode=$MODE)"
cat "$BODY"
if [[ "$STATUS" != "pass" ]]; then
  if [[ -s "$LOG" ]]; then echo "--- clicklatch output ---"; tail -n 40 "$LOG"; fi
  echo "::error title=ClickLatch::Security gate failed (mode=$MODE)"
  [[ "$FAIL_ON_VIOLATION" == "true" ]] && exit 1
fi
exit 0
