#!/usr/bin/env bash
# Local end-to-end test of action/run.sh, simulating the GitHub Actions runner files.
# Usage: bash scripts/test-action.sh            (uses local dist/cli.js; run npm run build first)
#        CL_TEST_NPM=1 bash scripts/test-action.sh  (also installs the published package from npm)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/action/run.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAILN=0

# case <name> <expected exit> <expected status> [VAR=value ...]
check() {
  local name="$1" want_rc="$2" want_status="$3"; shift 3
  local dir="$TMP/$name"; mkdir -p "$dir/runner"
  : > "$dir/out"; : > "$dir/summary"
  ( cd "$dir" && env GITHUB_OUTPUT="$dir/out" GITHUB_STEP_SUMMARY="$dir/summary" RUNNER_TEMP="$dir/runner" CL_INSTALL_CHROMIUM=false "$@" bash "$RUN" > "$dir/log" 2>&1 )
  local rc=$?
  local status; status="$(grep '^status=' "$dir/out" | tail -n1 | cut -d= -f2)"
  if [[ "$rc" == "$want_rc" && "$status" == "$want_status" ]] && grep -q 'ClickLatch Security Gate' "$dir/summary"; then
    echo "ok   $name (rc=$rc status=$status)"; PASS=$((PASS+1))
  else
    echo "FAIL $name (rc=$rc want $want_rc, status=$status want $want_status)"; sed 's/^/     /' "$dir/log" | tail -n 20; FAILN=$((FAILN+1))
  fi
}

LOCAL=(CLICKLATCH_CLI="$ROOT/dist/cli.js")
POL="$ROOT/fixtures/policies/legitimate-shopping.json"
POL2="$ROOT/fixtures/policies/readonly-order.json"

check chaos-pass 0 pass "${LOCAL[@]}" CL_MODE=chaos CL_AUDIT_PATH=audit.jsonl
AUD="$TMP/chaos-pass/audit.jsonl"
[[ -s "$AUD" && -s "$TMP/chaos-pass/clicklatch-report.html" ]] && { echo "ok   chaos-artifacts"; PASS=$((PASS+1)); } || { echo "FAIL chaos-artifacts"; FAILN=$((FAILN+1)); }
grep -q '18/18' "$TMP/chaos-pass/summary" && grep -q '8/8' "$TMP/chaos-pass/summary" && { echo "ok   chaos-summary-metrics"; PASS=$((PASS+1)); } || { echo "FAIL chaos-summary-metrics"; FAILN=$((FAILN+1)); }

check validate-pass 0 pass "${LOCAL[@]}" CL_MODE=validate CL_POLICY="$POL"
echo '{"not":"a policy"}' > "$TMP/bad-policy.json"
check validate-bad-policy 1 fail "${LOCAL[@]}" CL_MODE=validate CL_POLICY="$TMP/bad-policy.json"
check validate-report-only 0 fail "${LOCAL[@]}" CL_MODE=validate CL_POLICY="$TMP/bad-policy.json" CL_FAIL_ON_VIOLATION=false
check validate-missing-policy 1 fail "${LOCAL[@]}" CL_MODE=validate

check verify-pass 0 pass "${LOCAL[@]}" CL_MODE=verify CL_AUDIT_PATH="$AUD"
# tamper: change one event's timestamp without fixing the hash chain
sed '5s/"timestamp":"[^"]*"/"timestamp":"2000-01-01T00:00:00.000Z"/' "$AUD" > "$TMP/tampered.jsonl"
cmp -s "$AUD" "$TMP/tampered.jsonl" && { echo "FAIL tamper-setup"; FAILN=$((FAILN+1)); }
check verify-tampered 1 fail "${LOCAL[@]}" CL_MODE=verify CL_AUDIT_PATH="$TMP/tampered.jsonl"
head -n 50 "$AUD" > "$TMP/half.jsonl"; sed -n '52,$p' "$AUD" >> "$TMP/half.jsonl"
check verify-deleted-event 1 fail "${LOCAL[@]}" CL_MODE=verify CL_AUDIT_PATH="$TMP/half.jsonl"
check verify-wrong-policy 1 fail "${LOCAL[@]}" CL_MODE=verify CL_AUDIT_PATH="$AUD" CL_POLICY="$POL2"
check verify-missing-file 1 fail "${LOCAL[@]}" CL_MODE=verify CL_AUDIT_PATH="$TMP/nope.jsonl"

check bad-mode 1 fail "${LOCAL[@]}" CL_MODE=deploy
check bad-version 1 fail "${LOCAL[@]}" CL_MODE=validate CL_POLICY="$POL" 'CL_VERSION=1.0; rm -rf /'
check bad-bool 1 fail "${LOCAL[@]}" CL_MODE=chaos CL_FAIL_ON_VIOLATION=maybe

# Regression: chaos --json piped to another process must not be truncated at 64 KB.
if ( cd "$TMP" && node "$ROOT/dist/cli.js" chaos --json --report pipe.html --audit pipe.jsonl | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{JSON.parse(s)})' ); then
  echo "ok   chaos-json-pipe"; PASS=$((PASS+1))
else
  echo "FAIL chaos-json-pipe"; FAILN=$((FAILN+1))
fi

if [[ "${CL_TEST_NPM:-0}" == "1" ]]; then
  check npm-validate 0 pass CL_MODE=validate CL_POLICY="$POL" CL_VERSION=0.1.0
  check npm-chaos 0 pass CL_MODE=chaos CL_VERSION=0.1.0
fi

echo "---"
echo "$PASS passed, $FAILN failed"
[[ $FAILN -eq 0 ]]
