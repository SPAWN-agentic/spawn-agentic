#!/usr/bin/env bash
# SPAWN|plasma v2.2 public self-check: full unit test suite + CLI smoke checks. Offline, stdlib-only.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$here"
fails=0
now() { python3 -c 'import time; print(time.perf_counter())'; }
run() {
  local label="$1"; shift
  local t0 rc out
  t0=$(now)
  out="$("$@" 2>&1)"; rc=$?
  printf '%s\n' "$out" | grep -E '^(Ran |OK|FAILED|== )' || true
  printf '  -> %s: exit %d, %ss\n' "$label" "$rc" "$(python3 -c "print('%.3f' % ($(now) - $t0))")"
  [ $rc -eq 0 ] || { fails=$((fails+1)); printf '%s\n' "$out"; }
}
echo "== SPAWN|plasma $(bin/plasma-gate version | awk '{print $2}') selfcheck $(date '+%Y-%m-%d %H:%M %Z')"
for m in tests/test_complexity_gate.py tests/test_core.py packages/spawn-chat/tests/test_spawn_chat.py packages/spawn-lite/tests/test_spawn_lite.py packages/spawn-sec-review/tests/test_spawn_sec_review.py; do
  run "$m" python3 -m unittest -v "$m"
done
run "packages/spawn-chat/bench_chat.py" python3 packages/spawn-chat/bench_chat.py

echo "== CLI smoke checks"
smoke() {
  local label="$1" want="$2" in="$3"; shift 3
  printf '%s' "$in" | "$@" >/dev/null 2>&1; local rc=$?
  if [ "$rc" -eq "$want" ]; then echo "  [PASS] $label (exit $rc)"; else echo "  [FAIL] $label (exit $rc, want $want)"; fails=$((fails+1)); fi
}
smoke "gate pass" 0 'hello there' bin/plasma-gate gate
smoke "gate fail (unverified claim)" 1 'All tests pass.' bin/plasma-gate gate
smoke "gate error (bad json)" 2 '{bad' bin/plasma-gate gate --json -
smoke "hook pre-output pass" 0 '{"text":"Here is the plan."}' bin/plasma-gate hook pre-output
smoke "hook pre-output fail" 1 '{"text":"Done and verified."}' bin/plasma-gate hook pre-output
smoke "hook unknown stage error" 2 '{}' bin/plasma-gate hook nope
smoke "hook post-step first error" 0 '{"error":"boom"}' bin/plasma-gate hook post-step
smoke "scrub clean" 0 'clean text' bin/plasma-gate scrub
smoke "scrub finds secret" 1 'password=abc' bin/plasma-gate scrub
smoke "python -m plasma_core gate" 0 'fine' python3 -m plasma_core gate

echo "== spawn-sec-review CLI smoke checks"
SSR=packages/spawn-sec-review/bin/spawn-sec-review
SR_CLEAN=$(mktemp -d); SR_BAD=$(mktemp -d)
printf 'MIT\n' > "$SR_CLEAN/LICENSE"; printf 'report\n' > "$SR_CLEAN/SECURITY.md"; printf 'x = 1\n' > "$SR_CLEAN/a.py"
printf 'eval(user_input)\n' > "$SR_BAD/b.py"
smoke "sec-review clean fixture exit 0" 0 '' $SSR --target "$SR_CLEAN" --self-repo --format json
smoke "sec-review plasma_core self-scan exit 0" 0 '' $SSR --target plasma_core --self-repo --format json
smoke "sec-review HIGH finding exit 1" 1 '' $SSR --target "$SR_BAD" --self-repo --format text
smoke "sec-review HIGH finding with --no-fail-on-findings exit 0" 0 '' $SSR --target "$SR_BAD" --self-repo --no-fail-on-findings
smoke "sec-review remote URL refused exit 2" 2 '' $SSR --target https://example.com --self-repo
smoke "sec-review IP refused exit 2" 2 '' $SSR --target 10.0.0.5 --self-repo --format json
smoke "sec-review missing authorization exit 2" 2 '' $SSR --target "$SR_CLEAN" --format json
smoke "sec-review no target exit 2" 2 '' $SSR
smoke "sec-review module entry exit 0" 0 '' python3 packages/spawn-sec-review --target "$SR_CLEAN" --self-repo
rm -rf "$SR_CLEAN" "$SR_BAD"

echo "== prompt sizes"
python3 tools/measure_prompts.py

if [ $fails -eq 0 ]; then echo "SELFCHECK: PASS"; exit 0; else echo "SELFCHECK: FAIL ($fails step(s))"; exit 1; fi
