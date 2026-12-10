#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CC_BIN="${CC:-gcc}"
VERIFY_DIR="$SCRIPT_DIR/verify"
LOG="$VERIFY_DIR/acceptance.log"
mkdir -p "$VERIFY_DIR"
: > "$LOG"

run_stage() {
    local stage_name="$1"
    shift
    local stage_log="$VERIFY_DIR/${stage_name}.log"

    echo "== ${stage_name}: $* ==" | tee -a "$LOG"
    set +e
    "$@" 2>&1 | tee "$stage_log" | tee -a "$LOG"
    local stage_rc=${PIPESTATUS[0]}
    set -e

    if [[ "$stage_rc" -ne 0 ]]; then
        echo "ACCEPTANCE_FAIL stage=${stage_name} rc=${stage_rc}" | tee -a "$LOG"
        exit "$stage_rc"
    fi
}

echo "== session key manager acceptance ==" | tee -a "$LOG"
echo "compiler: $($CC_BIN --version | head -1)" | tee -a "$LOG"
echo "date: $(date -Is)" | tee -a "$LOG"

run_stage 01-clean make clean
run_stage 02-functional make test CC="$CC_BIN"
run_stage 03-asan-ubsan make asan CC="$CC_BIN"
run_stage 04-tsan make tsan CC="$CC_BIN"
run_stage 05-stress make stress CC="$CC_BIN"
run_stage 06-example make example CC="$CC_BIN"
run_stage 07-repo-btree-benchmark make bench CC="$CC_BIN"
run_stage 08-gcc-analyzer make analyzer CC="$CC_BIN"

for marker in \
    "SESSION_KEY_MANAGER_TEST_PASS" \
    "STRESS_PASS" \
    "EXAMPLE_PASS" \
    "SKM_BENCH_PASS"; do
    if ! grep -q "$marker" "$LOG"; then
        echo "ACCEPTANCE_FAIL missing marker: $marker" | tee -a "$LOG"
        exit 1
    fi
done

if grep -Eq \
    "SESSION_KEY_MANAGER_TEST_FAIL|STRESS_FAIL|SKM_BENCH_FAIL|runtime error:|ERROR: AddressSanitizer|ERROR: ThreadSanitizer|WARNING: ThreadSanitizer|data race" \
    "$LOG"; then
    echo "ACCEPTANCE_FAIL detected sanitizer or test failure marker" | tee -a "$LOG"
    exit 1
fi

echo "SESSION_KEY_MGR_ACCEPTANCE_PASS" | tee -a "$LOG"
echo "ACCEPTANCE_PASS log=$LOG" | tee -a "$LOG"
