#!/bin/bash
# FWWAI Regression Test Suite
# Runs Rust and Python tests, then integration checks

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

PASS=0
FAIL=0

log_pass() { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
log_fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

echo "========================================"
echo "  FWWAI Regression Test Suite"
echo "========================================"
echo ""

# -------------------------------------------------------
# 1. Rust compilation check
# -------------------------------------------------------
echo "[1/5] Rust compilation check..."
cd "$PROJECT_DIR"
if cargo check 2>&1 | tail -1 | grep -q "Finished"; then
    log_pass "cargo check passes"
else
    log_fail "cargo check failed"
fi

# -------------------------------------------------------
# 2. Rust unit tests
# -------------------------------------------------------
echo "[2/5] Rust regression tests..."
if cargo test --test regression 2>&1 | tail -5 | grep -q "test result: ok"; then
    log_pass "Rust regression tests pass"
else
    log_fail "Rust regression tests failed"
    cargo test --test regression 2>&1 | tail -20
fi

# -------------------------------------------------------
# 3. Python import check
# -------------------------------------------------------
echo "[3/5] Python module import check..."
cd "$PROJECT_DIR/python-agent"
if python3 -c "
from agent.state import ThreatFeatures, FirewallVerdict, AgentState
from agent.guardrails import validate_verdict, sanitize_reason, apply_guardrails
from agent.tools import check_whitelist, lookup_reputation, suggest_action
print('All imports OK')
" 2>&1; then
    log_pass "Python imports OK"
else
    log_fail "Python imports failed"
fi

# -------------------------------------------------------
# 4. Python regression tests
# -------------------------------------------------------
echo "[4/5] Python regression tests..."
if python3 tests/test_regression.py 2>&1 | tail -1 | grep -q "passed"; then
    log_pass "Python regression tests pass"
else
    log_fail "Python regression tests failed"
    python3 tests/test_regression.py 2>&1 | tail -20
fi

# -------------------------------------------------------
# 5. CLI smoke test
# -------------------------------------------------------
echo "[5/5] CLI smoke test..."
cd "$PROJECT_DIR"
BINARY="./target/release/fwwai"

if [ ! -x "$BINARY" ]; then
    echo "  Building release binary..."
    cargo build --release 2>&1 | tail -1
fi

# Test --help
if "$BINARY" --help > /dev/null 2>&1; then
    log_pass "fwwai --help works"
else
    log_fail "fwwai --help failed"
fi

# Test start --help
if "$BINARY" start --help > /dev/null 2>&1; then
    log_pass "fwwai start --help works"
else
    log_fail "fwwai start --help failed"
fi

# Test config show
if "$BINARY" config show > /dev/null 2>&1; then
    log_pass "fwwai config show works"
else
    log_fail "fwwai config show failed"
fi

# Test status
if "$BINARY" status > /dev/null 2>&1; then
    log_pass "fwwai status works"
else
    log_fail "fwwai status failed"
fi

# -------------------------------------------------------
# Summary
# -------------------------------------------------------
echo ""
echo "========================================"
echo "  Results: $PASS passed, $FAIL failed"
echo "========================================"

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
