#!/usr/bin/env bash
# Phase 2 gate driver: runs the Rust E2E tests (dir: + git: local bare).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
cargo test --locked --test e2e_phase2_gate -- --nocapture
echo "Phase 2 E2E gate passed."
