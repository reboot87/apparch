#!/usr/bin/env bash
# Build and test the portable part of apparch on Linux.
#
# This is the same command sequence .github/workflows/ci.yml runs on
# ubuntu-latest. The Linux build uses crash_handler_null.cpp and
# crash_analyzer_null.cpp: capture and minidump parsing are Windows-only, so
# only apparch_unit_tests is registered (ctest reports 1 test).
#
# Usage:
#   ./scripts/build-linux.sh
#   CC=clang CXX=clang++ SANITIZERS=ON ./scripts/build-linux.sh
#   BUILD_DIR=/tmp/apparch-linux ./scripts/build-linux.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC_COMPILER="${CC:-gcc}"
CXX_COMPILER="${CXX:-g++}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build/linux-native}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
SANITIZERS="${SANITIZERS:-OFF}"

for tool in cmake ninja "$CC_COMPILER" "$CXX_COMPILER"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing tool: $tool" >&2
    exit 1
  fi
done

JOBS="$(nproc 2>/dev/null || echo 2)"

echo "=== configure ($CC_COMPILER / $CXX_COMPILER, sanitizers=$SANITIZERS) ==="
cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
  -DCMAKE_C_COMPILER="$CC_COMPILER" \
  -DCMAKE_CXX_COMPILER="$CXX_COMPILER" \
  -DAPPARCH_ENABLE_SANITIZERS="$SANITIZERS"

echo "=== build ==="
cmake --build "$BUILD_DIR" --parallel "$JOBS"

echo "=== test ==="
ctest --test-dir "$BUILD_DIR" --output-on-failure

echo "Linux build and tests passed. Crash capture/analysis is Windows-only."
