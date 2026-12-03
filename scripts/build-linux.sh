#!/usr/bin/env bash
# Build and test the portable part of apparch on Linux.
#
# This mirrors .github/workflows/ci.yml on ubuntu-latest. Linux builds use the
# signal-based crash backend and the compact minidump analyzer, so ctest runs
# both the unit tests and the crash tests (2 tests total).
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
BUILD_TYPE="${BUILD_TYPE:-RelWithDebInfo}"
SANITIZERS="${SANITIZERS:-OFF}"

for tool in cmake ninja "$CC_COMPILER" "$CXX_COMPILER"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing tool: $tool" >&2
    exit 1
  fi
done

JOBS="$(nproc 2>/dev/null || echo 2)"
# WSL can see every logical CPU on the host; too many ninja jobs exhausts
# memory on smaller VMs.
if [ "$JOBS" -gt 8 ]; then JOBS=8; fi

echo "=== configure ($CC_COMPILER / $CXX_COMPILER, sanitizers=$SANITIZERS) ==="
cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
  -DCMAKE_C_COMPILER="$CC_COMPILER" \
  -DCMAKE_CXX_COMPILER="$CXX_COMPILER" \
  -DAPPARCH_ENABLE_SANITIZERS="$SANITIZERS"

echo "=== build ==="
cmake --build "$BUILD_DIR" --parallel "$JOBS"

echo "=== test ==="
# ctest --test-dir needs CMake 3.20; WSL Ubuntu 20.04 ships CMake 3.16.
cmake -E chdir "$BUILD_DIR" ctest --output-on-failure

echo "Linux build and crash tests passed."
