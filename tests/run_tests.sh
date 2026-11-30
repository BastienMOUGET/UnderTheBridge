#!/usr/bin/env bash
# Compile puis joue le test bout en bout (mode --selftest, sans réseau).
set -euo pipefail
cd "$(dirname "$0")/.."
./build.sh
# Moteur de pseudonymisation seul (sans réseau)
${CC:-gcc} -O1 -Wall -Isrc/native tests/san_core_test.c src/native/san_core.c -o build/san_core_test
build/san_core_test
python3 tests/selftest_e2e.py build/bridge
