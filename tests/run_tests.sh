#!/usr/bin/env bash
# Compile puis joue le test bout en bout (mode --selftest, sans réseau).
set -euo pipefail
cd "$(dirname "$0")/.."
./build.sh
# Tests unitaires C sans réseau : moteur de pseudonymisation + traduction de format
${CC:-gcc} -O1 -Wall -Isrc/native tests/san_core_test.c src/native/san_core.c -o build/san_core_test
build/san_core_test
${CC:-gcc} -O1 -Wall -Isrc/native tests/san_translate_test.c src/native/san_translate.c src/native/san_core.c -o build/san_translate_test
build/san_translate_test
# Bout en bout en --selftest (sans réseau ni privilège)
python3 tests/selftest_e2e.py build/bridge
python3 tests/sanitizer_e2e.py build/bridge
python3 tests/sanitizer_openai_e2e.py build/bridge
