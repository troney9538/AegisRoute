#!/usr/bin/env bash

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${SOURCE_DIR}/build"
MANIFEST="${SOURCE_DIR}/scripts/expected-tests.txt"

if [ ! -f "${MANIFEST}" ]; then
    echo "FAIL: Expected test manifest is missing."
    exit 1
fi

EXPECTED_TESTS="$(
    grep -cve '^[[:space:]]*$' "${MANIFEST}"
)"

echo "=== AEGISROUTE REGRESSION GATE ==="

echo
echo "=== VERIFY BUILD CONFIGURATION ==="

if [ ! -f "${BUILD_DIR}/CMakeCache.txt" ]; then
    echo "FAIL: CMake build directory is not configured."
    exit 1
fi

if ! grep -q '^BUILD_TESTING:BOOL=ON$' \
    "${BUILD_DIR}/CMakeCache.txt"; then
    echo "FAIL: BUILD_TESTING must be ON."
    exit 1
fi

echo
echo "=== BUILD PROJECT ==="

cmake --build "${BUILD_DIR}" -j 2

echo
echo "=== VERIFY REGISTERED TEST COUNT ==="

test_listing="$(ctest --test-dir "${BUILD_DIR}" -N)"

printf '%s\n' "${test_listing}"

actual_tests="$(
    printf '%s\n' "${test_listing}" |
    sed -n 's/^Total Tests: //p'
)"

if [ "${actual_tests}" != "${EXPECTED_TESTS}" ]; then
    echo "FAIL: Expected ${EXPECTED_TESTS} tests; found ${actual_tests:-unknown}."
    exit 1
fi

echo
echo "=== VERIFY REGISTERED TEST IDENTITIES ==="

manifest="${MANIFEST}"

if [ ! -f "${manifest}" ]; then
    echo "FAIL: Expected test manifest is missing."
    exit 1
fi

if ! python3 - "${BUILD_DIR}" "${manifest}" <<'PYTHON'
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

build_dir = sys.argv[1]
manifest_path = Path(sys.argv[2])

expected = [
    line.strip()
    for line in manifest_path.read_text().splitlines()
    if line.strip()
]

if not expected or len(set(expected)) != len(expected):
    print("FAIL: Expected test manifest must contain unique names.")
    sys.exit(1)

result = subprocess.run(
    ["ctest", "--test-dir", build_dir, "--show-only=json-v1"],
    capture_output=True,
    text=True,
    check=True,
)

registered = [
    test["name"]
    for test in json.loads(result.stdout)["tests"]
]

expected_counts = Counter(expected)
registered_counts = Counter(registered)

if expected_counts != registered_counts:
    print("FAIL: Registered test identities do not match manifest.")

    for name in sorted(expected_counts.keys() | registered_counts.keys()):
        if expected_counts[name] != registered_counts[name]:
            print(
                f"  {name}: expected={expected_counts[name]}, "
                f"registered={registered_counts[name]}"
            )

    sys.exit(1)

print(f"TEST IDENTITIES: PASS ({len(expected)}/{len(expected)})")
PYTHON
then
    exit 1
fi

echo
echo "=== EXECUTE REGRESSION TESTS ==="

ctest \
    --test-dir "${BUILD_DIR}" \
    --output-on-failure

echo
echo "=== REGRESSION GATE PASSED ==="
echo "Build successful."
echo "Registered tests: ${actual_tests}"
echo "All registered tests passed."
