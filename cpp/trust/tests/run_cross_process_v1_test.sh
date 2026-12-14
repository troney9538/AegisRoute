#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <test-executable>" >&2
    exit 2
fi

test_executable="$1"

if [ ! -x "$test_executable" ]; then
    echo "Test executable is not executable" >&2
    exit 2
fi

test_directory=$(mktemp -d /tmp/aegis-cross-process-v1.XXXXXXXX)

cleanup() {
    rm -f -- "$test_directory/peer.sock"
    rmdir -- "$test_directory"
}

trap cleanup EXIT

# GNU timeout manages the test process group.
# On timeout, signal the test and its forked child.
timeout --kill-after=2s 15s \
    "$test_executable" "$test_directory/peer.sock"
