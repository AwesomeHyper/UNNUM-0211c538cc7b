#!/bin/sh
# Build the fast UNNUM-0211c538cc7b probe for Android arm64.
set -e
cd "$(dirname "$0")"
mkdir -p bin
CC=${CC:-aarch64-linux-android-clang}
$CC -O2 -Wall -Wextra -o bin/probe_0211_fast probe_0211_fast.c
echo "built: bin/probe_0211_fast"
echo "deploy: adb push bin/probe_0211_fast /data/local/tmp/"
