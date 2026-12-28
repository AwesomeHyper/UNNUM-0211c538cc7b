#!/bin/sh
# Build the UNNUM-0211c538cc7b base and extended-site probes for Android arm64.
set -e
cd "$(dirname "$0")"
mkdir -p bin
CC=${CC:-aarch64-linux-android-clang}
$CC -O2 -Wall -Wextra -o bin/probe_0211_fast probe_0211_fast.c
$CC -O2 -Wall -Wextra -o bin/probe_skid_exc_fast probe_skid_exc_fast.c
$CC -O2 -Wall -Wextra -o bin/probe_skid_kern_fast probe_skid_kern_fast.c
echo "built: bin/probe_0211_fast bin/probe_skid_exc_fast bin/probe_skid_kern_fast"
echo "deploy: adb push bin/probe_0211_fast bin/probe_skid_exc_fast bin/probe_skid_kern_fast /data/local/tmp/"
