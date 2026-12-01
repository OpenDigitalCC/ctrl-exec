#!/bin/bash
# openwrt/read-apk.sh - read an OpenWrt .apk (apk-tools 3 package) for the
# release check (T-129). An .apk is an ADB file, not a tar, so it is read with
# apk-tools 3 in OWRT_APK_BUILD_IMAGE (openwrt/target.conf):
#
# Usage: openwrt/read-apk.sh <package.apk> <out-dir>
#
# Writes <out-dir>/adbdump.txt (`apk adbdump`: the metadata, the file list and
# the scripts) and <out-dir>/data/ (`apk extract`: the files, with their modes),
# owned by the user who ran it. The container has no network and is removed.
#
# Exit status: 0 read; 3 the tooling is not here (no docker, no daemon, or the
# image is not pulled); anything else, the package could not be read.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

[[ $# -eq 2 && -f "$1" && -d "$2" ]] \
    || { echo "usage: openwrt/read-apk.sh <package.apk> <out-dir>" >&2; exit 2; }
pkg=$(cd -P "$(dirname "$1")" && pwd)/$(basename "$1")
out=$(cd -P "$2" && pwd)

command -v docker >/dev/null 2>&1 \
    || { echo "read-apk: docker not found" >&2; exit 3; }
docker image inspect "$OWRT_APK_BUILD_IMAGE" >/dev/null 2>&1 \
    || { echo "read-apk: image $OWRT_APK_BUILD_IMAGE is not present; pull it first: docker pull $OWRT_APK_BUILD_IMAGE" >&2; exit 3; }

# shellcheck disable=SC2016  # the sh -c script expands its own variables
docker run --rm --pull never --network none --cpus 1 --memory 256m \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$pkg:/in/pkg.apk:ro" -v "$out:/out" \
    "$OWRT_APK_BUILD_IMAGE" sh -c '
        set -e
        apk adbdump /in/pkg.apk > /out/adbdump.txt
        mkdir -p /out/data
        apk extract --allow-untrusted --destination /out/data /in/pkg.apk > /dev/null
        chown -R "$HOST_UID:$HOST_GID" /out/adbdump.txt /out/data'
