#!/bin/bash
# openwrt/test-bake.sh - the ctrl-exec-agent package baked into a firmware
# image (T-136): the .ipk in the OpenWrt 24.10 image or the .apk in the 25.12
# image named in openwrt/target.conf. Installs the package into a root
# directory with IPKG_INSTROOT set, as the ImageBuilder does, checks that
# nothing is set up yet, runs the first-boot uci-defaults scripts and checks
# the result against a normal install (openwrt/test-bake-inside.sh).
#
# Usage: openwrt/test-bake.sh <ctrl-exec-agent_<version>_<arch>.ipk|.apk> [<luci-app-ctrl-exec package of the same format>]
# The second package (T-140) is baked into the same root after the agent.
#
# One constrained, throwaway container (--cpus 1 --memory 512m, --rm); the
# dependencies come from the release's feeds (network), as in test-ipk.sh and
# test-apk.sh. No image is pulled from here:
# exit 3 when one is not present.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

[[ $# -ge 1 && $# -le 2 && -f "$1" ]] || { echo "usage: openwrt/test-bake.sh <package.ipk|package.apk> [<luci-app-ctrl-exec package>]" >&2; exit 2; }
pkg=$(cd -P "$(dirname "$1")" && pwd)/$(basename "$1")
case "$pkg" in
    *.ipk) fmt=ipk; image=$OWRT_TEST_IMAGE ;;
    *.apk) fmt=apk; image=$OWRT_APK_TEST_IMAGE ;;
    *) echo "test-bake: not an .ipk or .apk: $pkg" >&2; exit 2 ;;
esac

if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "test-bake: image $image is not present; pull it first: docker pull $image" >&2
    exit 3
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cp "$pkg" "$W/pkg.$fmt"
if [[ $# -eq 2 ]]; then
    [[ -f "$2" && "$2" == *.$fmt ]] || { echo "test-bake: not a .$fmt file: $2" >&2; exit 2; }
    cp "$2" "$W/luci.$fmt"
    luci="/pkg/luci.$fmt"
else
    luci=""
fi
chmod -R a+rX "$W"

echo "test-bake: $(basename "$pkg") baked into $image"
docker run --rm --pull never --cpus 1 --memory 512m \
    -v "$W:/pkg:ro" -v "$HERE:/t:ro" \
    "$image" /bin/sh /t/test-bake-inside.sh "/pkg/pkg.$fmt" "$fmt" ${luci:+"$luci"}
