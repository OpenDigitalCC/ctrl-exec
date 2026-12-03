#!/bin/bash
# openwrt/test-apk.sh - install and check the ctrl-exec-agent .apk in the
# OpenWrt 25.12 image named in openwrt/target.conf (T-129), as
# openwrt/test-ipk.sh does for the .ipk in 24.10.
#
# Usage: openwrt/test-apk.sh <ctrl-exec-agent_<version>_<arch>.apk> [<luci-app-ctrl-exec_<version>_all.apk>]
# With the second package, luci-app-ctrl-exec (T-140) is also installed beside the
# agent and checked, as test-ipk.sh does.
#
# The upgrade package is a real build of this tree at the next patch version
# (openwrt/build-ipk.sh into a scratch directory: an .apk cannot be edited the
# way test-ipk.sh edits an .ipk's control file). Then one constrained,
# throwaway container (--cpus 1 --memory 512m, --rm) runs
# openwrt/test-ipk-inside.sh with the apk format: install with the
# dependencies from the release's feeds (apk update inside the container needs
# network), files and modes, the post-install effects, the executor running a
# script under its profile, self-check and doctor, remove + reinstall, and the
# upgrade. The run through the executor needs a mount namespace, so the
# container gets CAP_SYS_ADMIN with AppArmor unconfined (DOCKER.md).
# NO_WAN_ZONE=1 in the environment deletes the router's wan zone first and
# checks that the package then adds no firewall rule (T-117).
# No image is pulled from here: exit 3 when one is not present.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

[[ $# -ge 1 && $# -le 2 && -f "$1" ]] || { echo "usage: openwrt/test-apk.sh <package.apk> [<luci-app-ctrl-exec package>]" >&2; exit 2; }
apk=$(cd -P "$(dirname "$1")" && pwd)/$(basename "$1")
[[ "$(basename "$apk")" =~ ^ctrl-exec-agent_([0-9]+\.[0-9]+\.)([0-9]+)_[A-Za-z0-9_]+\.apk$ ]] \
    || { echo "test-apk: not a ctrl-exec-agent_<version>_<arch>.apk: $apk" >&2; exit 2; }
up_ver="${BASH_REMATCH[1]}$(( BASH_REMATCH[2] + 1 ))"

if ! docker image inspect "$OWRT_APK_TEST_IMAGE" >/dev/null 2>&1; then
    echo "test-apk: image $OWRT_APK_TEST_IMAGE is not present; pull it first: docker pull $OWRT_APK_TEST_IMAGE" >&2
    exit 3
fi

# The optional page package, installed beside the agent (T-140).
luci=""
if [[ $# -eq 2 ]]; then
    [[ -f "$2" ]] || { echo "test-apk: no such file: $2" >&2; exit 2; }
    luci=$(cd -P "$(dirname "$2")" && pwd)/$(basename "$2")
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/pkg" "$W/up"
cp "$apk" "$W/pkg/a.apk"
[[ -z "$luci" ]] || cp "$luci" "$W/pkg/luci.apk"

echo "test-apk: building the upgrade package ($up_ver)"
rc=0
bash "$HERE/build-ipk.sh" "$up_ver" "$W/up" > "$W/up.log" 2>&1 || rc=$?
if [[ "$rc" -ne 0 ]]; then
    cat "$W/up.log" >&2
    echo "test-apk: could not build the upgrade package (build-ipk.sh exit $rc)" >&2
    exit "$rc"
fi
cp "$W/up/ctrl-exec-agent_${up_ver}_${OWRT_ARCH}.apk" "$W/pkg/b.apk"
chmod -R a+rX "$W/pkg"

echo "test-apk: $(basename "$apk") (upgrade to $up_ver) in $OWRT_APK_TEST_IMAGE"
docker run --rm --pull never --cpus 1 --memory 512m -e NO_WAN_ZONE \
    --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$W/pkg:/pkg:ro" -v "$HERE:/t:ro" \
    "$OWRT_APK_TEST_IMAGE" /bin/sh /t/test-ipk-inside.sh /pkg/a.apk /pkg/b.apk apk ${luci:+/pkg/luci.apk}
