#!/bin/bash
# openwrt/test-ipk.sh - install and check the ctrl-exec-agent package in the
# OpenWrt image named in openwrt/target.conf (T-103).
#
# Usage: openwrt/test-ipk.sh <ctrl-exec-agent_<version>_<arch>.ipk> [<luci-app-ctrl-exec_<version>_all.ipk>]
# With the second package, luci-app-ctrl-exec (T-140) is also installed beside the
# agent, checked (files, ACL, menu, the rpcd backend directly and through ubus)
# and removed again.
#
# Starts one constrained, throwaway container (--cpus 1 --memory 512m, --rm)
# and runs openwrt/test-ipk-inside.sh in it: install with the dependencies from
# the release's feeds (opkg update inside the container needs network), files
# and modes, the executor running a script under its profile, self-check and
# doctor, remove + reinstall, and an upgrade to the same package with a higher
# version (made here). The run through the executor needs a mount namespace,
# so the container gets CAP_SYS_ADMIN with AppArmor unconfined (DOCKER.md).
# NO_WAN_ZONE=1 in the environment deletes the router's wan zone first and checks
# that the package then adds no firewall rule (T-117).
# The image is not pulled from here: exit 3 when it is not present.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

[[ $# -ge 1 && $# -le 2 && -f "$1" ]] || { echo "usage: openwrt/test-ipk.sh <package.ipk> [<luci-app-ctrl-exec package>]" >&2; exit 2; }
ipk=$(cd -P "$(dirname "$1")" && pwd)/$(basename "$1")

if ! docker image inspect "$OWRT_TEST_IMAGE" >/dev/null 2>&1; then
    echo "test-ipk: image $OWRT_TEST_IMAGE is not present; pull it first: docker pull $OWRT_TEST_IMAGE" >&2
    exit 3
fi

# The optional page package, installed beside the agent (T-140).
luci=""
if [[ $# -eq 2 ]]; then
    [[ -f "$2" ]] || { echo "test-ipk: no such file: $2" >&2; exit 2; }
    luci=$(cd -P "$(dirname "$2")" && pwd)/$(basename "$2")
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/pkg" "$W/up/outer" "$W/up/control"
cp "$ipk" "$W/pkg/a.ipk"
[[ -z "$luci" ]] || cp "$luci" "$W/pkg/luci.ipk"

# The upgrade: the same package, its Version's last number plus one.
tar -xzf "$ipk" -C "$W/up/outer"
tar -xzf "$W/up/outer/control.tar.gz" -C "$W/up/control"
ver=$(sed -n 's/^Version: //p' "$W/up/control/control")
up_ver="${ver%.*}.$(( ${ver##*.} + 1 ))"
sed -i "s/^Version: .*/Version: $up_ver/" "$W/up/control/control"
tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
    -cf - -C "$W/up/control" . | gzip -9n > "$W/up/outer/control.tar.gz"
tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
    -cf - -C "$W/up/outer" ./debian-binary ./data.tar.gz ./control.tar.gz \
    | gzip -9n > "$W/pkg/b.ipk"
chmod -R a+rX "$W/pkg"

echo "test-ipk: $(basename "$ipk") (upgrade to $up_ver) in $OWRT_TEST_IMAGE"
docker run --rm --pull never --cpus 1 --memory 512m -e NO_WAN_ZONE \
    --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$W/pkg:/pkg:ro" -v "$HERE:/t:ro" \
    "$OWRT_TEST_IMAGE" /bin/sh /t/test-ipk-inside.sh /pkg/a.ipk /pkg/b.ipk ipk ${luci:+/pkg/luci.ipk}
