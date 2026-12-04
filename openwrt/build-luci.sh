#!/bin/bash
# openwrt/build-luci.sh - build luci-app-ctrl-exec, the read-only LuCI page for
# the ctrl-exec agent (T-140), for OpenWrt 24.10 (.ipk, opkg) and 25.12 and
# later (.apk, apk-tools 3), both from the one staged tree. make-release.sh
# runs it after openwrt/build-ipk.sh; it can also be run on its own.
#
# Usage: openwrt/build-luci.sh [--ipk-only] <version> <dist-dir>
#
# Writes <dist-dir>/luci-app-ctrl-exec_<version>_all.ipk and .apk, each with a
# .sha256 that names the bare file. The package is architecture independent
# (Architecture all in the .ipk, arch noarch in the .apk), as the plugins'
# packages are. The .apk is written by `apk mkpkg` in OWRT_APK_BUILD_IMAGE,
# unsigned (apk add --allow-untrusted). --ipk-only writes the .ipk alone and
# needs no docker.
#
# Exit status: 0 built; 3 the .apk tooling is not here (no docker, no daemon,
# or the builder image is not pulled - nothing is pulled from here; the .ipk
# is written first and stays); anything else, the build failed.
#
# The package, as installed on the router:
#   /usr/libexec/rpcd/luci.ctrl-exec                      the rpcd backend (sh)
#   /usr/share/rpcd/acl.d/luci-app-ctrl-exec.json         read-only ACL
#   /usr/share/luci/menu.d/luci-app-ctrl-exec.json        Status > ctrl-exec
#   /www/luci-static/resources/view/ctrl-exec/status.js   the view
# Its post-install (and post-upgrade) reloads rpcd and clears LuCI's caches
# (openwrt/luci-app-ctrl-exec/postinst); its post-removal does the same
# (postrm). The .apk also carries /lib/apk/packages/luci-app-ctrl-exec.list.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

SRC="$HERE/luci-app-ctrl-exec"
PKG=luci-app-ctrl-exec
# The maintainer is written once, in debian/control.
MAINTAINER=$(sed -n "s/^Maintainer: *//p" "$HERE/../debian/control" | head -n1)
[ -n "$MAINTAINER" ] || { echo "$0: no Maintainer: line in $HERE/../debian/control" >&2; exit 1; }
HOMEPAGE="https://github.com/OpenDigitalCC/ctrl-exec"
# The agent package, LuCI's base (rpcd, the JavaScript runtime and the ACL
# machinery) and jshn, which the backend uses for its JSON. No version is pinned.
DEPENDS="ctrl-exec-agent, luci-base, jshn"
SYNOPSIS="LuCI page for the ctrl-exec agent: status and configuration files, read-only"

EX_NO_TOOLING=3

die()  { echo "build-luci: $*" >&2; exit 1; }
skip() { echo "build-luci: $*" >&2; exit "$EX_NO_TOOLING"; }

ipk_only=0
if [[ "${1:-}" == "--ipk-only" ]]; then
    ipk_only=1
    shift
fi
[[ $# -eq 2 ]] || die "usage: openwrt/build-luci.sh [--ipk-only] <version> <dist-dir>"
version=$1
dist=$2
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must be n.n.n, got: $version"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/data" "$W/control" "$dist"

# --- the files ------------------------------------------------------------
R="$W/data"
mkdir -p "$R/usr/libexec/rpcd" "$R/usr/share/rpcd/acl.d" "$R/usr/share/luci/menu.d" \
         "$R/www/luci-static/resources/view/ctrl-exec"
cp "$SRC/root/usr/libexec/rpcd/luci.ctrl-exec" "$R/usr/libexec/rpcd/luci.ctrl-exec"
cp "$SRC/root/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json" "$R/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json"
cp "$SRC/root/usr/share/luci/menu.d/luci-app-ctrl-exec.json" "$R/usr/share/luci/menu.d/luci-app-ctrl-exec.json"
cp "$SRC/htdocs/luci-static/resources/view/ctrl-exec/status.js" \
   "$R/www/luci-static/resources/view/ctrl-exec/status.js"

# Modes: directories and the backend 0755, everything else 0644.
find "$R" -type d -exec chmod 0755 {} +
find "$R" -type f -exec chmod 0644 {} +
chmod 0755 "$R/usr/libexec/rpcd/luci.ctrl-exec"

# --- the .ipk -------------------------------------------------------------
isize=$(du -sb "$R" | cut -f1)
{
    printf 'Package: %s\n'        "$PKG"
    printf 'Version: %s\n'        "$version"
    printf 'Depends: %s\n'        "$DEPENDS"
    printf 'Source: %s\n'         "$HOMEPAGE"
    printf 'SourceName: %s\n'     "$PKG"
    printf 'License: AGPL-3.0-only\n'
    printf 'Section: luci\n'
    printf 'Architecture: all\n'
    printf 'Installed-Size: %s\n' "$isize"
    printf 'Maintainer: %s\n'     "$MAINTAINER"
    printf 'Description: %s\n'    "$SYNOPSIS"
    printf ' %s\n' \
        "Shows, under Status in LuCI, the state of the ctrl-exec agent on this" \
        "router (version, services, pairing, trusted dispatchers, listening" \
        "port, firewall rule, doctor) and its configuration files, with the" \
        "values of secret keys hidden. It changes nothing."
} > "$W/control/control"
cp "$SRC/postinst" "$W/control/postinst"
cp "$SRC/postrm" "$W/control/postrm"
chmod 0755 "$W/control/postinst" "$W/control/postrm"
chmod 0644 "$W/control/control"

# A gzip tar owned by root, as OpenWrt's ipkg-build writes them (no root or
# fakeroot needed); the same layout as the agent's and the plugins' .ipk.
owrt_tar() {
    local out="$1" dir="$2"
    shift 2
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
        -cf - -C "$dir" "$@" | gzip -9n > "$out"
}
owrt_tar "$W/control.tar.gz" "$W/control" ./control ./postinst ./postrm
owrt_tar "$W/data.tar.gz" "$R" ./usr ./www
echo "2.0" > "$W/debian-binary"
chmod 0644 "$W/debian-binary" "$W/control.tar.gz" "$W/data.tar.gz"

ipk="$dist/${PKG}_${version}_all.ipk"
owrt_tar "$ipk" "$W" ./debian-binary ./data.tar.gz ./control.tar.gz
hash=$(sha256sum "$ipk" | awk '{print $1}')
echo "$hash  $(basename "$ipk")" > "$ipk.sha256"
echo "build-luci: $ipk ($(du -h "$ipk" | cut -f1))"

[[ "$ipk_only" -eq 0 ]] || exit 0

# --- the .apk (OpenWrt 25.12 and later) ----------------------------------------
command -v docker >/dev/null 2>&1 \
    || skip "docker not found - cannot write the .apk"
docker info >/dev/null 2>&1 \
    || skip "the docker daemon is not reachable - cannot write the .apk"
docker image inspect "$OWRT_APK_BUILD_IMAGE" >/dev/null 2>&1 \
    || skip "apk builder image $OWRT_APK_BUILD_IMAGE is not present; pull it first: docker pull $OWRT_APK_BUILD_IMAGE"

A="$W/apk"
mkdir -p "$A/scripts" "$A/out"
cp -a "$R" "$A/root"
mkdir -p "$A/root/lib/apk/packages"
# The .list names every file the package installs, itself excepted, as OpenWrt
# writes it.
find "$A/root" ! -type d -printf '/%P\n' | LC_ALL=C sort > "$W/apk.list"
mv "$W/apk.list" "$A/root/lib/apk/packages/$PKG.list"
find "$A/root/lib" -type d -exec chmod 0755 {} +
chmod 0644 "$A/root/lib/apk/packages/$PKG.list"

# post-install and post-upgrade run the same script; post-deinstall is postrm.
cp "$SRC/postinst" "$A/scripts/post-install"
cp "$SRC/postinst" "$A/scripts/post-upgrade"
cp "$SRC/postrm" "$A/scripts/post-deinstall"
chmod 0755 "$A/scripts/"*

apk_depends=$(printf '%s' "$DEPENDS" | tr ',' ' ' | tr -s ' ')
apk_depends=${apk_depends# }

echo "build-luci: writing the .apk in $OWRT_APK_BUILD_IMAGE"
# The tree is copied inside the container and given to root there, so the
# package records root:root without root or fakeroot on the host.
# shellcheck disable=SC2016  # the sh -c script expands its own variables
docker run --rm --pull never --network none --cpus 1 --memory 256m \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$A/root:/in/root:ro" -v "$A/scripts:/in/scripts:ro" -v "$A/out:/out" \
    "$OWRT_APK_BUILD_IMAGE" sh -c '
        set -e
        cp -a /in/root /tmp/root
        chown -R 0:0 /tmp/root
        apk mkpkg "$@" --files /tmp/root --output /out/pkg.apk
        chown "$HOST_UID:$HOST_GID" /out/pkg.apk' sh \
    --info "name:$PKG" \
    --info "version:$version" \
    --info "arch:noarch" \
    --info "description:$SYNOPSIS" \
    --info "license:AGPL-3.0-only" \
    --info "origin:$PKG" \
    --info "url:$HOMEPAGE" \
    --info "maintainer:$MAINTAINER" \
    --info "depends:$apk_depends" \
    --script post-install:/in/scripts/post-install \
    --script post-upgrade:/in/scripts/post-upgrade \
    --script post-deinstall:/in/scripts/post-deinstall \
    || die "apk mkpkg failed"
[[ -s "$A/out/pkg.apk" ]] || die "apk mkpkg wrote no package"

apk="$dist/${PKG}_${version}_all.apk"
cp "$A/out/pkg.apk" "$apk"
chmod 0644 "$apk"
hash=$(sha256sum "$apk" | awk '{print $1}')
echo "$hash  $(basename "$apk")" > "$apk.sha256"
echo "build-luci: $apk ($(du -h "$apk" | cut -f1))"
