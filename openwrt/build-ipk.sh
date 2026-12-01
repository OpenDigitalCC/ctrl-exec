#!/bin/bash
# openwrt/build-ipk.sh - build the ctrl-exec-agent OpenWrt package (.ipk) for
# the variant in openwrt/target.conf (T-103). make-release.sh runs it beside
# the .deb build; it can also be run on its own from any directory.
#
# Usage: openwrt/build-ipk.sh <version> <dist-dir>
#
# Writes <dist-dir>/ctrl-exec-agent_<version>_<arch>.ipk and its .sha256 (which
# names the bare file, like the tarball's). The executor is compiled from
# src/ctrl-exec-executor.c in the builder container (openwrt/build-executor.sh:
# static, musl); everything else is staged from the source tree here.
#
# Exit status: 0 built; 3 the build tooling is not here (no docker, no daemon,
# or the builder image is not pulled - nothing is pulled from here); anything
# else, the build failed.
#
# The package, as installed on the router:
#   /usr/bin/ctrl-exec-agent, /usr/bin/cea    the agent (version stamped)
#   /usr/sbin/ctrl-exec-executor               the privileged executor (static)
#   /usr/lib/ctrl-exec/                        the Exec:: library, VERSION and
#                                              the JSON shim (JSON -> JSON::PP)
#   /usr/share/ctrl-exec/examples/             example configs (postinst seeds
#                                              /etc/ctrl-exec-agent from them)
#   /usr/share/ctrl-exec/sbom-*.json           CycloneDX SBOMs, as in the .debs
#   /etc/init.d/ctrl-exec-{agent,executor}     procd init scripts
#   /etc/uci-defaults/99-ctrl-exec-agent       the firewall rule for TCP 7443
#   /lib/upgrade/keep.d/ctrl-exec-agent        what sysupgrade keeps
# The maintainer scripts are openwrt/postinst, postinst-pkg and prerm.

set -euo pipefail

HERE=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(dirname "$HERE")
# shellcheck source=openwrt/target.conf
source "$HERE/target.conf"

PKG=ctrl-exec-agent
MAINTAINER="OpenDigital CC <sjm@opendigital.cc>"
HOMEPAGE="https://github.com/OpenDigitalCC/ctrl-exec"
# The packages the agent's code loads, verified against the 24.10.4 x86_64
# feeds (opkg info). Each is the package that holds a module the agent or one
# of the Exec:: modules it reaches uses; opkg pulls their own dependencies.
# perlbase-storable is there because Encode loads Storable and perlbase-encode
# does not declare it. openssl-util is the openssl command (pairing,
# certificate checks). No libcap: the executor is static. No bash: nothing
# installed needs it except the demonstrator script, which is off by default.
DEPENDS="perl, perlbase-cwd, perlbase-encode, perlbase-errno, perlbase-essential,\
 perlbase-fcntl, perlbase-file, perlbase-findbin, perlbase-getopt, perlbase-io,\
 perlbase-json-pp, perlbase-math, perlbase-posix, perlbase-socket, perlbase-storable,\
 perlbase-sys, perlbase-time, perl-io-socket-ssl, perl-net-ssleay, openssl-util"
# The service user and group, created by default_postinst; the ids are the
# ones install.sh uses on OpenWrt, so a tarball install's files keep their owner.
REQUIRE_USER="ctrl-exec-agent=9443:ctrl-exec-agent=9443"

EX_NO_TOOLING=3

die()  { echo "build-ipk: $*" >&2; exit 1; }
skip() { echo "build-ipk: $*" >&2; exit "$EX_NO_TOOLING"; }

[[ $# -eq 2 ]] || die "usage: openwrt/build-ipk.sh <version> <dist-dir>"
version=$1
dist=$2
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must be n.n.n, got: $version"

command -v docker >/dev/null 2>&1 \
    || skip "docker not found - cannot build the executor for OpenWrt"
docker info >/dev/null 2>&1 \
    || skip "the docker daemon is not reachable - cannot build the executor for OpenWrt"
docker image inspect "$OWRT_BUILD_IMAGE" >/dev/null 2>&1 \
    || skip "builder image $OWRT_BUILD_IMAGE is not present; pull it first: docker pull $OWRT_BUILD_IMAGE"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/exe" "$W/data" "$W/control" "$dist"

# --- the executor ---------------------------------------------------------
echo "build-ipk: building the executor in $OWRT_BUILD_IMAGE ($OWRT_BUILD_PLATFORM)"
docker run --rm --pull never --platform "$OWRT_BUILD_PLATFORM" \
    --cpus 2 --memory 2g \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$REPO:/src:ro" -v "$W/exe:/out" \
    "$OWRT_BUILD_IMAGE" sh /src/openwrt/build-executor.sh /src /out \
    || die "the executor build failed"
[[ -s "$W/exe/ctrl-exec-executor" ]] || die "the executor build produced no binary"

# --- the files ------------------------------------------------------------
R="$W/data"
mkdir -p "$R/usr/bin" "$R/usr/sbin" "$R/usr/lib/ctrl-exec" \
         "$R/usr/share/ctrl-exec/examples" "$R/etc/init.d" "$R/etc/uci-defaults" \
         "$R/lib/upgrade/keep.d"

# The agent, with the release version and the library path stamped in (what
# install.sh and debian/rules do at install / build time).
# shellcheck disable=SC2016  # $Bin is the literal Perl text being replaced
sed -e "s|'UNINSTALLED'|'$version'|" \
    -e 's|use lib "$Bin/../lib";|use lib "/usr/lib/ctrl-exec";|' \
    "$REPO/bin/ctrl-exec-agent" > "$R/usr/bin/ctrl-exec-agent"
grep -q "^our \$VERSION = '$version';" "$R/usr/bin/ctrl-exec-agent" \
    || die "could not stamp the version into bin/ctrl-exec-agent"
grep -q '^use lib "/usr/lib/ctrl-exec";' "$R/usr/bin/ctrl-exec-agent" \
    || die "could not point bin/ctrl-exec-agent at /usr/lib/ctrl-exec"
ln -s ctrl-exec-agent "$R/usr/bin/cea"

cp "$W/exe/ctrl-exec-executor" "$R/usr/sbin/ctrl-exec-executor"

cp -R "$REPO/lib/." "$R/usr/lib/ctrl-exec/"
printf '%s\n' "$version" > "$R/usr/lib/ctrl-exec/VERSION"
cp "$HERE/JSON.pm" "$R/usr/lib/ctrl-exec/JSON.pm"

for f in agent.conf.example scripts.conf.example auth-hook-args.example \
         ctrl-exec-demonstrator.sh; do
    cp "$REPO/etc/$f" "$R/usr/share/ctrl-exec/examples/$f"
done
for scope in agent common; do
    python3 "$REPO/tools/generate-sbom.py" --scope "$scope" --version "$version" \
        --bin-dir "$REPO/bin" --lib-dir "$REPO/lib" \
        --out "$R/usr/share/ctrl-exec/sbom-$scope.json"
done

for svc in ctrl-exec-agent ctrl-exec-executor; do
    sh "$REPO/etc/systemd/render-unit" /usr/bin /usr/sbin \
        "$REPO/etc/$svc.init" "$R/etc/init.d/$svc"
done
cp "$HERE/firewall.uci-defaults" "$R/etc/uci-defaults/99-ctrl-exec-agent"
cp "$HERE/keep.d" "$R/lib/upgrade/keep.d/$PKG"

# Modes: directories and executables 0755, everything else 0644.
find "$R" -type d -exec chmod 0755 {} +
find "$R" -type f -exec chmod 0644 {} +
chmod 0755 "$R/usr/bin/ctrl-exec-agent" "$R/usr/sbin/ctrl-exec-executor" \
    "$R/etc/init.d/ctrl-exec-agent" "$R/etc/init.d/ctrl-exec-executor" \
    "$R/etc/uci-defaults/99-ctrl-exec-agent" \
    "$R/usr/share/ctrl-exec/examples/auth-hook-args.example" \
    "$R/usr/share/ctrl-exec/examples/ctrl-exec-demonstrator.sh"

# --- the package ----------------------------------------------------------
isize=$(du -sb "$R" | cut -f1)
{
    printf 'Package: %s\n'        "$PKG"
    printf 'Version: %s\n'        "$version"
    printf 'Depends: %s\n'        "$DEPENDS"
    printf 'Source: %s\n'         "$HOMEPAGE"
    printf 'SourceName: %s\n'     "$PKG"
    printf 'License: AGPL-3.0-only\n'
    printf 'Section: admin\n'
    printf 'Require-User: %s\n'   "$REQUIRE_USER"
    printf 'Architecture: %s\n'   "$OWRT_ARCH"
    printf 'Installed-Size: %s\n' "$isize"
    printf 'Maintainer: %s\n'     "$MAINTAINER"
    printf 'Description: %s\n'    "ctrl-exec agent with the privileged executor (OpenWrt $OWRT_RELEASE)"
    printf ' %s\n' \
        "ctrl-exec runs scripts on remote agent hosts over HTTPS with mutual" \
        "certificate authentication; agents run only an explicit allowlist." \
        "This package is the agent and its executor, which applies per-script" \
        "security profiles. Pair it with a dispatcher after installing."
} > "$W/control/control"
for f in postinst postinst-pkg prerm; do
    cp "$HERE/$f" "$W/control/$f"
    chmod 0755 "$W/control/$f"
done
chmod 0644 "$W/control/control"

# A gzip tar owned by root, as OpenWrt's ipkg-build writes them (no root or
# fakeroot needed); the same layout as the plugins' .ipk.
owrt_tar() {
    local out="$1" dir="$2"
    shift 2
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
        -cf - -C "$dir" "$@" | gzip -9n > "$out"
}
owrt_tar "$W/control.tar.gz" "$W/control" ./control ./postinst ./postinst-pkg ./prerm
owrt_tar "$W/data.tar.gz" "$R" ./etc ./lib ./usr
echo "2.0" > "$W/debian-binary"
chmod 0644 "$W/debian-binary" "$W/control.tar.gz" "$W/data.tar.gz"

ipk="$dist/${PKG}_${version}_${OWRT_ARCH}.ipk"
owrt_tar "$ipk" "$W" ./debian-binary ./data.tar.gz ./control.tar.gz
hash=$(sha256sum "$ipk" | awk '{print $1}')
echo "$hash  $(basename "$ipk")" > "$ipk.sha256"
echo "build-ipk: $ipk ($(du -h "$ipk" | cut -f1))"
