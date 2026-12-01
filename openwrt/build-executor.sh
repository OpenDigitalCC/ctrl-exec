#!/bin/sh
# openwrt/build-executor.sh - build the privileged executor for the OpenWrt
# package (T-103). Runs INSIDE the builder container (OWRT_BUILD_IMAGE in
# openwrt/target.conf, Alpine); openwrt/build-ipk.sh starts it with the source
# tree read-only at $1 and the output directory at $2.
#
# The binary is static (static-pie, musl): it needs nothing on the router - no
# libcap package, no particular musl - and keeps ASLR. The repo Makefile builds
# it with its own CFLAGS (-O2 -Wall -Wextra); any compiler warning fails the
# build. The source is used as it is.
#
# POSIX sh: the Alpine image has no bash.
set -eu

src=$1
out=$2

apk add --no-cache --quiet gcc make musl-dev libcap-dev libcap-static

mkdir -p /build/src
cp "$src/Makefile" /build/Makefile
cp "$src/src/ctrl-exec-executor.c" /build/src/ctrl-exec-executor.c

if ! make -C /build CC=gcc LDLIBS='-static-pie -lcap' > /build/make.log 2>&1; then
    cat /build/make.log >&2
    echo "build-executor: the executor did not compile" >&2
    exit 1
fi
cat /build/make.log
if grep -q 'warning:' /build/make.log; then
    echo "build-executor: the executor build has compiler warnings" >&2
    exit 1
fi

bin=/build/src/ctrl-exec-executor
strip "$bin"

# Static means no program interpreter and no shared-library dependencies.
if readelf -lW "$bin" | grep -q 'INTERP'; then
    echo "build-executor: $bin asks for a dynamic loader (not static)" >&2
    exit 1
fi
if readelf -dW "$bin" | grep -q 'NEEDED'; then
    echo "build-executor: $bin needs shared libraries (not static)" >&2
    exit 1
fi

echo "build-executor: $(gcc --version | head -n 1)"
echo "build-executor: $(apk info -v 2>/dev/null | grep -E '^(musl|libcap-static)-[0-9]' | tr '\n' ' ')"
echo "build-executor: $(readelf -hW "$bin" | sed -n 's/^ *Type: *//p'), $(wc -c < "$bin") bytes"

cp "$bin" "$out/ctrl-exec-executor"
chmod 0755 "$out/ctrl-exec-executor"
# Hand the file to the user who started the build, so it can be removed
# without root on the host.
chown "${HOST_UID:-0}:${HOST_GID:-0}" "$out/ctrl-exec-executor"
