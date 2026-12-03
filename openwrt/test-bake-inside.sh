#!/bin/sh
# openwrt/test-bake-inside.sh - checks the ctrl-exec-agent package baked into a
# firmware image (T-136). Runs INSIDE the container that openwrt/test-bake.sh
# starts: $1 is the package, $2 its format: ipk (opkg, 24.10) or apk (apk-tools
# 3, 25.12+), $3 (optional) the luci-app-ctrl-exec package (T-140), baked into
# the same root.
#
# The ImageBuilder installs a package into a root directory on the build host
# with IPKG_INSTROOT set to it. This does the same into a copy of the image's
# root (R), checks that the install set nothing up (postinst-pkg does nothing
# under IPKG_INSTROOT), then simulates the first boot the way /etc/init.d/boot
# does - chroot into R, run every /etc/uci-defaults script, delete each that
# exits 0 - and checks the result against the files, modes and owners of a
# normal install (the list is the one in openwrt/test-ipk-inside.sh).
# Both resolve the dependencies from the release's feeds (network), as
# test-ipk.sh and test-apk.sh do. POSIX sh (busybox ash).
set -u

PKG=$1
FMT=$2
LUCI=${3:-}
R=/tmp/bake

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "ok   - $*"; }
nok() { FAIL=$((FAIL + 1)); echo "FAIL - $*"; }
check() { # check <description> <command...>
    d=$1; shift
    if "$@" >/dev/null 2>&1; then ok "$d"; else nok "$d"; fi
}
# In R: run a command chrooted.
inr() { chroot "$R" "$@"; }
# mode and owner:group of a path in R (lstat), from ls -ldn: busybox has no
# stat, its ls cuts names at 8 characters and the image has no perl until the
# dependencies are installed, so the ids are named here (0 root, 9443 the
# service user and group, as passwd and group in R say).
mog() {
    chroot "$R" ls -ldn "$1" 2>/dev/null | awk 'function nm(i) { return i == 0 ? "root" : i == 9443 ? "ctrl-exec-agent" : i }
    {
        m = substr($1, 2, 9); o = 0
        for (i = 0; i < 3; i++) {
            v = 0
            if (substr(m, i * 3 + 1, 1) == "r") v += 4
            if (substr(m, i * 3 + 2, 1) == "w") v += 2
            if (substr(m, i * 3 + 3, 1) != "-") v += 1
            o = o * 10 + v
        }
        printf "%d %s:%s\n", o, nm($3), nm($4) }'
}
expect_mog() { # expect_mog <path in R> <mode owner:group>
    got=$(mog "$1")
    if [ "$got" = "$2" ]; then ok "$1 is $2"; else nok "$1 is '$got', want '$2'"; fi
}
# The state the setup makes, as one comparable text: type, mode, owner, group
# and name (link target for a link) of every entry, then every file's md5.
# Times are left out: the setup copies the demonstrator again at each run.
manifest() {
    chroot "$R" sh -c '
        cd /
        for p in etc/ctrl-exec-agent etc/ctrl-exec-upgrade opt/ctrl-exec-scripts var/lib/ctrl-exec-agent; do
            [ -e "$p" ] || [ -L "$p" ] || { echo "missing $p"; continue; }
            find "$p" -exec ls -ldn {} \;
        done | awk "{print \$1, \$3, \$4, \$9, \$10, \$11}" | sort
        find etc/ctrl-exec-agent opt/ctrl-exec-scripts -type f -exec md5sum {} \; | sort
    '
}
# /etc/init.d/boot's uci_apply_defaults, taken from the image itself.
first_boot() {
    sed -n '/^uci_apply_defaults() {/,/^}/p' "$R/etc/init.d/boot" > "$R/tmp/uci_apply_defaults.sh"
    printf '%s\n' 'uci_apply_defaults' >> "$R/tmp/uci_apply_defaults.sh"
    mkdir -p "$R/tmp/.uci"
    inr /bin/sh /tmp/uci_apply_defaults.sh
}
# What the init script says when it declines to start. A stub logger records
# it: there is no syslog here.
init_start_says() {
    mkdir -p "$R/stub"
    printf '%s\n' '#!/bin/sh' 'echo "$*" >> /tmp/logger.out' > "$R/stub/logger"
    chmod 755 "$R/stub/logger"
    rm -f "$R/tmp/logger.out"
    inr env PATH=/stub:/usr/sbin:/usr/bin:/sbin:/bin /etc/init.d/ctrl-exec-agent start > /dev/null 2>&1
    cat "$R/tmp/logger.out" 2>/dev/null
}

echo "== image root: a copy of the image's own root, as the ImageBuilder's target directory"
mkdir -p "$R"
for d in bin etc lib lib64 sbin usr www overlay rom; do
    [ -e "/$d" ] && cp -a "/$d" "$R/"
done
mkdir -p "$R/dev" "$R/proc" "$R/sys" "$R/tmp" "$R/var/lock" "$R/var/run" "$R/root" "$R/mnt"
[ -e "$R/run" ] || ln -s /var/run "$R/run"
check "the image root has no ctrl-exec-agent yet" [ ! -e "$R/usr/bin/ctrl-exec-agent" ]

echo "== bake: install $PKG ($FMT) into the image root with IPKG_INSTROOT=$R"
export IPKG_INSTROOT="$R"
case "$FMT" in
    ipk)
        mkdir -p "$R/usr/lib/opkg/info" "$R/var/lock"
        [ -e "$R/usr/lib/opkg/status" ] || : > "$R/usr/lib/opkg/status"
        opkg -o "$R" update > /tmp/bake-update.log 2>&1 || { cat /tmp/bake-update.log; nok "opkg update"; }
        opkg -o "$R" --force-postinstall install "$PKG" > /tmp/bake.log 2>&1
        rc=$?
        ;;
    apk)
        # Scripts run on the host with IPKG_INSTROOT set, not chrooted: the
        # ImageBuilder runs them that way. The root's own database and feeds
        # are the image's.
        apk --root "$R" update > /tmp/bake-update.log 2>&1 || { cat /tmp/bake-update.log; nok "apk update"; }
        apk --root "$R" add --allow-untrusted --preserve-env --force-no-chroot "$PKG" > /tmp/bake.log 2>&1
        rc=$?
        ;;
    *) echo "unknown package format: $FMT" >&2; exit 2 ;;
esac
unset IPKG_INSTROOT
tail -n 15 /tmp/bake.log
check "the $FMT install into the image root" [ "$rc" -eq 0 ]

if [ -n "$LUCI" ]; then
echo "== bake: luci-app-ctrl-exec ($FMT) into the same image root (T-140)"
# The post-install script must do nothing to the build host: a LuCI cache file
# there is still there afterwards.
mkdir -p /tmp/luci-modulecache
echo stale > /tmp/luci-indexcache.json
echo stale > /tmp/luci-modulecache/stale
export IPKG_INSTROOT="$R"
case "$FMT" in
    ipk) opkg -o "$R" --force-postinstall install "$LUCI" > /tmp/bake-luci.log 2>&1; rc=$? ;;
    apk) apk --root "$R" add --allow-untrusted --preserve-env --force-no-chroot "$LUCI" > /tmp/bake-luci.log 2>&1; rc=$? ;;
esac
unset IPKG_INSTROOT
tail -n 8 /tmp/bake-luci.log
check "the $FMT install of luci-app-ctrl-exec into the image root" [ "$rc" -eq 0 ]
check "the backend is in the image, executable" [ -x "$R/usr/libexec/rpcd/luci.ctrl-exec" ]
check "the ACL is in the image and is valid JSON" sh -c 'jshn -r "$(cat "$1/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json")"' sh "$R"
check "the menu is in the image and is valid JSON" sh -c 'jshn -r "$(cat "$1/usr/share/luci/menu.d/luci-app-ctrl-exec.json")"' sh "$R"
check "the view is in the image" [ -f "$R/www/luci-static/resources/view/ctrl-exec/status.js" ]
check "the post-install did nothing to the build host's LuCI index cache" [ -e /tmp/luci-indexcache.json ]
check "... nor to its module cache" [ -e /tmp/luci-modulecache/stale ]
fi

echo "== after the bake, before first boot: the files are there, the setup has not run"
check "the agent is installed in the image" [ -x "$R/usr/bin/ctrl-exec-agent" ]
check "the setup routine is installed" [ -x "$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup" ]
check "the first-boot script is installed" [ -x "$R/etc/uci-defaults/98-ctrl-exec-agent-setup" ]
check "the firewall script is left for first boot" [ -x "$R/etc/uci-defaults/99-ctrl-exec-agent" ]
check "the service user is in the image" grep -q '^ctrl-exec-agent:x:9443:9443:' "$R/etc/passwd"
check "the service group is in the image" grep -q '^ctrl-exec-agent:x:9443:' "$R/etc/group"
check "the agent init is enabled in the image" [ -L "$R/etc/rc.d/S95ctrl-exec-agent" ]
check "no agent.conf yet"       [ ! -e "$R/etc/ctrl-exec-agent/agent.conf" ]
check "no scripts.conf yet"     [ ! -e "$R/etc/ctrl-exec-agent/scripts.conf" ]
check "no state directory yet"  [ ! -e "$R/etc/ctrl-exec-agent/state" ]
check "no state link yet"       [ ! -e "$R/var/lib/ctrl-exec-agent" ] && [ ! -L "$R/var/lib/ctrl-exec-agent" ]
check "no profiles.d or scripts.d yet" [ ! -e "$R/etc/ctrl-exec-agent/profiles.d" ] && [ ! -e "$R/etc/ctrl-exec-agent/scripts.d" ]
check "no scripts directory yet" [ ! -e "$R/opt/ctrl-exec-scripts" ]
check "no upgrade tree yet"     [ ! -e "$R/etc/ctrl-exec-upgrade" ]
# Without the setup routine (as a tarball install), the init script changes nothing (T-139).
mv "$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup" "$R/tmp/agent-setup.t139"
says=$(init_start_says)
mv "$R/tmp/agent-setup.t139" "$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup"
echo "init says: $says"
check "an unset-up image without the setup routine: the init script says Config not found" sh -c 'echo "$1" | grep -q "Config not found"' sh "$says"
check "and makes no state directory" [ ! -e "$R/etc/ctrl-exec-agent/state" ]

echo "== first boot: every /etc/uci-defaults script, as /etc/init.d/boot runs them"
first_boot > /tmp/firstboot.log 2>&1
echo "first boot exit $?"
cat /tmp/firstboot.log
check "the first-boot script was deleted (it exited 0)" [ ! -e "$R/etc/uci-defaults/98-ctrl-exec-agent-setup" ]

echo "== files and modes: those of a normal install (openwrt/test-ipk-inside.sh)"
expect_mog /etc/ctrl-exec-agent                "750 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/agent.conf     "640 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/scripts.conf   "640 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/profiles.d    "750 root:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/scripts.d     "750 root:ctrl-exec-agent"
check "profiles.d and scripts.d are empty (T-137)" sh -c '[ -z "$(ls -A "$1/etc/ctrl-exec-agent/profiles.d")" ] && [ -z "$(ls -A "$1/etc/ctrl-exec-agent/scripts.d")" ]' sh "$R"
expect_mog /etc/ctrl-exec-agent/state/runs     "750 ctrl-exec-agent:ctrl-exec-agent"
expect_mog /opt/ctrl-exec-scripts              "755 root:root"
expect_mog /opt/ctrl-exec-scripts/ctrl-exec-demonstrator.sh "755 root:root"
expect_mog /etc/ctrl-exec-upgrade              "700 root:root"
expect_mog /etc/ctrl-exec-upgrade/incoming     "700 root:root"
expect_mog /etc/ctrl-exec-upgrade/kept         "700 root:root"
expect_mog /etc/ctrl-exec-upgrade/runs         "700 root:root"
check "agent.conf is the example" cmp "$R/etc/ctrl-exec-agent/agent.conf" "$R/usr/share/ctrl-exec/examples/agent.conf.example"
check "scripts.conf is the example" cmp "$R/etc/ctrl-exec-agent/scripts.conf" "$R/usr/share/ctrl-exec/examples/scripts.conf.example"
check "/var/lib/ctrl-exec-agent links to /etc/ctrl-exec-agent/state" \
    [ "$(readlink "$R/var/lib/ctrl-exec-agent")" = /etc/ctrl-exec-agent/state ]
check "sysupgrade keeps the config, state and scripts" grep -qx /etc/ctrl-exec-agent/ "$R/lib/upgrade/keep.d/ctrl-exec-agent"
says=$(init_start_says)
echo "init says: $says"
check "the init script finds the config now (no Config not found)" sh -c '! echo "$1" | grep -q "Config not found"' sh "$says"
check "and stops at the pairing gate, as on a normal install" sh -c 'echo "$1" | grep -q "Not paired"' sh "$says"
check "the firewall script ran at first boot and was deleted" [ ! -e "$R/etc/uci-defaults/99-ctrl-exec-agent" ]

echo "== a second run of the setup changes nothing"
manifest > /tmp/manifest.1
grep -c . /tmp/manifest.1
echo "# t136 operator edit" >> "$R/etc/ctrl-exec-agent/agent.conf"
echo "# t136 operator edit" >> "$R/etc/ctrl-exec-agent/scripts.conf"
echo "pairing" > "$R/etc/ctrl-exec-agent/state/ctrl-exec-dispatchers"
chmod 700 "$R/opt/ctrl-exec-scripts"
chmod 700 "$R/etc/ctrl-exec-agent/scripts.d"
manifest > /tmp/manifest.2
inr sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup > /tmp/again.log 2>&1
echo "second run exit $?"
manifest > /tmp/manifest.3
check "an existing agent.conf and scripts.conf keep the operator's edit" \
    sh -c '[ "$(tail -n 1 "$1/etc/ctrl-exec-agent/agent.conf")" = "# t136 operator edit" ] && [ "$(tail -n 1 "$1/etc/ctrl-exec-agent/scripts.conf")" = "# t136 operator edit" ]' sh "$R"
check "the second run changes no file, mode, owner or link" cmp /tmp/manifest.2 /tmp/manifest.3
check "an existing scripts directory keeps its mode (700)" [ "$(mog /opt/ctrl-exec-scripts)" = "700 root:root" ]
check "an existing scripts.d keeps its mode (700): an existing directory is left alone" [ "$(mog /etc/ctrl-exec-agent/scripts.d)" = "700 root:ctrl-exec-agent" ]
check "the second run prints nothing (no note without a seed)" [ ! -s /tmp/again.log ]
check "the state written meanwhile is kept" grep -qx pairing "$R/etc/ctrl-exec-agent/state/ctrl-exec-dispatchers"
PKG_UPGRADE=1 inr sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup > /tmp/upg.log 2>&1
manifest > /tmp/manifest.4
check "an upgrade run changes nothing either" cmp /tmp/manifest.2 /tmp/manifest.4

echo "== reboot: the image's /var is RAM; the init script makes the state link again"
rm -f "$R/var/lib/ctrl-exec-agent"
init_start_says > /dev/null
check "state link made again by the init script" [ "$(readlink "$R/var/lib/ctrl-exec-agent")" = /etc/ctrl-exec-agent/state ]
check "the pairing state survived (it is on flash)" inr grep -qx pairing /var/lib/ctrl-exec-agent/ctrl-exec-dispatchers

echo "== an image without the state directory: the init script makes it (T-139)"
mv "$R/etc/ctrl-exec-agent/state" "$R/tmp/state.t139"
rm -f "$R/var/lib/ctrl-exec-agent"
says=$(init_start_says)
echo "init says: $says"
check "the state directory is made at start" [ -d "$R/etc/ctrl-exec-agent/state" ]
expect_mog /etc/ctrl-exec-agent/state "750 ctrl-exec-agent:ctrl-exec-agent"
expect_mog /etc/ctrl-exec-agent/state/runs "750 ctrl-exec-agent:ctrl-exec-agent"
check "the /var/lib link is made" [ "$(readlink "$R/var/lib/ctrl-exec-agent")" = /etc/ctrl-exec-agent/state ]
check "the init script logs that the state directory was missing and made" sh -c 'echo "$1" | grep -q "State directory /etc/ctrl-exec-agent/state was missing and was made"' sh "$says"
check "and stops at the pairing gate (no certificates)" sh -c 'echo "$1" | grep -q "Not paired"' sh "$says"
inr /usr/bin/ctrl-exec-agent paired > /dev/null 2>&1
check "paired exits 1 with no certificates" [ $? -eq 1 ]
for f in agent.crt agent.key ca.crt; do : > "$R/etc/ctrl-exec-agent/$f"; done
inr /usr/bin/ctrl-exec-agent paired > /dev/null 2> /tmp/paired.err
check "paired exits 2 with certificates and no trusted-dispatcher map" [ $? -eq 2 ]
check "and says so on stderr" grep -q "no trusted dispatcher" /tmp/paired.err
says=$(init_start_says)
echo "init says: $says"
check "the init script names the state and does not start" sh -c 'echo "$1" | grep -q "paired certificates present but no trusted dispatcher (state lost?) - not starting; pair again with ctrl-exec-agent request-pairing --dispatcher <host>"' sh "$says"
check "and does not say Not paired" sh -c '! echo "$1" | grep -q "Not paired"' sh "$says"
echo "3ea t139" > "$R/etc/ctrl-exec-agent/state/ctrl-exec-dispatchers"
inr /usr/bin/ctrl-exec-agent paired > /dev/null 2>&1
check "paired exits 0 once a dispatcher is trusted (map on flash, via the link)" [ $? -eq 0 ]
rm -f "$R/etc/ctrl-exec-agent/agent.crt" "$R/etc/ctrl-exec-agent/agent.key" "$R/etc/ctrl-exec-agent/ca.crt"
rm -rf "$R/etc/ctrl-exec-agent/state" "$R/var/lib/ctrl-exec-agent"
mv "$R/tmp/state.t139" "$R/etc/ctrl-exec-agent/state"
ln -s /etc/ctrl-exec-agent/state "$R/var/lib/ctrl-exec-agent"

echo "== an incomplete setup fails, and first boot keeps its script for the next boot"
mv "$R/usr/share/ctrl-exec/examples/agent.conf.example" "$R/tmp/agent.conf.example.t136"
mv "$R/etc/ctrl-exec-agent/agent.conf" "$R/tmp/agent.conf.t136"
inr sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup > /tmp/incomplete.log 2>&1
rc=$?
check "the routine exits non-zero when agent.conf cannot be made" [ "$rc" != 0 ]
check "and names what is missing" grep -q "missing: /etc/ctrl-exec-agent/agent.conf" /tmp/incomplete.log
printf '%s\n' 'sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup' > "$R/etc/uci-defaults/98-ctrl-exec-agent-setup"
first_boot > /dev/null 2>&1
check "first boot keeps 98-ctrl-exec-agent-setup when the setup failed" [ -e "$R/etc/uci-defaults/98-ctrl-exec-agent-setup" ]
mv "$R/tmp/agent.conf.example.t136" "$R/usr/share/ctrl-exec/examples/agent.conf.example"
first_boot > /dev/null 2>&1
check "the next boot completes it and deletes the script" [ ! -e "$R/etc/uci-defaults/98-ctrl-exec-agent-setup" ]
check "agent.conf is there again (seeded from the example)" [ -f "$R/etc/ctrl-exec-agent/agent.conf" ]
rm -f "$R/tmp/agent.conf.t136"

echo "== the setup run against an image root does nothing"
rm -rf "$R/opt/ctrl-exec-scripts" "$R/etc/ctrl-exec-upgrade"
IPKG_INSTROOT="$R" sh "$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup" > /dev/null 2>&1
check "with IPKG_INSTROOT set the routine makes nothing" [ ! -e /opt/ctrl-exec-scripts ] && [ ! -e "$R/opt/ctrl-exec-scripts" ]

echo "== $PASS passed, $FAIL failed"
