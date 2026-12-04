#!/bin/bash
# make-release.sh - Create a versioned release tarball and CycloneDX SBOM,
# or repackage a ctrl-exec release under a licensed brand name.
#
# Usage:
#   ./make-release.sh [--auto] [--no-deb] [--no-openwrt] [--dry-run]
#       Build ctrl-exec-<version>.tar.gz from the current source tree.
#       Bumps VERSION, creates git tag, generates sbom.json. Also builds the
#       versioned .deb packages (ctrl-exec-common, ctrl-exec-agent, ctrl-exec)
#       from debian/ into dist/, keeping debian/changelog in step with the
#       release version, and the OpenWrt packages of the agent
#       (ctrl-exec-agent_<version>_<arch>.ipk for opkg and .apk for OpenWrt
#       25.12+, openwrt/build-ipk.sh). By default
#       it stops after building and prints the manual git steps; --auto then
#       commits the release, tags it, fast-forwards the release branch and
#       pushes the branch and tag. --no-deb skips the .deb build; it is also skipped
#       gracefully when debian/ or dpkg-buildpackage is absent. --no-openwrt
#       skips the .ipk and .apk; they are also skipped, with a warning, when
#       docker or a builder image (openwrt/target.conf) is absent. --dry-run builds
#       everything to verify it (allowing an uncommitted tree), then restores the
#       tree and removes the artifacts - no version bump, tag, commit, or push.
#
#   ./make-release.sh --brand <name> [--from ctrl-exec-<version>.tar.gz]
#       Repackage an existing ctrl-exec tarball as <name>-exec-<version>.tar.gz.
#       Does not touch git, does not bump VERSION, does not retag.
#       If --from is omitted, the most recent ctrl-exec-*.tar.gz is used.
#
# Brand substitution applies ctrl -> BRAND to all customer-facing identifiers:
# binary names, service unit names, config paths, syslog tags, package metadata.
# The Perl namespace (Exec::) and ENVEXEC_ variables are never substituted.

set -euo pipefail

# Outputs go to dist/. Release tarballs are gitignored and committed via
# git add -f; the .deb packages are tracked normally (latest release only -
# stale-version debs are pruned on each build).

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
die()   { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# Write the .sha256 file for tarball $1. The file names the bare file name, not
# the dist/ path, so `sha256sum -c <file>.sha256` works in the folder the
# tarball was downloaded to.
write_checksum() {
    local tb="$1" hash
    hash=$(sha256sum "$tb" | awk '{print $1}')
    echo "$hash  $(basename "$tb")" > "$tb.sha256"
}

# Write a .sha256 beside each .deb of release $2 in $1=dist dir, as for the
# .ipk and .apk, and the list of them all, ctrl-exec_<version>_debs.sha256
# (sha256sum format, bare file names). The hashes are what
# ctrl-exec-self-upgrade --sha256 takes (T-131): the sha256 of each package
# file, as the release publishes them.
write_deb_checksums() {
    local dist="$1" version="$2" f list
    list="$dist/ctrl-exec_${version}_debs.sha256"
    : > "$list"
    for f in "$dist"/ctrl-exec*_"${version}"_*.deb; do
        [[ -e "$f" ]] || continue
        write_checksum "$f"
        cat "$f.sha256" >> "$list"
    done
    [[ -s "$list" ]] || { rm -f "$list"; return 0; }
    info "Wrote $(wc -l < "$list") .deb checksum(s) and $(basename "$list")"
}

# Build the versioned .deb packages from debian/ and place them alongside the
# release tarball in $1=dist dir, for release version $2. Keeps the Debian
# changelog version in step with the release. Skips gracefully (warn, no fail)
# when debian/ or dpkg-buildpackage is absent so the tarball release still
# succeeds on non-Debian hosts.
build_debs() {
    local dist="$1" version="$2"
    local parent
    parent=$(dirname "$PWD")

    if [[ ! -d debian ]]; then
        warn "No debian/ directory - skipping .deb build."
        return 0
    fi
    if ! command -v dpkg-buildpackage &>/dev/null; then
        warn "dpkg-buildpackage not found - skipping .deb build (tarball still produced)."
        return 0
    fi

    # Keep the Debian changelog version in step with the release version, so
    # the produced .debs are versioned to match. Only add an entry when it
    # differs (the first release at the current changelog version is a no-op).
    local cl_version
    # Maintainer for the changelog entry: debian/control is the one place it is
    # written (DEBEMAIL and DEBFULLNAME, if set, still win).
    ce_maint=$(sed -n "s/^Maintainer: *//p" debian/control | head -n1)
    [[ "$ce_maint" == *"<"*">"* ]] || { echo "debian/control has no Maintainer: Name <address> line" >&2; exit 1; }
    ce_maint_name=${ce_maint%% <*}
    ce_maint_email=${ce_maint##*<}
    ce_maint_email=${ce_maint_email%>}
    cl_version=$(dpkg-parsechangelog -l debian/changelog -S Version 2>/dev/null || echo "")
    if [[ "$cl_version" != "$version" ]]; then
        info "Adding debian/changelog entry for $version (was ${cl_version:-none})..."
        DEBEMAIL="${DEBEMAIL:-$ce_maint_email}" \
        DEBFULLNAME="${DEBFULLNAME:-$ce_maint_name}" \
        dch --changelog debian/changelog --newversion "$version" \
            --distribution unstable "Release $version" \
            || die "dch failed to set debian/changelog to $version"
    fi

    info "Building .deb packages (version $version)..."
    # The agent package compiles the C executor, so the build needs gcc +
    # libcap-dev (declared in Build-Depends). Enforce the build-deps (no -d) so a
    # missing toolchain fails early and clearly rather than mid-compile.
    dpkg-buildpackage -us -uc -b || die ".deb build failed."

    mkdir -p "$dist"
    local moved=0 f
    for f in "$parent"/ctrl-exec*_"${version}"_*.deb \
             "$parent"/ctrl-exec_"${version}"_*.buildinfo \
             "$parent"/ctrl-exec_"${version}"_*.changes; do
        [[ -e "$f" ]] || continue
        mv -f "$f" "$dist/"
        moved=$((moved + 1))
    done
    info "Placed $moved .deb artifact(s) in $dist/"
    write_deb_checksums "$dist" "$version"

    # Prune stale-version artefacts so dist/ carries only the current release
    # (the .deb is committed; keeping every past version would bloat the repo).
    # Mirrors the tarball cleanup further down. Untracks any that were committed.
    local removed=0 old
    if [[ "$DRY_RUN" -ne 1 ]]; then
        for old in "$dist"/ctrl-exec*.deb \
                   "$dist"/ctrl-exec*.deb.sha256 \
                   "$dist"/ctrl-exec_*_debs.sha256 \
                   "$dist"/ctrl-exec_*.buildinfo \
                   "$dist"/ctrl-exec_*.changes; do
            [[ -e "$old" ]] || continue
            case "$old" in
                *_"${version}"_*) continue ;;
            esac
            rm -f "$old"
            git rm --cached --quiet --ignore-unmatch "$old" 2>/dev/null || true
            removed=$((removed + 1))
        done
        [[ "$removed" -gt 0 ]] && info "Pruned $removed stale .deb artefact(s) from $dist/"
    fi

    # Remove build byproducts from the working tree.
    fakeroot debian/rules clean >/dev/null 2>&1 || true
}

# Guard for the OpenWrt package (T-103): read what is INSIDE the .ipk - the
# control file's Version against the release version, its Architecture
# against the file name, and the executor binary (an executable ELF file) in
# its data. Runs before anything is committed, tagged or pushed.
check_ipk() {
    local ipk="$1" want="$2" t got arch exe
    t=$(mktemp -d)
    _ipk_fail() {
        rm -rf "$t"
        die "Release check failed: $1 Nothing committed, tagged or pushed."
    }
    tar -xzf "$ipk" -C "$t" ./control.tar.gz ./data.tar.gz 2>/dev/null \
        && tar -xzf "$t/control.tar.gz" -C "$t" ./control 2>/dev/null \
        || _ipk_fail "$ipk is not a readable .ipk (no control.tar.gz/data.tar.gz or no control file)."
    got=$(sed -n 's/^Version: //p' "$t/control")
    arch=$(sed -n 's/^Architecture: //p' "$t/control")
    [[ "$got" == "$want" ]] \
        || _ipk_fail "$ipk has Version '${got:-<missing>}', expected '$want'."
    [[ "$(basename "$ipk")" == "ctrl-exec-agent_${want}_${arch}.ipk" ]] \
        || _ipk_fail "$ipk is named for another package, version or architecture than its control file says (ctrl-exec-agent $want $arch)."
    mkdir "$t/data"
    exe="$t/data/usr/sbin/ctrl-exec-executor"
    tar -xzf "$t/data.tar.gz" -C "$t/data" ./usr/sbin/ctrl-exec-executor 2>/dev/null \
        || _ipk_fail "$ipk lacks usr/sbin/ctrl-exec-executor (the prebuilt executor)."
    [[ -x "$exe" && "$(head -c 4 "$exe" | od -An -c | tr -d ' ')" == '177ELF' ]] \
        || _ipk_fail "$ipk has a usr/sbin/ctrl-exec-executor that is not an executable ELF binary."
    rm -rf "$t"
    info "Release check: $(basename "$ipk") is version $want ($arch) and contains the executor."
}

# Guard for the OpenWrt 25.12+ package (T-129), as check_ipk: an .apk is an
# apk-tools 3 (ADB) file, read by openwrt/read-apk.sh (apk adbdump and apk
# extract, in the builder image). Checks the name, the version against the
# release, the architecture against the file name, the executor (an
# executable ELF file), the four scripts, and the file list in
# /lib/apk/packages that OpenWrt's default_postinst reads to enable and start
# the init scripts - without it the package installs but its services never
# start.
check_apk() {
    local apk="$1" want="$2" t name got arch exe s list
    t=$(mktemp -d)
    _apk_fail() {
        rm -rf "$t"
        die "Release check failed: $1 Nothing committed, tagged or pushed."
    }
    bash openwrt/read-apk.sh "$apk" "$t" >/dev/null 2>&1 && [[ -s "$t/adbdump.txt" ]] \
        || _apk_fail "$apk is not a readable .apk (openwrt/read-apk.sh could not read it)."
    # The info block's own fields are indented two spaces (file entries more).
    name=$(sed -n 's/^  name: //p' "$t/adbdump.txt" | head -n 1)
    got=$(sed -n 's/^  version: //p' "$t/adbdump.txt" | head -n 1)
    arch=$(sed -n 's/^  arch: //p' "$t/adbdump.txt" | head -n 1)
    [[ "$name" == ctrl-exec-agent ]] \
        || _apk_fail "$apk has name '${name:-<missing>}', expected 'ctrl-exec-agent'."
    [[ "$got" == "$want" ]] \
        || _apk_fail "$apk has version '${got:-<missing>}', expected '$want'."
    [[ "$(basename "$apk")" == "ctrl-exec-agent_${want}_${arch}.apk" ]] \
        || _apk_fail "$apk is named for another version or architecture than its metadata says (ctrl-exec-agent $want $arch)."
    exe="$t/data/usr/sbin/ctrl-exec-executor"
    [[ -e "$exe" ]] \
        || _apk_fail "$apk lacks usr/sbin/ctrl-exec-executor (the prebuilt executor)."
    [[ -x "$exe" && "$(head -c 4 "$exe" | od -An -c | tr -d ' ')" == '177ELF' ]] \
        || _apk_fail "$apk has a usr/sbin/ctrl-exec-executor that is not an executable ELF binary."
    for s in post-install post-upgrade pre-deinstall pre-upgrade; do
        grep -q "^  $s:" "$t/adbdump.txt" \
            || _apk_fail "$apk has no $s script."
    done
    list="$t/data/lib/apk/packages/ctrl-exec-agent.list"
    grep -qx /etc/init.d/ctrl-exec-agent "$list" 2>/dev/null \
        && grep -qx /etc/init.d/ctrl-exec-executor "$list" \
        || _apk_fail "$apk has no lib/apk/packages/ctrl-exec-agent.list naming its init scripts (OpenWrt would not enable or start them)."
    rm -rf "$t"
    info "Release check: $(basename "$apk") is version $want ($arch), contains the executor, its scripts and its file list."
}

# Guards for luci-app-ctrl-exec (T-140), as check_ipk and check_apk for the
# agent: the name, the version against the release, the architecture (all in
# the .ipk, noarch in the .apk) against the file name, the dependency on the
# agent package and luci-base, the files the page needs (the backend,
# executable; the ACL; the menu; the view), a read-only ACL, and the
# post-install script that reloads rpcd.
_luci_files_ok() {
    local d="$1" what="$2" f
    for f in usr/libexec/rpcd/luci.ctrl-exec usr/share/rpcd/acl.d/luci-app-ctrl-exec.json \
             usr/share/luci/menu.d/luci-app-ctrl-exec.json \
             www/luci-static/resources/view/ctrl-exec/status.js; do
        [[ -f "$d/$f" ]] || { echo "$what lacks $f."; return 1; }
    done
    [[ -x "$d/usr/libexec/rpcd/luci.ctrl-exec" ]] || { echo "$what has a usr/libexec/rpcd/luci.ctrl-exec that is not executable."; return 1; }
    grep -q '"luci.ctrl-exec"' "$d/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json" \
        || { echo "$what has an ACL that does not name luci.ctrl-exec."; return 1; }
    if grep -q '"write"' "$d/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json"; then
        echo "$what has an ACL with a write section (phase 1 is read-only)."; return 1
    fi
    return 0
}

check_luci_ipk() {
    local ipk="$1" want="$2" t name got arch dep msg
    t=$(mktemp -d)
    _lipk_fail() {
        rm -rf "$t"
        die "Release check failed: $1 Nothing committed, tagged or pushed."
    }
    tar -xzf "$ipk" -C "$t" ./control.tar.gz ./data.tar.gz 2>/dev/null \
        && tar -xzf "$t/control.tar.gz" -C "$t" ./control ./postinst 2>/dev/null \
        || _lipk_fail "$ipk is not a readable .ipk (no control.tar.gz/data.tar.gz, control or postinst)."
    name=$(sed -n 's/^Package: //p' "$t/control")
    got=$(sed -n 's/^Version: //p' "$t/control")
    arch=$(sed -n 's/^Architecture: //p' "$t/control")
    dep=$(sed -n 's/^Depends: //p' "$t/control")
    [[ "$name" == luci-app-ctrl-exec ]] \
        || _lipk_fail "$ipk has Package '${name:-<missing>}', expected 'luci-app-ctrl-exec'."
    [[ "$got" == "$want" ]] \
        || _lipk_fail "$ipk has Version '${got:-<missing>}', expected '$want'."
    [[ "$arch" == all ]] \
        || _lipk_fail "$ipk has Architecture '${arch:-<missing>}', expected 'all'."
    [[ "$(basename "$ipk")" == "luci-app-ctrl-exec_${want}_all.ipk" ]] \
        || _lipk_fail "$ipk is named for another version or architecture than its control file says (luci-app-ctrl-exec $want all)."
    [[ ", $dep," == *", ctrl-exec-agent,"* && ", $dep," == *", luci-base,"* ]] \
        || _lipk_fail "$ipk's Depends is '$dep', expected ctrl-exec-agent and luci-base."
    mkdir "$t/data"
    tar -xzf "$t/data.tar.gz" -C "$t/data" 2>/dev/null \
        || _lipk_fail "$ipk has an unreadable data.tar.gz."
    msg=$(_luci_files_ok "$t/data" "$ipk") || _lipk_fail "$msg"
    grep -q '/etc/init.d/rpcd reload' "$t/postinst" \
        || _lipk_fail "$ipk's postinst does not reload rpcd (the new ACL and plugin would not be seen)."
    rm -rf "$t"
    info "Release check: $(basename "$ipk") is version $want (all), depends on the agent and luci-base, and has the backend, ACL, menu and view."
}

check_luci_apk() {
    local apk="$1" want="$2" t name got arch s msg
    t=$(mktemp -d)
    _lapk_fail() {
        rm -rf "$t"
        die "Release check failed: $1 Nothing committed, tagged or pushed."
    }
    bash openwrt/read-apk.sh "$apk" "$t" >/dev/null 2>&1 && [[ -s "$t/adbdump.txt" ]] \
        || _lapk_fail "$apk is not a readable .apk (openwrt/read-apk.sh could not read it)."
    name=$(sed -n 's/^  name: //p' "$t/adbdump.txt" | head -n 1)
    got=$(sed -n 's/^  version: //p' "$t/adbdump.txt" | head -n 1)
    arch=$(sed -n 's/^  arch: //p' "$t/adbdump.txt" | head -n 1)
    [[ "$name" == luci-app-ctrl-exec ]] \
        || _lapk_fail "$apk has name '${name:-<missing>}', expected 'luci-app-ctrl-exec'."
    [[ "$got" == "$want" ]] \
        || _lapk_fail "$apk has version '${got:-<missing>}', expected '$want'."
    [[ "$arch" == noarch ]] \
        || _lapk_fail "$apk has arch '${arch:-<missing>}', expected 'noarch'."
    [[ "$(basename "$apk")" == "luci-app-ctrl-exec_${want}_all.apk" ]] \
        || _lapk_fail "$apk is not named luci-app-ctrl-exec_${want}_all.apk."
    grep -q -- 'ctrl-exec-agent' "$t/adbdump.txt" && grep -q -- 'luci-base' "$t/adbdump.txt" \
        || _lapk_fail "$apk does not depend on ctrl-exec-agent and luci-base."
    for s in post-install post-upgrade post-deinstall; do
        grep -q "^  $s:" "$t/adbdump.txt" \
            || _lapk_fail "$apk has no $s script."
    done
    msg=$(_luci_files_ok "$t/data" "$apk") || _lapk_fail "$msg"
    grep -qx /usr/libexec/rpcd/luci.ctrl-exec "$t/data/lib/apk/packages/luci-app-ctrl-exec.list" 2>/dev/null \
        || _lapk_fail "$apk has no lib/apk/packages/luci-app-ctrl-exec.list naming its files."
    rm -rf "$t"
    info "Release check: $(basename "$apk") is version $want (noarch), depends on the agent and luci-base, and has the backend, ACL, menu and view."
}

# Build luci-app-ctrl-exec into $1=dist dir for release version $2
# (openwrt/build-luci.sh) and check both packages. Called by build_openwrt
# once the agent's packages are built and checked, so the same tooling is
# here: a failure, including missing tooling, stops the release.
build_luci() {
    local dist="$1" version="$2" rc=0 f n=0 m=0 old removed=0
    info "Building luci-app-ctrl-exec (version $version)..."
    bash openwrt/build-luci.sh "$version" "$dist" || rc=$?
    [[ "$rc" -eq 0 ]] \
        || die "luci-app-ctrl-exec build failed (openwrt/build-luci.sh exit $rc)."
    for f in "$dist"/luci-app-ctrl-exec_"${version}"_*.ipk; do
        [[ -e "$f" ]] || continue
        check_luci_ipk "$f" "$version"
        n=$((n + 1))
    done
    [[ "$n" -gt 0 ]] \
        || die "Release check failed: no luci-app-ctrl-exec_${version}_*.ipk in $dist after the build. Nothing committed, tagged or pushed."
    for f in "$dist"/luci-app-ctrl-exec_"${version}"_*.apk; do
        [[ -e "$f" ]] || continue
        check_luci_apk "$f" "$version"
        m=$((m + 1))
    done
    [[ "$m" -gt 0 ]] \
        || die "Release check failed: no luci-app-ctrl-exec_${version}_*.apk in $dist after the build. Nothing committed, tagged or pushed."
    if [[ "$DRY_RUN" -ne 1 ]]; then
        for old in "$dist"/luci-app-ctrl-exec_*.ipk "$dist"/luci-app-ctrl-exec_*.ipk.sha256 \
                   "$dist"/luci-app-ctrl-exec_*.apk "$dist"/luci-app-ctrl-exec_*.apk.sha256; do
            [[ -e "$old" ]] || continue
            case "$old" in
                *_"${version}"_*) continue ;;
            esac
            rm -f "$old"
            git rm --cached --quiet --ignore-unmatch "$old" 2>/dev/null || true
            removed=$((removed + 1))
        done
        [[ "$removed" -gt 0 ]] && info "Pruned $removed stale luci-app-ctrl-exec artefact(s) from $dist/"
    fi
    return 0
}

# Build the OpenWrt package of the agent into $1=dist dir for release version
# $2 (openwrt/build-ipk.sh, for the variant in openwrt/target.conf), then check
# it. Modelled on build_debs: skipped with a warning when the build tooling is
# not on this host (no docker, no daemon, or the builder image not pulled -
# build-ipk.sh exits 3 and says which), fatal when the tooling is here and the
# build fails - a broken package must not ship.
OPENWRT_SKIPPED=""
build_openwrt() {
    local dist="$1" version="$2" rc=0 ipk apk old n=0 m=0 removed=0
    if [[ ! -f openwrt/build-ipk.sh ]]; then
        warn "No openwrt/ directory - skipping the OpenWrt package."
        OPENWRT_SKIPPED="no openwrt/ directory"
        return 0
    fi
    info "Building the OpenWrt package (version $version)..."
    bash openwrt/build-ipk.sh "$version" "$dist" || rc=$?
    case "$rc" in
        0) ;;
        3)
            warn "OpenWrt packages NOT built: their build tooling is not here (see above)."
            warn "The tarball and the .debs are still produced; this release has no .ipk or .apk."
            OPENWRT_SKIPPED="build tooling not here"
            return 0 ;;
        *)
            die "OpenWrt package build failed (openwrt/build-ipk.sh exit $rc)." ;;
    esac
    for ipk in "$dist"/ctrl-exec-agent_"${version}"_*.ipk; do
        [[ -e "$ipk" ]] || continue
        check_ipk "$ipk" "$version"
        n=$((n + 1))
    done
    [[ "$n" -gt 0 ]] \
        || die "Release check failed: no ctrl-exec-agent_${version}_*.ipk in $dist after the OpenWrt build. Nothing committed, tagged or pushed."
    for apk in "$dist"/ctrl-exec-agent_"${version}"_*.apk; do
        [[ -e "$apk" ]] || continue
        check_apk "$apk" "$version"
        m=$((m + 1))
    done
    [[ "$m" -gt 0 ]] \
        || die "Release check failed: no ctrl-exec-agent_${version}_*.apk in $dist after the OpenWrt build. Nothing committed, tagged or pushed."

    # Prune stale-version packages, as for the .debs.
    if [[ "$DRY_RUN" -ne 1 ]]; then
        for old in "$dist"/ctrl-exec-agent_*.ipk "$dist"/ctrl-exec-agent_*.ipk.sha256 \
                   "$dist"/ctrl-exec-agent_*.apk "$dist"/ctrl-exec-agent_*.apk.sha256; do
            [[ -e "$old" ]] || continue
            case "$old" in
                *_"${version}"_*) continue ;;
            esac
            rm -f "$old"
            git rm --cached --quiet --ignore-unmatch "$old" 2>/dev/null || true
            removed=$((removed + 1))
        done
        [[ "$removed" -gt 0 ]] && info "Pruned $removed stale .ipk/.apk artefact(s) from $dist/"
    fi
    build_luci "$dist" "$version"
    return 0
}


# --- output directory ---

DIST_DIR="dist"

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

# Build-only is the default: the script stops after building and prints the
# manual git steps. --auto (or --force) commits, tags, fast-forwards the release
# branch and pushes. --no-auto/--manual are kept as accepted no-ops for callers
# (and habits) that still pass them.
AUTO=0
BRAND=""
FROM=""
BUILD_DEBS=1
BUILD_OPENWRT=1
DRY_RUN=0

# Integration branch the release lands on. A release is normally cut on a
# short-lived fix/prep branch; auto mode fast-forwards that into $RELEASE_BRANCH
# before pushing, so the tag and the branch tip agree. Override for a non-main
# trunk: RELEASE_BRANCH=trunk ./make-release.sh
RELEASE_BRANCH="${RELEASE_BRANCH:-main}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --auto|--force)
            AUTO=1; shift ;;
        --no-auto|--manual)
            AUTO=0; shift ;;
        --dry-run)
            # Build everything to verify it works, then revert all changes -
            # no version bump, tag, commit, push, or kept artifacts.
            DRY_RUN=1; AUTO=0; shift ;;
        --brand)
            [[ -n "${2:-}" ]] || die "--brand requires a value (e.g. --brand acme)"
            BRAND="$2"; shift 2 ;;
        --from)
            [[ -n "${2:-}" ]] || die "--from requires a tarball path"
            FROM="$2"; shift 2 ;;
        --no-deb)
            BUILD_DEBS=0; shift ;;
        --no-openwrt)
            BUILD_OPENWRT=0; shift ;;
        *)
            die "Unknown argument: $1" ;;
    esac
done

# ---------------------------------------------------------------------------
# Brand mode: repackage ctrl-exec tarball as BRAND-exec
# ---------------------------------------------------------------------------

if [[ -n "$BRAND" ]]; then

    # Locate source tarball
    if [[ -z "$FROM" ]]; then
        FROM=$(find "$DIST_DIR" -maxdepth 1 -name 'ctrl-exec-*.tar.gz' 2>/dev/null | sort -V | tail -1)
        [[ -n "$FROM" ]] || die "No ctrl-exec-*.tar.gz found. Use --from <tarball>."
        info "Using: $FROM"
    fi
    [[ -f "$FROM" ]] || die "Source tarball not found: $FROM"

    # Extract version from tarball name
    TARBALL_BASE=$(basename "$FROM")
    VERSION=$(echo "$TARBALL_BASE" | sed 's/ctrl-exec-//; s/\.tar\.gz//')
    [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || die "Could not extract semver from tarball name: $TARBALL_BASE"

    mkdir -p "$DIST_DIR"
    BRAND_TARBALL="${DIST_DIR}/${BRAND}-exec-${VERSION}.tar.gz"
    BRAND_NAME="${BRAND}-exec-${VERSION}"

    info "Building $BRAND_TARBALL from $FROM (version $VERSION)"

    STAGE_DIR=$(mktemp -d)
    trap 'rm -rf "$STAGE_DIR"' EXIT

    # Unpack ctrl-exec tarball
    tar -xzf "$FROM" -C "$STAGE_DIR"

    # Detect the actual top-level directory name inside the tarball
    # (may be ctrl-exec-<version> or dispatcher-<version> from a pre-rename
    # build). Read it from the just-extracted tree rather than piping
    # `tar -tzf | head`, which raises SIGPIPE under `set -o pipefail`.
    UNPACKED_DIR=$(find "$STAGE_DIR" -maxdepth 1 -mindepth 1 -type d -printf '%f\n')
    [[ -n "$UNPACKED_DIR" && -d "$STAGE_DIR/$UNPACKED_DIR" ]] \
        || die "Expected unpacked directory not found under $STAGE_DIR"

    # Rename top-level directory to brand name
    mv "$STAGE_DIR/$UNPACKED_DIR" "$STAGE_DIR/$BRAND_NAME"
    STAGE="$STAGE_DIR/$BRAND_NAME"

    # -----------------------------------------------------------------------
    # Brand substitution: ctrl -> BRAND in all text files.
    # Compound forms are replaced before the bare word to avoid
    # double-substitution (ctrl-exec-agent must not become BRAND-BRAND-exec-agent).
    # -----------------------------------------------------------------------

    info "Applying brand substitution: ctrl -> $BRAND ..."

    find "$STAGE" -type f \
        ! -name '*.png' ! -name '*.jpg' ! -name '*.gif' \
        ! -name '*.tar.gz' ! -name '*.zip' \
    | while IFS= read -r f; do
        grep -q "ctrl" "$f" 2>/dev/null || continue
        sed -i \
            -e "s/ctrl-exec-dispatcher/${BRAND}-exec-dispatcher/g" \
            -e "s/ctrl-exec-agent/${BRAND}-exec-agent/g" \
            -e "s/ctrl-exec-api/${BRAND}-exec-api/g" \
            -e "s/ctrl-exec-plugins/${BRAND}-exec-plugins/g" \
            -e "s/ctrl-exec-demonstrator/${BRAND}-exec-demonstrator/g" \
            -e "s/ctrl-exec-serial/${BRAND}-exec-serial/g" \
            -e "s/update-ctrl-exec/update-${BRAND}-exec/g" \
            -e "s|/etc/ctrl-exec-agent|/etc/${BRAND}-exec-agent|g" \
            -e "s|/etc/ctrl-exec|/etc/${BRAND}-exec|g" \
            -e "s|/var/lib/ctrl-exec|/var/lib/${BRAND}-exec|g" \
            -e "s|/usr/local/lib/ctrl-exec|/usr/local/lib/${BRAND}-exec|g" \
            -e "s|/opt/ctrl-exec-scripts|/opt/${BRAND}-exec-scripts|g" \
            -e "s/ctrl-exec/${BRAND}-exec/g" \
            "$f"
    done

    # Rename files
    declare -A FMAP=(
        ["bin/ctrl-exec-dispatcher"]="bin/${BRAND}-exec-dispatcher"
        ["bin/ctrl-exec-agent"]="bin/${BRAND}-exec-agent"
        ["bin/ctrl-exec-api"]="bin/${BRAND}-exec-api"
        ["etc/systemd/ctrl-exec-agent.service"]="etc/systemd/${BRAND}-exec-agent.service"
        ["etc/systemd/ctrl-exec-agent-renew.service"]="etc/systemd/${BRAND}-exec-agent-renew.service"
        ["etc/systemd/ctrl-exec-agent-renew.timer"]="etc/systemd/${BRAND}-exec-agent-renew.timer"
        ["etc/systemd/ctrl-exec-api.service"]="etc/systemd/${BRAND}-exec-api.service"
        ["etc/systemd/ctrl-exec-executor.service"]="etc/systemd/${BRAND}-exec-executor.service"
        ["etc/systemd/ctrl-exec-maintenance.service"]="etc/systemd/${BRAND}-exec-maintenance.service"
        ["etc/systemd/ctrl-exec-maintenance.timer"]="etc/systemd/${BRAND}-exec-maintenance.timer"
        ["etc/ctrl-exec-agent.init"]="etc/${BRAND}-exec-agent.init"
        ["etc/ctrl-exec-executor.init"]="etc/${BRAND}-exec-executor.init"
        ["etc/ctrl-exec.conf.example"]="etc/${BRAND}-exec.conf.example"
        ["etc/ctrl-exec_conf.example"]="etc/${BRAND}-exec_conf.example"
        ["etc/ctrl-exec-agent_conf.example"]="etc/${BRAND}-exec-agent_conf.example"
        ["etc/ctrl-exec-demonstrator.sh"]="etc/${BRAND}-exec-demonstrator.sh"
        ["src/ctrl-exec-executor.c"]="src/${BRAND}-exec-executor.c"
    )
    for old in "${!FMAP[@]}"; do
        new="${FMAP[$old]}"
        [[ -f "$STAGE/$old" ]] && mv "$STAGE/$old" "$STAGE/$new"
    done

    # -----------------------------------------------------------------------
    # Verify the rebrand produced valid Perl. Substituting ctrl -> BRAND turns
    # an unquoted hyphenated bareword (e.g. a hash key $opts{ctrl-exec}) into
    # BRAND-exec, which 'use strict' rejects. A compile check of every staged
    # bin and module catches that class of breakage - which had to be fixed by
    # hand during the original dispatcher -> ctrl-exec rename - and any other
    # damage the substitution might do.
    # -----------------------------------------------------------------------
    info "Verifying rebranded Perl compiles..."
    rebrand_err=0
    while IFS= read -r pf; do
        # Only check Perl: library modules and scripts with a perl shebang.
        # bin/ also holds shell helpers (e.g. update-*-serial) that perl -c
        # must skip.
        if [[ "$pf" != *.pm ]]; then
            read -r shebang < "$pf" || true
            [[ "$shebang" == *perl* ]] || continue
        fi
        if ! perl -c -I"$STAGE/lib" "$pf" >/dev/null 2>&1; then
            warn "Rebranded Perl fails to compile: ${pf#"$STAGE"/}"
            perl -c -I"$STAGE/lib" "$pf" 2>&1 | sed 's/^/    /' >&2
            rebrand_err=1
        fi
    done < <(find "$STAGE/bin" "$STAGE/lib" -type f \
                  \( -name '*.pm' -o -path "$STAGE/bin/*" \) 2>/dev/null)
    [[ "$rebrand_err" -eq 0 ]] \
        || die "Rebrand introduced invalid Perl (see above). Quote any hyphenated hash keys in the source (e.g. \$opts{'ctrl-exec'}) and retry."

    # -----------------------------------------------------------------------
    # Brand SBOM (separate from ctrl-exec sbom.json)
    # -----------------------------------------------------------------------

    info "Generating CycloneDX SBOM for ${BRAND}-exec ..."

    TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    BSERIAL="urn:uuid:$(python3 -c "import uuid; print(uuid.uuid4())")"
    BRAND_SBOM="${BRAND}-exec-${VERSION}-sbom.json"

    python3 - "$STAGE" "$VERSION" "$BRAND" "$BSERIAL" "$TIMESTAMP" "$BRAND_SBOM" <<'PYEOF'
import json, sys, os, hashlib

stage, version, brand, serial, timestamp, outfile = sys.argv[1:7]
components = []

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

for dirpath, name_key, ctype in [
    (os.path.join(stage, 'bin'), None, 'file'),
]:
    if os.path.isdir(dirpath):
        for name in sorted(os.listdir(dirpath)):
            path = os.path.join(dirpath, name)
            if os.path.isfile(path):
                components.append({
                    'type': 'file', 'name': name, 'version': version,
                    'hashes': [{'alg': 'SHA-256', 'content': sha256(path)}],
                    'licenses': [{'license': {'id': 'proprietary'}}],
                    'purl': f'pkg:generic/{brand}/{name}@{version}'
                })

lib_dir = os.path.join(stage, 'lib')
if os.path.isdir(lib_dir):
    for root, dirs, files in os.walk(lib_dir):
        dirs.sort()
        for fname in sorted(files):
            path = os.path.join(root, fname)
            if fname.endswith('.pm'):
                rel = os.path.relpath(path, lib_dir)
                name = rel.replace(os.sep, '::').removesuffix('.pm')
                ctype = 'library'
            else:
                name = fname
                ctype = 'file'
            components.append({
                'type': ctype, 'name': name, 'version': version,
                'hashes': [{'alg': 'SHA-256', 'content': sha256(path)}],
                'licenses': [{'license': {'id': 'proprietary'}}],
                'purl': f'pkg:generic/{brand}/{name}@{version}'
            })

deps = [
    {'type': 'library', 'name': 'IO::Socket::SSL', 'version': 'unknown',
     'description': 'TLS sockets. Debian: libio-socket-ssl-perl'},
    {'type': 'library', 'name': 'JSON', 'version': 'unknown',
     'description': 'JSON encode/decode. Debian: libjson-perl'},
    {'type': 'library', 'name': 'LWP::UserAgent', 'version': 'unknown',
     'description': 'HTTP client. Debian: libwww-perl'},
    {'type': 'library', 'name': 'perl', 'version': 'unknown',
     'description': 'Perl runtime. Debian: perl'},
    {'type': 'library', 'name': 'openssl', 'version': 'unknown',
     'description': 'Key and certificate operations. Debian: openssl'},
]

sbom = {
    'bomFormat': 'CycloneDX', 'specVersion': '1.6',
    'serialNumber': serial, 'version': 1,
    'metadata': {
        'timestamp': timestamp,
        'tools': [{'name': 'make-release.sh'}],
        'component': {
            'type': 'application',
            'name': f'{brand}-exec',
            'version': version,
            'description': 'Perl mTLS remote script execution system',
            'licenses': [{'license': {'id': 'proprietary'}}],
        }
    },
    'components': components + deps
}

with open(outfile, 'w') as fh:
    json.dump(sbom, fh, indent=2)
print(f'Written: {outfile}')
PYEOF

    cp "$BRAND_SBOM" "$STAGE/$BRAND_SBOM"

    # Remove the ctrl-exec sbom from the brand package
    rm -f "$STAGE/sbom.json"

    # Repack
    tar -czf "$BRAND_TARBALL" -C "$STAGE_DIR" "$BRAND_NAME"
    write_checksum "$BRAND_TARBALL"

    echo ""
    echo "================================================================"
    echo " Brand package complete"
    echo "================================================================"
    echo ""
    echo "  Source:    $FROM"
    echo "  Brand:     ${BRAND}-exec"
    echo "  Version:   $VERSION"
    echo "  Tarball:   $BRAND_TARBALL"
    echo "  Checksum:  ${BRAND_TARBALL%.tar.gz}.tar.gz.sha256"
    echo "  SBOM:      $BRAND_SBOM"
    echo ""
    echo "  Deliver $BRAND_TARBALL and $BRAND_SBOM to the licensed distributor."
    echo "  Do not distribute the ctrl-exec source tarball."
    echo ""
    echo "================================================================"
    exit 0
fi

# ---------------------------------------------------------------------------
# Standard ctrl-exec release
# ---------------------------------------------------------------------------

# Read version to release from NEXT_VERSION if present, otherwise VERSION
if [[ -f "NEXT_VERSION" ]]; then
    VERSION=$(cat "NEXT_VERSION" | tr -d '[:space:]')
    info "Release version: $VERSION (from NEXT_VERSION)"
elif [[ -f "VERSION" ]]; then
    VERSION=$(cat "VERSION" | tr -d '[:space:]')
    info "Release version: $VERSION (from VERSION)"
else
    die "Neither NEXT_VERSION nor VERSION file found."
fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "VERSION must be semver n.n.n, got: $VERSION"

if ! git rev-parse --git-dir &>/dev/null; then
    die "Not a git repository."
fi

# A real release needs a clean tree; a dry run does not - its purpose is often to
# verify uncommitted changes build before committing. The dry-run cleanup
# snapshots and restores the files it touches, so other uncommitted work is safe.
if [[ "$DRY_RUN" -ne 1 ]] && { ! git diff --quiet || ! git diff --cached --quiet; }; then
    die "Working tree has uncommitted changes. Commit or stash before releasing."
fi

COMMIT=$(git rev-parse HEAD)
info "Git commit: $COMMIT"

RELEASE_NAME="ctrl-exec-${VERSION}"
mkdir -p "$DIST_DIR"
TARBALL="${DIST_DIR}/${RELEASE_NAME}.tar.gz"
STAGE_DIR=$(mktemp -d)
STAGE="${STAGE_DIR}/${RELEASE_NAME}"

SNAP_DIR=""
RELEASE_FILES="VERSION NEXT_VERSION sbom.json debian/changelog"

# Always remove the staging dir; under --dry-run also restore the files the build
# touches from a pre-build snapshot (preserving any uncommitted edits to them)
# and remove this run's artifacts, so a dry run leaves no trace.
cleanup() {
    local rc=$? f
    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo ""
        info "DRY RUN: reverting (no bump, tag, commit, or kept artifacts)."
        for f in $RELEASE_FILES; do
            # Content-only restore (no -a): the file may be owned by another user,
            # and preserving times would fail and, under set -e, abort the revert.
            # Identical content means git sees no change regardless of mtime.
            [[ -n "$SNAP_DIR" && -e "$SNAP_DIR/$(basename "$f")" ]] \
                && cp "$SNAP_DIR/$(basename "$f")" "$f" 2>/dev/null || true
        done
        rm -f "$DIST_DIR/ctrl-exec-${VERSION}.tar.gz" \
              "$DIST_DIR/ctrl-exec-${VERSION}.tar.gz.sha256" \
              "$DIST_DIR"/ctrl-exec*_"${VERSION}"_*.deb \
              "$DIST_DIR"/ctrl-exec*_"${VERSION}"_*.deb.sha256 \
              "$DIST_DIR"/ctrl-exec_"${VERSION}"_debs.sha256 \
              "$DIST_DIR"/ctrl-exec_"${VERSION}"_*.buildinfo \
              "$DIST_DIR"/ctrl-exec_"${VERSION}"_*.changes \
              "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.ipk \
              "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.ipk.sha256 \
              "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.apk \
              "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.apk.sha256 \
              "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.ipk \
              "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.ipk.sha256 \
              "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.apk \
              "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.apk.sha256 2>/dev/null || true
        [[ -n "$SNAP_DIR" ]] && rm -rf "$SNAP_DIR"
    fi
    rm -rf "$STAGE_DIR" 2>/dev/null || true
    return $rc
}
trap cleanup EXIT

# Snapshot the files the build mutates, before it mutates them.
if [[ "$DRY_RUN" -eq 1 ]]; then
    info "DRY RUN: building $VERSION to verify; the tree is restored afterwards."
    SNAP_DIR=$(mktemp -d)
    for f in $RELEASE_FILES; do
        [[ -e "$f" ]] && cp -a "$f" "$SNAP_DIR/$(basename "$f")"
    done
fi

SHIP_FILES=(
    bin/ctrl-exec-dispatcher
    bin/ctrl-exec-agent
    bin/ctrl-exec-api
    install.sh
    VERSION
    LICENCE
    COMMERCIAL_LICENCE.md
    README.md
    docs/API.md
    docs/BACKGROUND.md
    docs/DEVELOPER.md
    docs/DOCKER.md
    docs/INSTALL.md
    docs/MANUAL-CHECKS.md
    docs/PLUGINS.md
    docs/REFERENCE.md
    docs/SECURITY.md
    docs/TROUBLESHOOTING.md
)

# src/ carries the executor source: install.sh --agent builds it on the host.
SHIP_DIRS=(lib etc t src)

info "Staging files..."
mkdir -p "$STAGE"

for f in "${SHIP_FILES[@]}"; do
    [[ -f "$f" ]] || die "Expected file not found: $f"
    mkdir -p "$STAGE/$(dirname "$f")"
    cp "$f" "$STAGE/$f"
done

for d in "${SHIP_DIRS[@]}"; do
    [[ -d "$d" ]] || die "Expected directory not found: $d"
    cp -r "$d" "$STAGE/"
done
# Source only: drop a locally built executor binary or object files.
rm -f "$STAGE/src/ctrl-exec-executor" "$STAGE"/src/*.o

info "Stamping version $VERSION in binaries..."
chmod 755 "$STAGE/install.sh"
for bin in ctrl-exec-dispatcher ctrl-exec-agent ctrl-exec-api; do
    [[ -f "$STAGE/bin/$bin" ]] || continue
    sed -i "s/our \$VERSION = .*/our \$VERSION = '$VERSION';/" \
        "$STAGE/bin/$bin"
done

# The tree's VERSION file still holds the PREVIOUS release at this point (it is
# only advanced to $VERSION further down, after the tarball is built), so the
# copy staged from SHIP_FILES above is stale. Stamp the staged one explicitly;
# otherwise the tarball ships VERSION of the prior release (R-009 / T-005:
# ctrl-exec-0.12.3.tar.gz carried VERSION 0.12.2).
echo "$VERSION" > "$STAGE/VERSION"

info "Generating CycloneDX SBOM..."

# The full-project SBOM travels in the tarball (and is committed at the repo
# root). Per-package SBOMs are generated for each .deb by debian/rules during the
# package build; both use tools/generate-sbom.py, so the two never drift. Read
# from the staged, version-stamped tree so component hashes match the tarball.
python3 tools/generate-sbom.py \
    --scope full --version "$VERSION" \
    --bin-dir "$STAGE/bin" --lib-dir "$STAGE/lib" \
    --out sbom.json

info "sbom.json written ($(wc -l < sbom.json) lines)"
cp sbom.json "$STAGE/sbom.json"

info "Creating tarball: $TARBALL"

# Prune previous tarballs (skipped under --dry-run, which must not touch existing
# tracked artifacts).
if [[ "$DRY_RUN" -ne 1 ]]; then
    while IFS= read -r old; do
        old_base="${old}"
        [[ "$old_base" == "$TARBALL" ]] && continue
        old_sha="${old_base%.tar.gz}.tar.gz.sha256"
        rm -f "$old_base" "$old_sha"
        git rm --cached --quiet --ignore-unmatch "$old_base" "$old_sha" 2>/dev/null || true
        info "Removed previous tarball: $old_base"
    done < <(find "$DIST_DIR" -maxdepth 1 -name 'ctrl-exec-*.tar.gz' | sort)
fi

tar -czf "$TARBALL" -C "$STAGE_DIR" "$RELEASE_NAME"

# Guard: read what is actually INSIDE the finished tarball and compare it with
# the release version (the one in the filename). Runs before the .sha256 is
# written and before any commit/tag/push, so a mismatch stops the release.
check_tarball_version() {
    local tb="$1" want="$2" name got
    name=$(basename "$tb" .tar.gz)
    got=$(tar -xzOf "$tb" "$name/VERSION" 2>/dev/null | tr -d '[:space:]') || got=""
    [[ "$got" == "$want" ]] \
        || die "Release check failed: $tb contains VERSION '${got:-<missing>}', expected '$want'. Nothing committed, tagged or pushed."
    got=$(tar -xzOf "$tb" "$name/sbom.json" 2>/dev/null \
          | python3 -c "import json,sys; print(json.load(sys.stdin)['metadata']['component']['version'])" 2>/dev/null) || got=""
    [[ "$got" == "$want" ]] \
        || die "Release check failed: $tb sbom.json is version '${got:-<missing>}', expected '$want'. Nothing committed, tagged or pushed."
    tar -tzf "$tb" "$name/src/ctrl-exec-executor.c" >/dev/null 2>&1 \
        || die "Release check failed: $tb lacks src/ctrl-exec-executor.c (install.sh --agent could not build the executor). Nothing committed, tagged or pushed."
    info "Release check: VERSION and sbom.json inside $(basename "$tb") are $want; src/ctrl-exec-executor.c is present."
}
check_tarball_version "$TARBALL" "$VERSION"

TARBALL_HASH=$(sha256sum "$TARBALL" | awk '{print $1}')
info "SHA-256: $TARBALL_HASH"
write_checksum "$TARBALL"

if [[ "$BUILD_DEBS" -eq 1 ]]; then
    build_debs "$DIST_DIR" "$VERSION"
    # Guard: every package in debian/control must be in dist/ at the release
    # version. Look each one up by package name, not by a version-bearing
    # filename glob - a mis-versioned build would not match such a glob and
    # would pass unchecked. Skipped when build_debs skipped itself.
    if [[ -f debian/control ]] && command -v dpkg-buildpackage >/dev/null 2>&1; then
        while read -r pkg; do
            deb=$(ls -t "$DIST_DIR/${pkg}"_*.deb 2>/dev/null | head -n 1 || true)
            [[ -n "$deb" ]] \
                || die "Release check failed: no .deb for package '$pkg' in $DIST_DIR. Nothing committed, tagged or pushed."
            deb_ver=$(dpkg-deb -f "$deb" Version 2>/dev/null) || deb_ver=""
            [[ "$deb_ver" == "$VERSION" ]] \
                || die "Release check failed: $deb has Version '${deb_ver:-<unreadable>}', expected '$VERSION'. Nothing committed, tagged or pushed."
        done < <(sed -n 's/^Package: *//p' debian/control)
        info "Release check: every package in debian/control is $VERSION."
    fi
else
    info "Skipping .deb build (--no-deb)."
fi

if [[ "$BUILD_OPENWRT" -eq 1 ]]; then
    build_openwrt "$DIST_DIR" "$VERSION"
else
    info "Skipping the OpenWrt package (--no-openwrt)."
    OPENWRT_SKIPPED="--no-openwrt"
fi

TAG="v${VERSION}"
# The tag must point at the "release: $VERSION" commit (the one that sets
# VERSION), NOT the current HEAD - so it is created AFTER that commit below.
# Creating it here would tag the prior release commit (the bug that left
# v0.12.0/v0.12.1 each one commit too early). Decide here only whether to make
# it at all; create it after the commit.
TAG_SKIP=0
if [[ "$DRY_RUN" -eq 1 ]]; then
    info "DRY RUN: would tag $TAG on the release commit (skipped)."
    TAG_SKIP=1
elif git rev-parse "$TAG" &>/dev/null 2>&1; then
    warn "Tag $TAG already exists - skipping tag creation."
    TAG_SKIP=1
fi

MAJOR=$(echo "$VERSION" | cut -d. -f1)
MINOR=$(echo "$VERSION" | cut -d. -f2)
PATCH=$(echo "$VERSION" | cut -d. -f3)
NEXT_VERSION="${MAJOR}.${MINOR}.$((PATCH + 1))"
echo "$VERSION" > VERSION          # VERSION = current release, for dist/ link
echo "$NEXT_VERSION" > NEXT_VERSION  # NEXT_VERSION = what the next run will build
info "VERSION set to $VERSION (current release). NEXT_VERSION set to $NEXT_VERSION."

echo ""
echo "================================================================"
if [[ "$DRY_RUN" -eq 1 ]]; then
    echo " DRY RUN: $VERSION build verified (nothing kept; tree restored)"
else
    echo " Release $VERSION complete"
fi
echo "================================================================"
echo ""
echo "  Tarball:   $TARBALL"
echo "  Checksum:  ${TARBALL}.sha256"
echo "  SBOM:      sbom.json"
if [[ "$BUILD_DEBS" -eq 1 ]] && compgen -G "$DIST_DIR/ctrl-exec*_${VERSION}_*.deb" >/dev/null; then
    echo "  Packages:  $DIST_DIR/ctrl-exec-common_${VERSION}_all.deb"
    echo "             $DIST_DIR/ctrl-exec-agent_${VERSION}_*.deb   (arch-specific: ships the C executor)"
    echo "             $DIST_DIR/ctrl-exec-dispatcher_${VERSION}_all.deb"
    echo "             (+ .sha256 each, and $DIST_DIR/ctrl-exec_${VERSION}_debs.sha256)"
fi
if [[ -z "$OPENWRT_SKIPPED" ]]; then
    for f in "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.ipk "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.apk \
             "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.ipk "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.apk; do
        if [[ -e "$f" ]]; then echo "  OpenWrt:   $f (+ .sha256)"; fi
    done
else
    echo "  OpenWrt:   NOT built ($OPENWRT_SKIPPED)"
fi
if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  Tag:       $TAG  (dry run - not created)"
else
    echo "  Tag:       $TAG  (created on the release commit below)"
    echo "  Next ver:  $NEXT_VERSION  (written to NEXT_VERSION)"
fi
echo ""
echo "  To build a branded package from this release:"
echo "    ./make-release.sh --brand <name> --from $TARBALL"
echo ""

if [[ "$DRY_RUN" -eq 1 ]]; then
    info "DRY RUN: build of $VERSION succeeded (tarball + .deb + .ipk + .apk as listed above). Nothing kept."
elif [[ "$AUTO" -eq 1 ]]; then
    info "Auto mode: committing the release..."
    git add -u                             # stages tarball/deb deletions from git rm above
    git add sbom.json VERSION NEXT_VERSION debian/changelog
    git add -f "$TARBALL" "${TARBALL}.sha256"
    [[ "$BUILD_DEBS" -eq 1 ]] && git add "$DIST_DIR"/ctrl-exec*_"${VERSION}"_*.deb \
        "$DIST_DIR"/ctrl-exec*_"${VERSION}"_*.deb.sha256 "$DIST_DIR"/ctrl-exec_"${VERSION}"_debs.sha256 2>/dev/null
    if [[ -z "$OPENWRT_SKIPPED" ]]; then
        git add "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.ipk "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.ipk.sha256
        git add "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.apk "$DIST_DIR"/ctrl-exec-agent_"${VERSION}"_*.apk.sha256
        git add "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.ipk "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.ipk.sha256
        git add "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.apk "$DIST_DIR"/luci-app-ctrl-exec_"${VERSION}"_*.apk.sha256
    fi
    git commit -m "release: $VERSION"
    if [[ "$TAG_SKIP" -eq 0 ]]; then
        git tag -a "$TAG" -m "Release $VERSION"   # now points at the release commit
        info "Tagged: $TAG ($(git rev-parse --short HEAD))"
    fi

    # Land the release on $RELEASE_BRANCH and push commit + tag. The release is
    # normally cut on a short-lived fix/prep branch, so fast-forward it into
    # $RELEASE_BRANCH first - that is what makes the tag and the branch tip agree.
    # If already on $RELEASE_BRANCH the merge is a no-op. Pushes name the remote
    # and branch explicitly: a fix branch has no upstream, so a bare `git push`
    # aborts with "no upstream branch" (which left a release tagged-but-unpushed).
    REL_SRC=$(git rev-parse --abbrev-ref HEAD)
    if [[ "$REL_SRC" != "$RELEASE_BRANCH" ]]; then
        info "Fast-forwarding $RELEASE_BRANCH to the release commit (from $REL_SRC)..."
        git checkout "$RELEASE_BRANCH" \
            || die "Cannot checkout $RELEASE_BRANCH to land the release. The release commit and tag exist on $REL_SRC; merge it manually."
        git merge --ff-only "$REL_SRC" \
            || die "$RELEASE_BRANCH cannot fast-forward from $REL_SRC (it has diverged). Reconcile, then: git push origin $RELEASE_BRANCH && git push origin $TAG"
    fi
    git push origin "$RELEASE_BRANCH" \
        || die "Push of $RELEASE_BRANCH failed. Retry: git push origin $RELEASE_BRANCH && git push origin $TAG"
    git push origin "$TAG" \
        || die "Push of tag $TAG failed. Retry: git push origin $TAG"
    info "Released $VERSION: $RELEASE_BRANCH and $TAG pushed."
else
    echo "Next steps:"
    echo ""
    echo "  1. Review sbom.json and commit everything for the release:"
    echo "       git add -u"
    echo "       git add sbom.json VERSION NEXT_VERSION debian/changelog"
    echo "       git add -f $TARBALL ${TARBALL}.sha256"
    if [[ "$BUILD_DEBS" -eq 1 ]]; then
        echo "       git add $DIST_DIR/ctrl-exec*_${VERSION}_*.deb $DIST_DIR/ctrl-exec*_${VERSION}_*.deb.sha256 $DIST_DIR/ctrl-exec_${VERSION}_debs.sha256"
    fi
    if [[ -z "$OPENWRT_SKIPPED" ]]; then
        echo "       git add $DIST_DIR/ctrl-exec-agent_${VERSION}_*.ipk $DIST_DIR/ctrl-exec-agent_${VERSION}_*.ipk.sha256"
        echo "       git add $DIST_DIR/ctrl-exec-agent_${VERSION}_*.apk $DIST_DIR/ctrl-exec-agent_${VERSION}_*.apk.sha256"
        echo "       git add $DIST_DIR/luci-app-ctrl-exec_${VERSION}_*.ipk $DIST_DIR/luci-app-ctrl-exec_${VERSION}_*.ipk.sha256"
        echo "       git add $DIST_DIR/luci-app-ctrl-exec_${VERSION}_*.apk $DIST_DIR/luci-app-ctrl-exec_${VERSION}_*.apk.sha256"
    fi
    echo "       git commit -m 'release: $VERSION'"
    echo ""
    echo "  2. Tag the release commit (must come AFTER the commit above):"
    echo "       git tag -a $TAG -m 'Release $VERSION'"
    echo ""
    echo "  3. Land on $RELEASE_BRANCH (if you cut this on a fix/prep branch) and"
    echo "     push the commit and tag:"
    echo "       git checkout $RELEASE_BRANCH"
    echo "       git merge --ff-only <your-release-branch>"
    echo "       git push origin $RELEASE_BRANCH && git push origin $TAG"
    echo ""
    if [[ "$BUILD_DEBS" -eq 1 ]]; then
        echo "  The .deb packages in $DIST_DIR/ are tracked in git (latest"
        echo "  release only; stale versions are pruned automatically). Copy"
        echo "  to /srv/projects/packages/ or your apt repo as needed."
        echo ""
    fi
fi

echo "================================================================"
