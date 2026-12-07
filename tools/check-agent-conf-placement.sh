#!/bin/sh
# check-agent-conf-placement.sh - find agent.conf lines that 0.14.27 refuses.
#
# From 0.14.27 an agent will not start when agent.conf has a key after a
# [profile NAME] header that is not a profile key (a top-level setting such as
# tls_require_pq written at the end of the file), or a section other than [tags]
# and [profile NAME]. Older versions dropped such lines without a word. Run this
# BEFORE upgrading; it is read-only, makes no network access and needs only
# POSIX sh and awk (it runs on OpenWrt busybox).
#
# usage: check-agent-conf-placement.sh [PATH]     (default /etc/ctrl-exec-agent/agent.conf)
# exit:  0 nothing misplaced (prints "agent.conf: no misplaced keys")
#        1 at least one line listed, as "PATH line N: ..."
#        2 the file cannot be read
#
# Keep the profile keys and sections in step with Exec::Agent::Config
# (PROFILE_KEYS, SECTIONS); t/check-agent-conf-placement.t compares them.

conf=${1:-/etc/ctrl-exec-agent/agent.conf}
if [ ! -r "$conf" ] || [ -d "$conf" ]; then
    echo "check-agent-conf-placement: cannot read '$conf'" >&2
    exit 2
fi

awk -v file="$conf" '
BEGIN { n = 0; sect = ""; name = "" }
{
    line = $0
    sub(/\r$/, "", line)
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    if (substr(line, 1, 1) == "[") {
        if (line !~ /^\[[ \t]*[A-Za-z0-9_]+([ \t]+[A-Za-z0-9_.-]+)?[ \t]*\]$/) next
        h = line
        gsub(/^\[[ \t]*|[ \t]*\]$/, "", h)
        split(h, w, /[ \t]+/)
        sect = tolower(w[1])
        name = w[2]
        if (sect != "tags" && sect != "profile") {
            printf "%s line %d: unknown section [%s] (agent.conf may hold [tags] and [profile NAME])\n", file, NR, w[1]
            n++
        }
        next
    }
    if (sect != "profile") next
    if (line !~ /^[A-Za-z0-9_][A-Za-z0-9_-]*[ \t]*=/) next
    k = line
    sub(/[ \t]*=.*$/, "", k)
    if (k == "run_as" || k == "caps" || k == "writable" || k == "no_new_privileges") next
    printf "%s line %d: '"'"'%s'"'"' is in [profile %s] but is not a profile key (caps, no_new_privileges, run_as, writable); a top-level setting goes above the first [section]\n", file, NR, k, name
    n++
}
END {
    if (n == 0) print "agent.conf: no misplaced keys"
    exit (n > 0) ? 1 : 0
}
' "$conf"
