#!/bin/sh
# check-agent-conf-placement.sh - find agent.conf lines that 0.14.27 refuses.
#
# From 0.14.27 an agent will not start when agent.conf has:
#   - a key after a [profile NAME] header that is not a profile key (a top-level
#     setting such as tls_require_pq written at the end of the file), or a
#     section other than [tags] and [profile NAME];
#   - a [tags] name that is a top-level setting (a setting written after [tags]);
#   - an allowed_ips entry that is not an IPv4 address or a CIDR prefix of 1 to
#     32 bits (an IPv6 address, a /0, a typo), or an allowed_ips with no entry.
# Older versions dropped such lines without a word, and an allowed_ips with no
# valid entry allowed every address. Run this BEFORE upgrading; it is read-only,
# makes no network access and needs only POSIX sh and awk (it runs on OpenWrt
# busybox).
#
# usage: check-agent-conf-placement.sh [PATH]     (default /etc/ctrl-exec-agent/agent.conf)
# exit:  0 nothing refused (prints "agent.conf: no misplaced keys")
#        1 at least one line listed, as "PATH line N: ..."
#        2 the file cannot be read
#
# Keep the profile keys, sections and top-level keys in step with
# Exec::Agent::Config (PROFILE_KEYS, SECTIONS, AGENT_CONF_KEYS);
# t/check-agent-conf-placement.t compares them.

conf=${1:-/etc/ctrl-exec-agent/agent.conf}
if [ ! -r "$conf" ] || [ -d "$conf" ]; then
    echo "check-agent-conf-placement: cannot read '$conf'" >&2
    exit 2
fi

awk -v file="$conf" '
# Why an allowed_ips entry is refused, or "" when it is fine (as Config.pm).
function ip_problem(e,    a, p, np, n, i, o, pre) {
    if (index(e, ":") > 0)
        return "allowed_ips is IPv4 only; use bind and a host firewall to restrict an IPv6 source"
    np = split(e, p, "/")
    if (np > 2) pre = "x"
    else if (np == 2) pre = p[2]
    if (np >= 2) {
        if (pre !~ /^[0-9][0-9]?[0-9]?$/ || pre + 0 > 32)
            return "the prefix length must be a number from 1 to 32"
        if (pre + 0 == 0)
            return "a /0 prefix allows every address; remove allowed_ips instead"
    }
    n = split(p[1], o, ".")
    if (n != 4) return "not an IPv4 address (a.b.c.d) or CIDR prefix (a.b.c.d/N)"
    for (i = 1; i <= 4; i++)
        if (o[i] !~ /^[0-9][0-9]?[0-9]?$/ || o[i] + 0 > 255)
            return "not an IPv4 address (a.b.c.d) or CIDR prefix (a.b.c.d/N)"
    return ""
}
BEGIN {
    n = 0; sect = ""; name = ""; ai_line = 0; ai_val = ""
    keys = " port bind cert key ca trusted_dispatchers_path revoked_serials cert_staging_path"
    keys = keys " tls_require_pq script_dirs script_ownership script_path executor_socket"
    keys = keys " allowed_ips rate_limit_disable rate_limit_volume rate_limit_probe"
    keys = keys " auth_hook auth_hook_timeout max_children stdin_timeout"
    keys = keys " max_input_bytes input_dir async_runs_dir "
}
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
    if (line !~ /^[A-Za-z0-9_][A-Za-z0-9_-]*[ \t]*=[ \t]*[^ \t]/) next
    k = line
    sub(/[ \t]*=.*$/, "", k)
    if (sect == "") {
        # The last allowed_ips line is the one in force.
        if (k == "allowed_ips") {
            v = line
            sub(/^[^=]*=[ \t]*/, "", v)
            ai_line = NR; ai_val = v
        }
        next
    }
    if (sect == "tags") {
        if (index(keys, " " tolower(k) " ") > 0) {
            printf "%s line %d: '"'"'%s'"'"' is a top-level setting, not a [tags] name: move it above the first [section]\n", file, NR, k
            n++
        }
        next
    }
    if (sect != "profile") next
    if (k == "run_as" || k == "caps" || k == "writable" || k == "no_new_privileges") next
    printf "%s line %d: '"'"'%s'"'"' is in [profile %s] but is not a profile key (caps, no_new_privileges, run_as, writable); a top-level setting goes above the first [section]\n", file, NR, k, name
    n++
}
END {
    if (ai_line > 0) {
        m = split(ai_val, ent, ",")
        any = 0
        for (i = 1; i <= m; i++) {
            e = ent[i]
            gsub(/^[ \t]+|[ \t]+$/, "", e)
            if (e == "") continue
            any = 1
            why = ip_problem(e)
            if (why != "") {
                printf "%s line %d: allowed_ips entry '"'"'%s'"'"': %s\n", file, ai_line, e, why
                n++
            }
        }
        if (!any) {
            printf "%s line %d: allowed_ips is set but holds no entry; remove the line to allow every address\n", file, ai_line
            n++
        }
    }
    if (n == 0) print "agent.conf: no misplaced keys"
    exit (n > 0) ? 1 : 0
}
' "$conf"
