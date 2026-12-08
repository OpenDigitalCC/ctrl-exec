#!/usr/bin/perl
# t/openwrt-package.t
#
# T-103 (R-042): the OpenWrt package of the agent. What can be checked without
# docker: the release check reads the version, the architecture and the
# executor out of the .ipk and fails the cut on each fault; a missing build
# tooling (build-ipk.sh exit 3) skips the package with a warning while a
# failed build stops the cut; the procd init scripts are templates both the
# package and install.sh render; the package's JSON shim is install.sh's; and
# install.sh names 24.10 and its packages correctly. The package itself is
# installed and exercised in the OpenWrt image by openwrt/test-ipk.sh.
#
# T-129: the .apk for OpenWrt 25.12+ beside it. Its release check reads the
# package through openwrt/read-apk.sh (apk-tools 3 in docker), which is faked
# here with a dump laid out as the real one writes it; the real package is
# read, installed and exercised by openwrt/test-apk.sh.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path);

my $root = "$Bin/..";
# The release tarball ships t/ without make-release.sh or openwrt/.
plan skip_all => 'needs a source checkout (make-release.sh, openwrt/)'
    unless -f "$root/make-release.sh" && -d "$root/openwrt";
sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; <$fh> }
sub spew  { open(my $fh, '>', $_[0]) or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my $mr = slurp("$root/make-release.sh");
sub fn {
    my ($name) = @_;
    $mr =~ /^(\Q$name\E\(\) \{\n.*?^\})/ms or die "no function $name in make-release.sh";
    return $1;
}
my $helpers = join "\n",
    'die() { echo "$*" >&2; exit 1; }', 'info() { echo "$*"; }', 'warn() { echo "WARN $*"; }',
    'DRY_RUN=1', fn('check_ipk'), fn('check_apk'), 'OPENWRT_SKIPPED=""', fn('build_openwrt'),
    # build_openwrt ends by building luci-app-ctrl-exec (T-140); that part is
    # checked in t/luci-app-package.t, so it is a no-op here.
    'build_luci() { :; }';

my $tmp = tempdir(CLEANUP => 1);
sub run_bash {
    my ($dir, $body) = @_;
    spew("$tmp/run.sh", "set -euo pipefail\ncd '$dir'\n$helpers\n$body\n");
    my $out = `bash $tmp/run.sh 2>&1`;
    return ($? >> 8, $out);
}

# An .ipk laid out as openwrt/build-ipk.sh writes it (gzip tars of
# ./debian-binary, ./data.tar.gz, ./control.tar.gz).
sub make_ipk {
    my (%o) = @_;
    my $d = tempdir(DIR => $tmp);
    make_path("$d/control", "$d/data/usr/sbin", "$d/outer", "$d/dist");
    spew("$d/control/control", "Package: ctrl-exec-agent\nVersion: $o{version}\nArchitecture: $o{arch}\n");
    if (defined $o{exe}) {
        spew("$d/data/usr/sbin/ctrl-exec-executor", $o{exe});
        chmod 0755, "$d/data/usr/sbin/ctrl-exec-executor";
    }
    spew("$d/outer/debian-binary", "2.0\n");
    system('tar', '-czf', "$d/outer/control.tar.gz", '-C', "$d/control", './control') == 0 or die;
    system('tar', '-czf', "$d/outer/data.tar.gz", '-C', "$d/data", './usr') == 0 or die;
    my $name = $o{name} // "ctrl-exec-agent_$o{version}_$o{arch}.ipk";
    system('tar', '-czf', "$d/dist/$name", '-C', "$d/outer",
           './debian-binary', './data.tar.gz', './control.tar.gz') == 0 or die;
    return ($d, "$d/dist/$name");
}
my $elf = "\x7fELF" . ("\0" x 60);

# An .apk as openwrt/build-ipk.sh writes it, as openwrt/read-apk.sh reads it:
# the package file (its bytes are not read here) and, beside it in
# <name>.dump/, what read-apk.sh would write - adbdump.txt and data/. The
# fake read-apk.sh in <dir>/openwrt copies that dump.
my %all_scripts = map { $_ => 1 } qw(post-install post-upgrade pre-deinstall pre-upgrade);
my $list_ok = "/etc/init.d/ctrl-exec-agent\n/etc/init.d/ctrl-exec-executor\n/usr/bin/ctrl-exec-agent\n";
sub fake_read_apk {
    my ($dir, $exit) = @_;
    make_path("$dir/openwrt");
    spew("$dir/openwrt/read-apk.sh", defined $exit ? "exit $exit\n" : qq{cp -R "\$1.dump/." "\$2/"\n});
}
sub make_apk {
    my (%o) = @_;
    my $d = $o{dir} // tempdir(DIR => $tmp);
    my $name = $o{name} // "ctrl-exec-agent_$o{version}_$o{arch}.apk";
    my $dump = "$d/dist/$name.dump";
    make_path("$dump/data/usr/sbin", "$dump/data/lib/apk/packages");
    spew("$d/dist/$name", "ADBd\0not read here\n");
    my %s = %{ $o{scripts} // \%all_scripts };
    spew("$dump/adbdump.txt", join '',
        "#%SCHEMA: 676B6370\n# ADB block, size: 1, compat: 0, ver: 0\ninfo:\n",
        "  name: " . ($o{pkg} // 'ctrl-exec-agent') . "\n  version: $o{version}\n",
        "  description: ctrl-exec agent\n  arch: $o{arch}\n  depends: # 1 items\n    - perl\n",
        "paths: # 1 items\n  - name: usr/sbin\n    files: # 1 items\n      - name: ctrl-exec-executor\n",
        "scripts:\n", map({ "  $_: |\n    #!/bin/sh\n    default_postinst\n" } sort keys %s));
    if (defined $o{exe}) {
        spew("$dump/data/usr/sbin/ctrl-exec-executor", $o{exe});
        chmod 0755, "$dump/data/usr/sbin/ctrl-exec-executor";
    }
    spew("$dump/data/lib/apk/packages/ctrl-exec-agent.list", $o{list}) if defined $o{list};
    fake_read_apk($d) unless $o{dir};
    return ($d, "$d/dist/$name");
}

# --- the release check of the .ipk ---
{
    my ($d, $ipk) = make_ipk(version => '9.9.9', arch => 'x86_64', exe => $elf);
    my ($rc, $out) = run_bash($d, "check_ipk '$ipk' 9.9.9");
    is $rc, 0, 'check passes: right version, named for its architecture, executor inside' or diag $out;
    like $out, qr/ctrl-exec-agent_9\.9\.9_x86_64\.ipk is version 9\.9\.9 \(x86_64\) and contains the executor/,
        'the check says what it verified';

    ($rc, $out) = run_bash($d, "check_ipk '$ipk' 9.9.10");
    isnt $rc, 0, 'check fails when the package version is not the release version';
    like $out, qr/has Version '9\.9\.9', expected '9\.9\.10'/, 'the failure names both versions';
}
{
    my ($d, $ipk) = make_ipk(version => '9.9.9', arch => 'x86_64');
    my ($rc, $out) = run_bash($d, "check_ipk '$ipk' 9.9.9");
    isnt $rc, 0, 'check fails when the package has no executor';
    like $out, qr{lacks usr/sbin/ctrl-exec-executor}, 'the failure names the missing executor';
}
{
    my ($d, $ipk) = make_ipk(version => '9.9.9', arch => 'x86_64', exe => "#!/bin/sh\n");
    my ($rc, $out) = run_bash($d, "check_ipk '$ipk' 9.9.9");
    isnt $rc, 0, 'check fails when the executor is not an ELF binary';
    like $out, qr/not an executable ELF binary/, 'the failure says so';
}
{
    my ($d, $ipk) = make_ipk(version => '9.9.9', arch => 'mips_24kc', exe => $elf,
                             name => 'ctrl-exec-agent_9.9.9_x86_64.ipk');
    my ($rc, $out) = run_bash($d, "check_ipk '$ipk' 9.9.9");
    isnt $rc, 0, 'check fails when the file name and the control file disagree on the architecture';
}

# --- the release check of the .apk (T-129) ---
my %apk_ok = (version => '9.9.9', arch => 'x86_64', exe => $elf, list => $list_ok);
{
    my ($d, $apk) = make_apk(%apk_ok);
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    is $rc, 0, 'apk check passes: right name, version and architecture, executor, scripts, file list' or diag $out;
    like $out, qr/ctrl-exec-agent_9\.9\.9_x86_64\.apk is version 9\.9\.9 \(x86_64\), contains the executor, its scripts and its file list/,
        'the apk check says what it verified';

    ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.10");
    isnt $rc, 0, 'apk check fails when the package version is not the release version';
    like $out, qr/has version '9\.9\.9', expected '9\.9\.10'/, 'the failure names both versions';
}
{
    my ($d, $apk) = make_apk(%apk_ok, pkg => 'ctrl-exec-plugin-openwrt');
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, 'apk check fails when the package is another package';
    like $out, qr/has name 'ctrl-exec-plugin-openwrt'/, 'the failure names it';
}
{
    my ($d, $apk) = make_apk(%apk_ok, arch => 'aarch64_generic', name => 'ctrl-exec-agent_9.9.9_x86_64.apk');
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, 'apk check fails when the file name and the metadata disagree on the architecture';
    like $out, qr/named for another version or architecture/, 'the failure says so';
}
{
    my ($d, $apk) = make_apk(%apk_ok, exe => undef);
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, 'apk check fails when the package has no executor';
    like $out, qr{lacks usr/sbin/ctrl-exec-executor}, 'the failure names the missing executor';

    ($d, $apk) = make_apk(%apk_ok, exe => "#!/bin/sh\n");
    ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, 'apk check fails when the executor is not an ELF binary';
    like $out, qr/not an executable ELF binary/, 'the failure says so';
}
for my $s (sort keys %all_scripts) {
    my %s = %all_scripts;
    delete $s{$s};
    my ($d, $apk) = make_apk(%apk_ok, scripts => \%s);
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, "apk check fails when the $s script is missing";
    like $out, qr/has no \Q$s\E script/, 'the failure names the script';
}
for my $c (['no file list', undef], ['a file list without the init scripts', "/usr/bin/ctrl-exec-agent\n"]) {
    my ($what, $list) = @$c;
    my ($d, $apk) = make_apk(%apk_ok, list => $list);
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, "apk check fails with $what (OpenWrt would not start the services)";
    like $out, qr{no lib/apk/packages/ctrl-exec-agent\.list naming its init scripts}, 'the failure says why it matters';
}
{
    my ($d, $apk) = make_apk(%apk_ok);
    fake_read_apk($d, 1);
    my ($rc, $out) = run_bash($d, "check_apk '$apk' 9.9.9");
    isnt $rc, 0, 'apk check fails when the package cannot be read';
    like $out, qr/is not a readable \.apk/, 'and says so';
}

# --- build_openwrt: tooling missing skips, a failed build stops the cut ---
# $make: 0 nothing, 1 the .ipk and the .apk, 'ipk' the .ipk only.
sub with_builder {
    my ($exit, $make) = @_;
    my $d = tempdir(DIR => $tmp);
    make_path("$d/openwrt", "$d/dist");
    my $body = "#!/bin/bash\necho 'builder ran'\n";
    if ($make) {
        my (undef, $ipk) = make_ipk(version => '9.9.9', arch => 'x86_64', exe => $elf);
        $body .= "cp '$ipk' \"\$2/\"\n";
    }
    if ($make && $make ne 'ipk') {
        # The fake .apk and its dump go straight into dist/, as the build
        # would leave the package there.
        make_apk(%apk_ok, dir => $d);
        fake_read_apk($d);
    }
    spew("$d/openwrt/build-ipk.sh", $body . "exit $exit\n");
    return $d;
}
{
    my $d = with_builder(3);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9; echo "skipped=$OPENWRT_SKIPPED"');
    is $rc, 0, 'tooling missing (exit 3): the cut carries on' or diag $out;
    like $out, qr/WARN OpenWrt packages NOT built/, 'and warns that this release has no .ipk or .apk';
    like $out, qr/skipped=build tooling not here/, 'and the summary can say why';
}
{
    my $d = with_builder(1);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9');
    isnt $rc, 0, 'a failed build stops the cut';
    like $out, qr/OpenWrt package build failed/, 'and says so';
}
{
    my $d = with_builder(0, 1);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9');
    is $rc, 0, 'a good build passes the release check' or diag $out;
    like $out, qr/Release check: ctrl-exec-agent_9\.9\.9_x86_64\.ipk/, 'the check ran on the built package';
    like $out, qr/Release check: ctrl-exec-agent_9\.9\.9_x86_64\.apk/, 'and on the built .apk';
}
{
    my $d = with_builder(0);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9');
    isnt $rc, 0, 'a build that leaves no .ipk stops the cut';
}
{
    my $d = with_builder(0, 'ipk');
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9');
    isnt $rc, 0, 'a build that leaves no .apk stops the cut';
    like $out, qr/no ctrl-exec-agent_9\.9\.9_\*\.apk/, 'and names the missing .apk';
}
like $mr, qr/^\s+--no-openwrt\)\n\s+BUILD_OPENWRT=0/m, '--no-openwrt skips the package';
like $mr, qr/ctrl-exec-agent_"\$\{VERSION\}"_\*\.ipk \\\n/, 'a dry run removes the .ipk it built';
like $mr, qr/ctrl-exec-agent_"\$\{VERSION\}"_\*\.apk \\\n/, 'and the .apk';
like $mr, qr/git add "\$DIST_DIR"\/ctrl-exec-agent_"\$\{VERSION\}"_\*\.apk /, 'the release commit carries the .apk';

# --- the .apk's scripts (T-129): OpenWrt 25.12's own, in the .ipk's order ---
{
    my $pi = slurp("$root/openwrt/apk-post-install");
    my @order = map { index($pi, $_) } ('export pkgname="ctrl-exec-agent"', "\nadd_group_and_user\n",
        '. ./99-ctrl-exec-agent', "\n\@POSTINST_PKG\@\n", "\ndefault_postinst\n", 'doctor --brief');
    ok !(grep { $_ < 0 } @order), 'apk post-install: pkgname, the user, the firewall rule, postinst-pkg, default_postinst, doctor'
        or diag "@order";
    is_deeply \@order, [sort { $a <=> $b } @order], 'apk post-install: in that order (the .ipk\'s: rule, postinst-pkg, services)';
    like $pi, qr/^\(\n\@POSTINST_PKG\@\n\)$/m, 'apk post-install: postinst-pkg is inlined in a subshell, as default_postinst sources it';
    like $pi, qr/\[ "\$\{PKG_UPGRADE\}" = "1" \]/, 'apk post-install: doctor only after an upgrade';
    my $pd = slurp("$root/openwrt/apk-pre-deinstall");
    like $pd, qr/^export pkgname="ctrl-exec-agent"\n(?:#[^\n]*\n|if [^\n]*\n[^\n]*\nfi\n)*default_prerm$/m, 'apk pre-deinstall: OpenWrt\'s default_prerm for the package';
    my $b = slurp("$root/openwrt/build-ipk.sh");
    for my $s (qw(post-install post-upgrade pre-deinstall pre-upgrade)) {
        like $b, qr{--script $s:/in/scripts/$s}, "build-ipk.sh puts the $s script in the .apk";
    }
    like $b, qr/^sed '1a export PKG_UPGRADE=1' "\$A\/scripts\/post-install" > "\$A\/scripts\/post-upgrade"$/m,
        'post-upgrade is post-install with PKG_UPGRADE=1';
    like $b, qr/^sed '1a export PKG_UPGRADE=1' "\$A\/scripts\/pre-deinstall" > "\$A\/scripts\/pre-upgrade"$/m,
        'pre-upgrade is pre-deinstall with PKG_UPGRADE=1';
    like $b, qr{lib/apk/packages/\$PKG\.rusers}, 'the .apk carries the service user for add_group_and_user';
    like $b, qr{lib/apk/packages/\$PKG\.list}, 'and the file list default_postinst reads';
}

# --- the procd init scripts are templates ---
for my $t ([ 'ctrl-exec-agent', qr{^AGENT_BIN="/usr/bin/ctrl-exec-agent"$}m ],
           [ 'ctrl-exec-executor', qr{^EXECUTOR_BIN="/usr/sbin/ctrl-exec-executor"$}m ]) {
    my ($svc, $want) = @$t;
    my $out = `sh $root/etc/systemd/render-unit /usr/bin /usr/sbin $root/etc/$svc.init`;
    is $? >> 8, 0, "$svc.init renders";
    like $out, $want, "$svc.init names the packaged path";
    unlike $out, qr/\@[A-Z]+\@/, "$svc.init has no placeholder left";
}
{
    my $out = `sh $root/etc/systemd/render-unit /usr/local/bin /usr/local/sbin $root/etc/ctrl-exec-agent.init`;
    like $out, qr{^AGENT_BIN="/usr/local/bin/ctrl-exec-agent"$}m,
        'the tarball install renders the agent init with /usr/local/bin, as before';
}
my $ex = slurp("$root/etc/ctrl-exec-executor.init");
like $ex, qr{serve "\$SOCKET_DIR/exec\.sock" \\\n\s+"\$AGENT_CONF" "\$SCRIPTS_CONF" "\$AGENT_USER"},
    'the executor serves the socket, configs and peer user the systemd unit names';
like $ex, qr{^SOCKET_DIR="/run/ctrl-exec-agent"$}m, 'at the path agent.conf.example names';
like slurp("$root/etc/agent.conf.example"), qr{^executor_socket = /run/ctrl-exec-agent/exec\.sock$}m,
    'agent.conf.example names that socket';

# --- install.sh ---
my $inst = slurp("$root/install.sh");
like $inst, qr{render-unit" "\$BIN_DIR" "\$SBIN_DIR" \\\n\s+"\$SOURCE_DIR/etc/ctrl-exec-agent\.init" "\$init_script"},
    'install.sh renders the procd init script from the template';
$inst =~ /^\s*cat > "\$LIB_DIR\/JSON\.pm" << 'EOF'\n(.*?)^EOF$/ms or die 'no JSON shim in install.sh';
is slurp("$root/openwrt/JSON.pm"), $1, "the package's JSON shim is install.sh's";
unlike $inst, qr/\["JSON::PP"\]="perl-json"/, 'no OpenWrt map names perl-json (not in the 24.10 feeds)';
like $inst, qr/OpenWrt 25\.12 and later \(apk\), OpenWrt 24\.10 and older \(opkg\)/,
    'install.sh names 24.10 as an opkg release';
unlike $inst, qr/OpenWrt 23\.x and older \(opkg\)/, 'the old text is gone';

# --- the 7443 firewall rule: added disabled, no source, never over an existing one ---
# (owner ruling 01/12/2026; the container check runs the package's on OpenWrt)
my %want_rule = (name => "'Allow-ctrl-exec-agent'", src => "'wan'", proto => "'tcp'",
                 dest_port => "'7443'", target => "'ACCEPT'", enabled => "'0'");
sub rule_sets {
    my ($text) = @_;
    my %got = $text =~ /^(?:uci )?set firewall\.ctrl_exec_agent\.(\w+)=(\S+)$/mg;
    return \%got;
}
{
    my $pkg = slurp("$root/openwrt/firewall.uci-defaults");
    is_deeply rule_sets($pkg), \%want_rule, 'package: the rule is tcp 7443 from wan, enabled=0';
    unlike $pkg =~ s/^#.*\n//mgr, qr/src_ip/, 'package: no src_ip (outside comments)';
    like $pkg, qr/^set firewall\.ctrl_exec_agent=rule$/m, 'package: the named section ctrl_exec_agent';
    like $pkg, qr/^\[ "\$\{PKG_UPGRADE\}" = "1" \] && exit 0$/m, 'package: never added on an upgrade';
    like $pkg, qr/^uci -q show firewall \| grep -q "\\\.name='Allow-ctrl-exec-agent'" && exit 0$/m,
        'package: never added beside an existing rule of that name';
    like $pkg, qr/^has_wan_zone \|\| exit 0$/m, 'package: added only when a wan zone exists (fw4 rejects src wan without one)';
    like $pkg, qr/=zone\$/m, 'package: a wan ZONE, a section of type zone';

    $inst =~ /^install_openwrt_firewall\(\) \{\n(.*?)^\}\n\n# --- executor build/ms or die 'no install_openwrt_firewall';
    my $fw = $1;
    is_deeply rule_sets($fw), \%want_rule, 'install.sh: the same rule, enabled=0';
    unlike $fw, qr/src_ip|fw4 restart/, 'install.sh: no src_ip, no firewall restart';
}
# install.sh, run against a stub uci: an existing rule is left alone; otherwise
# the disabled rule is written and applied.
sub fw_run {
    my ($existing, $wan) = @_;
    $wan //= 1;
    my $pkg = $_[2];    # run openwrt/firewall.uci-defaults instead of install.sh's function
    my $r = tempdir(DIR => $tmp);
    make_path("$r/pathbin", "$r/uci-defaults");
    for my $t (qw(bash sh sed grep cat chmod rm echo dirname basename readlink tr head id mkdir)) {
        for my $d (qw(/usr/bin /bin)) { if (-x "$d/$t") { symlink "$d/$t", "$r/pathbin/$t"; last } }
    }
    my $show = $existing ? "firewall.\@rule[3].name='Allow-ctrl-exec-agent'\nfirewall.\@rule[3].enabled='1'" : '';
    # $wan: 1 a wan zone; 0 none; 'rule' no zone, but a rule named wan
    $show .= "\nfirewall.\@zone[1]=zone\nfirewall.\@zone[1].name='wan'" if $wan && $wan ne 'rule';
    $show .= "\nfirewall.\@rule[5]=rule\nfirewall.\@rule[5].name='wan'" if $wan && $wan eq 'rule';
    spew("$r/pathbin/uci", "#!/bin/sh\necho \"uci \$*\" >> '$r/calls'\n"
        . "[ \"\$2\" = show ] && printf '%s\\n' \"$show\"\nexit 0\n");
    chmod 0755, "$r/pathbin/uci";
    spew("$r/run.sh", $pkg ? qq{. "$root/openwrt/firewall.uci-defaults"\n}
        : qq{set -euo pipefail\nsource "$root/install.sh"\nUCI_DEFAULTS_DIR="$r/uci-defaults"\ninstall_openwrt_firewall\n});
    local $ENV{PATH} = "$r/pathbin";
    my $out = `$r/pathbin/bash $r/run.sh 2>&1`;
    return ($? >> 8, $out, slurp("$r/calls"), $r);
}
{
    my ($rc, $out, $calls, $r) = fw_run(1);
    is $rc, 0, 'install.sh with an existing rule: exit 0' or diag $out;
    like $out, qr/Allow-ctrl-exec-agent already exists - left as it is/, 'it says the rule is kept';
    unlike $calls, qr/uci (set|add|delete|commit)/, 'and changes nothing in uci';
    ok !-e "$r/uci-defaults/99-ctrl-exec-agent", 'and writes no uci-defaults script';

    ($rc, $out, $calls) = fw_run(0);
    is $rc, 0, 'install.sh with no rule: exit 0' or diag $out;
    like $calls, qr/^uci set firewall\.ctrl_exec_agent\.enabled=0$/m, 'it adds the rule with enabled=0';
    unlike $calls, qr/src_ip/, 'with no src_ip';
    like $calls, qr/^uci commit firewall$/m, 'and commits it';
    like $out, qr/added, disabled/, 'and says it is disabled';

    # A router with no wan zone: no rule, nothing changed, and it says why.
    ($rc, $out, $calls, $r) = fw_run(0, 0);
    is $rc, 0, 'install.sh with no wan zone: exit 0' or diag $out;
    unlike $calls, qr/uci (set|add|delete|commit)/, 'it changes nothing in uci';
    ok !-e "$r/uci-defaults/99-ctrl-exec-agent", 'and writes no uci-defaults script';
    like $out, qr/no wan zone/, 'and says there is no wan zone';

    # A rule named wan is not a zone: still no rule.
    ($rc, $out, $calls, $r) = fw_run(0, 'rule');
    is $rc, 0, 'install.sh with only a rule named wan: exit 0' or diag $out;
    unlike $calls, qr/uci (set|add|delete|commit)/, 'it changes nothing in uci';
    ok !-e "$r/uci-defaults/99-ctrl-exec-agent", 'and writes no uci-defaults script';
    like $out, qr/no wan zone/, 'and says there is no wan zone';

    # The package's script: zone -> the rule; none, or a rule named wan -> nothing.
    for my $c (['a wan zone', 1, 1], ['no zone', 0, 0], ['only a rule named wan', 'rule', 0]) {
        my ($name, $wan, $added) = @$c;
        ($rc, $out, $calls) = fw_run(0, $wan, 1);
        is $rc, 0, "package script, $name: exit 0" or diag $out;
        if ($added) { like $calls, qr/^uci -q batch$/m, "package script, $name: the rule is added" }
        else         { unlike $calls, qr/uci -q batch/,  "package script, $name: no rule" }
    }
}
like $inst, qr/uci add_list firewall\.ctrl_exec_agent\.src_ip='192\.0\.2\.0\/24'.*uci set firewall\.ctrl_exec_agent\.enabled='1'/s,
    'install.sh next steps say how to limit and enable the rule';
like slurp("$root/openwrt/postinst-pkg"), qr/uci set firewall\.ctrl_exec_agent\.enabled='1'/,
    'the package says how to enable it';

# --- a package baked into an image sets itself up at first boot (T-136) ---
{
    my $pp = slurp("$root/openwrt/postinst-pkg");
    like $pp, qr/^\[ -n "\$\{IPKG_INSTROOT\}" \] && exit 0$/m, 'postinst-pkg does nothing under IPKG_INSTROOT';
    like $pp, qr{^sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup$}m, 'and otherwise runs the shared setup routine';
    my $su = slurp("$root/openwrt/agent-setup");
    like $su, qr/^\[ -n "\$\{IPKG_INSTROOT\}" \] && exit 0$/m, 'the setup routine never runs against an image root';
    unlike $su, qr/^[^#\n]*\buci\b/m, 'and runs no uci command';
    my $fb = slurp("$root/openwrt/setup.uci-defaults");
    like $fb, qr{^sh /usr/lib/ctrl-exec/ctrl-exec-agent-setup$}m, 'the first-boot script runs the same routine';
    my $b = slurp("$root/openwrt/build-ipk.sh");
    like $b, qr{^cp "\$HERE/setup\.uci-defaults" "\$R/etc/uci-defaults/98-ctrl-exec-agent-setup"$}m,
        'build-ipk.sh ships the first-boot script as 98 (before the 99 firewall rule)';
    like $b, qr{^cp "\$HERE/agent-setup" "\$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup"$}m, 'and the setup routine';
    like $b, qr{"\$R/etc/uci-defaults/98-ctrl-exec-agent-setup" \\\n\s+"\$R/usr/lib/ctrl-exec/ctrl-exec-agent-setup" "\$R/usr/lib/ctrl-exec/ctrl-exec-agent-cron" \\}, 'both 0755';
    for my $f (qw(postinst-pkg agent-setup setup.uci-defaults)) {
        is system('sh', '-n', "$root/openwrt/$f"), 0, "openwrt/$f parses as sh";
    }
}

# --- the hourly adoption cron entry (T-151) ---
{
    my $cron = "$root/openwrt/agent-cron";
    my $ct   = "$tmp/crontab";
    my $run  = sub { my $o = `CTRL_EXEC_CRONTAB=$ct sh $cron $_[0] 2>&1`; return ($? >> 8, $o) };
    my $count = sub { my $c = slurp($ct); scalar(() = $c =~ /# ctrl-exec-agent-adopt$/mg) };
    is system('sh', '-n', $cron), 0, 'openwrt/agent-cron parses as sh';

    spew($ct, "0 3 * * * /bin/true\n# keep me\n");
    is(($run->('add'))[0], 0, 'add succeeds');
    is $count->(), 1, 'one adoption entry after the first add';
    ok index(slurp($ct), "17 * * * * /usr/bin/ctrl-exec-agent cert-staged && /etc/init.d/ctrl-exec-agent restart # ctrl-exec-agent-adopt\n") >= 0,
        'it runs hourly, restarting only when a certificate is staged';
    my $once = slurp($ct);
    $run->('add'); $run->('add');
    is slurp($ct), $once, 'adding again (an upgrade, the first-boot run) changes nothing';
    like $once, qr{^0 3 \* \* \* /bin/true\n# keep me\n}, 'the operator\'s lines are untouched';

    # A duplicate or a stale marker line is brought back to exactly one.
    spew($ct, $once . "30 * * * * old command # ctrl-exec-agent-adopt\n");
    $run->('add');
    is $count->(), 1, 'a second marked line is collapsed to one';
    like slurp($ct), qr{^0 3 \* \* \* /bin/true$}m, '... other lines kept';

    $run->('remove');
    is $count->(), 0, 'remove takes the entry out';
    is slurp($ct), "0 3 * * * /bin/true\n# keep me\n", '... and only it';
    $run->('remove');
    is slurp($ct), "0 3 * * * /bin/true\n# keep me\n", 'removing again changes nothing';

    unlink $ct;
    $run->('add');
    is $count->(), 1, 'add creates a missing crontab';
    $run->('remove');
    is $count->(), 0, 'and remove leaves it without the entry';
    isnt(($run->('bogus'))[0], 0, 'an unknown argument is refused');

    like slurp("$root/openwrt/agent-setup"), qr{^sh /usr/lib/ctrl-exec/ctrl-exec-agent-cron add}m,
        'the setup (install, upgrade, first boot) adds the entry';
    for my $f (qw(prerm apk-pre-deinstall)) {
        like slurp("$root/openwrt/$f"),
            qr{PKG_UPGRADE\}" != "1" \]; then\n\s+sh /usr/lib/ctrl-exec/ctrl-exec-agent-cron remove}, "$f removes it on removal, not on upgrade";
        is system('sh', '-n', "$root/openwrt/$f"), 0, "$f parses as sh";
    }
    my $b = slurp("$root/openwrt/build-ipk.sh");
    like $b, qr{^cp "\$HERE/agent-cron" "\$R/usr/lib/ctrl-exec/ctrl-exec-agent-cron"$}m, 'build-ipk.sh ships it';
    like $b, qr{"\$R/usr/lib/ctrl-exec/ctrl-exec-agent-cron" \\}, '... 0755';
    unlike slurp("$root/openwrt/keep.d"), qr/crontabs/, 'keep.d does not keep the crontab (the first-boot setup recreates the line)';
    like slurp("$root/docs/INSTALL.md"), qr/package installs (?:an|the) hourly/i, 'INSTALL says the package installs the entry';
    unlike slurp("$root/docs/INSTALL.md"), qr/Add a cron entry/, '... and no longer tells the operator to add one';
}

# --- the variant is named in one place ---
my $tc = slurp("$root/openwrt/target.conf");
like $tc, qr/^OWRT_ARCH=x86_64$/m, 'target.conf names the architecture';
like $tc, qr/^OWRT_TEST_IMAGE=openwrt\/rootfs:x86-64-24\.10\.4$/m, 'and the image the package is checked in';
like $tc, qr/^OWRT_APK_BUILD_IMAGE=alpine:3\.24$/m, 'the .apk builder: apk-tools 3 with mkpkg';
like $tc, qr/^OWRT_APK_TEST_IMAGE=openwrt\/rootfs:x86-64-25\.12\.6$/m, 'and the 25.12 image the .apk is checked in';
for my $f (qw(build-ipk.sh test-ipk.sh read-apk.sh test-apk.sh test-bake.sh)) {
    like slurp("$root/openwrt/$f"), qr{^source "\$HERE/target\.conf"$}m, "openwrt/$f reads target.conf";
}

done_testing;
