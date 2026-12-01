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
    'DRY_RUN=1', fn('check_ipk'), 'OPENWRT_SKIPPED=""', fn('build_openwrt');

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

# --- build_openwrt: tooling missing skips, a failed build stops the cut ---
sub with_builder {
    my ($exit, $make_ipk) = @_;
    my $d = tempdir(DIR => $tmp);
    make_path("$d/openwrt", "$d/dist");
    my $body = "#!/bin/bash\necho 'builder ran'\n";
    if ($make_ipk) {
        my (undef, $ipk) = make_ipk(version => '9.9.9', arch => 'x86_64', exe => $elf);
        $body .= "cp '$ipk' \"\$2/\"\n";
    }
    spew("$d/openwrt/build-ipk.sh", $body . "exit $exit\n");
    return $d;
}
{
    my $d = with_builder(3);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9; echo "skipped=$OPENWRT_SKIPPED"');
    is $rc, 0, 'tooling missing (exit 3): the cut carries on' or diag $out;
    like $out, qr/WARN OpenWrt package NOT built/, 'and warns that this release has no .ipk';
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
}
{
    my $d = with_builder(0);
    my ($rc, $out) = run_bash($d, 'build_openwrt dist 9.9.9');
    isnt $rc, 0, 'a build that leaves no .ipk stops the cut';
}
like $mr, qr/^\s+--no-openwrt\)\n\s+BUILD_OPENWRT=0/m, '--no-openwrt skips the package';
like $mr, qr/ctrl-exec-agent_"\$\{VERSION\}"_\*\.ipk \\\n/, 'a dry run removes the .ipk it built';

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

# --- the variant is named in one place ---
my $tc = slurp("$root/openwrt/target.conf");
like $tc, qr/^OWRT_ARCH=x86_64$/m, 'target.conf names the architecture';
like $tc, qr/^OWRT_TEST_IMAGE=openwrt\/rootfs:x86-64-24\.10\.4$/m, 'and the image the package is checked in';
for my $f (qw(build-ipk.sh test-ipk.sh)) {
    like slurp("$root/openwrt/$f"), qr{^source "\$HERE/target\.conf"$}m, "openwrt/$f reads target.conf";
}

done_testing;
