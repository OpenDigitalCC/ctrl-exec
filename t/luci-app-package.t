#!/usr/bin/perl
# t/luci-app-package.t
#
# T-140 (R-066): the luci-app-ctrl-exec package and its release check. The .ipk
# is built for real by openwrt/build-luci.sh --ipk-only (no docker); the
# release check of make-release.sh (check_luci_ipk) passes it and fails each
# fault made in it afterwards: another version, architecture, name or
# dependencies, a missing or non-executable backend, an ACL with a write
# section, a postinst that does not reload rpcd. When docker and the apk
# builder image are here the .apk is built and read for real too
# (check_luci_apk through openwrt/read-apk.sh).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path remove_tree);

my $root = "$Bin/..";
plan skip_all => 'needs a source checkout (make-release.sh, openwrt/)'
    unless -f "$root/make-release.sh" && -f "$root/openwrt/build-luci.sh";
sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; <$fh> }
sub spew  { open(my $fh, '>', $_[0]) or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my $mr = slurp("$root/make-release.sh");
sub fn {
    my ($name) = @_;
    $mr =~ /^(\Q$name\E\(\) \{\n.*?^\})/ms or die "no function $name in make-release.sh";
    return $1;
}
my $helpers = join "\n",
    'die() { echo "$*" >&2; exit 1; }', 'info() { echo "$*"; }',
    fn('_luci_files_ok'), fn('check_luci_ipk'), fn('check_luci_apk'), fn('build_luci'),
    'DRY_RUN=1';

my $tmp = tempdir(CLEANUP => 1);
sub run_bash {
    my ($body) = @_;
    spew("$tmp/run.sh", "set -euo pipefail\ncd '$root'\n$helpers\n$body\n");
    my $out = `bash $tmp/run.sh 2>&1`;
    return ($? >> 8, $out);
}

# --- the build ---
my $dist = "$tmp/dist";
my $out = `bash $root/openwrt/build-luci.sh --ipk-only 9.9.9 $dist 2>&1`;
is $? >> 8, 0, 'build-luci.sh --ipk-only builds' or diag $out;
my $ipk = "$dist/luci-app-ctrl-exec_9.9.9_all.ipk";
ok -f $ipk, 'the .ipk is named luci-app-ctrl-exec_<version>_all.ipk';
like slurp("$ipk.sha256"), qr/^[0-9a-f]{64}  luci-app-ctrl-exec_9\.9\.9_all\.ipk$/, 'its .sha256 names the bare file';
is system("cd $dist && sha256sum -c luci-app-ctrl-exec_9.9.9_all.ipk.sha256 >/dev/null 2>&1"), 0, 'and matches it';

# Unpack to a work tree: $w/outer (debian-binary, control.tar.gz, data.tar.gz),
# $w/control and $w/data.
sub unpack_ipk {
    my ($src) = @_;
    my $w = tempdir(DIR => $tmp);
    make_path("$w/outer", "$w/control", "$w/data");
    system('tar', '-xzf', $src, '-C', "$w/outer") == 0 or die;
    system('tar', '-xzf', "$w/outer/control.tar.gz", '-C', "$w/control") == 0 or die;
    system('tar', '-xzf', "$w/outer/data.tar.gz", '-C', "$w/data") == 0 or die;
    return $w;
}
sub repack {
    my ($w, $name) = @_;
    system('tar', '-czf', "$w/outer/control.tar.gz", '-C', "$w/control", '.') == 0 or die;
    system('tar', '-czf', "$w/outer/data.tar.gz", '-C', "$w/data", '.') == 0 or die;
    make_path("$w/dist");
    system('tar', '-czf', "$w/dist/$name", '-C', "$w/outer", './debian-binary', './data.tar.gz', './control.tar.gz') == 0 or die;
    return "$w/dist/$name";
}
sub mutated {
    my ($mut, $name) = @_;
    my $w = unpack_ipk($ipk);
    $mut->($w);
    return repack($w, $name // 'luci-app-ctrl-exec_9.9.9_all.ipk');
}

# --- what the package holds ---
{
    my $w = unpack_ipk($ipk);
    my $ctl = slurp("$w/control/control");
    like $ctl, qr/^Package: luci-app-ctrl-exec$/m, 'control: the package name';
    like $ctl, qr/^Version: 9\.9\.9$/m, 'control: the version';
    like $ctl, qr/^Architecture: all$/m, 'control: architecture all';
    like $ctl, qr/^Depends: ctrl-exec-agent, luci-base/m, 'control: depends on the agent package and luci-base';
    for my $f (qw(usr/libexec/rpcd/luci.ctrl-exec usr/share/rpcd/acl.d/luci-app-ctrl-exec.json
                  usr/share/luci/menu.d/luci-app-ctrl-exec.json
                  www/luci-static/resources/view/ctrl-exec/status.js)) {
        ok -f "$w/data/$f", "data: $f";
    }
    ok -x "$w/data/usr/libexec/rpcd/luci.ctrl-exec", 'the backend is executable';
    my @files = split /\n/, `cd $w/data && find . -type f | sort`;
    is scalar(@files), 4, 'the package holds those four files and nothing else';
    like slurp("$w/control/postinst"), qr{^\[ -n "\$\{IPKG_INSTROOT\}" \] && exit 0$}m, 'postinst does nothing in an image build';
    like slurp("$w/control/postinst"), qr{/etc/init\.d/rpcd reload}, 'postinst reloads rpcd';
    like slurp("$w/control/postinst"), qr{rm -rf /tmp/luci-indexcache\* /tmp/luci-modulecache}, 'postinst clears the LuCI caches';
    like slurp("$w/control/postrm"), qr{/etc/init\.d/rpcd reload}, 'postrm reloads rpcd';
}

# --- the release check of the .ipk ---
{
    my ($rc, $o) = run_bash("check_luci_ipk '$ipk' 9.9.9");
    is $rc, 0, 'check passes the real package' or diag $o;
    like $o, qr/luci-app-ctrl-exec_9\.9\.9_all\.ipk is version 9\.9\.9 \(all\), depends on the agent and luci-base/, 'it says what it verified';
    ($rc, $o) = run_bash("check_luci_ipk '$ipk' 9.9.10");
    isnt $rc, 0, 'fails when the version is not the release version';
    like $o, qr/has Version '9\.9\.9', expected '9\.9\.10'/, 'and names both';
}
my @faults = (
    ['another architecture', sub { my $w = shift; my $c = slurp("$w/control/control"); $c =~ s/^Architecture: all/Architecture: x86_64/m; spew("$w/control/control", $c) }, qr/Architecture 'x86_64', expected 'all'/],
    ['another name',         sub { my $w = shift; my $c = slurp("$w/control/control"); $c =~ s/^Package: .*/Package: other/m; spew("$w/control/control", $c) }, qr/Package 'other'/],
    ['no agent dependency',  sub { my $w = shift; my $c = slurp("$w/control/control"); $c =~ s/^Depends: .*/Depends: luci-base/m; spew("$w/control/control", $c) }, qr/Depends is 'luci-base'/],
    ['no luci-base dependency', sub { my $w = shift; my $c = slurp("$w/control/control"); $c =~ s/^Depends: .*/Depends: ctrl-exec-agent/m; spew("$w/control/control", $c) }, qr/Depends is 'ctrl-exec-agent'/],
    ['no backend',           sub { my $w = shift; unlink "$w/data/usr/libexec/rpcd/luci.ctrl-exec" }, qr{lacks usr/libexec/rpcd/luci\.ctrl-exec}],
    ['a backend that is not executable', sub { my $w = shift; chmod 0644, "$w/data/usr/libexec/rpcd/luci.ctrl-exec" }, qr/not executable/],
    ['no ACL',               sub { my $w = shift; unlink "$w/data/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json" }, qr{lacks usr/share/rpcd/acl\.d}],
    ['no menu',              sub { my $w = shift; unlink "$w/data/usr/share/luci/menu.d/luci-app-ctrl-exec.json" }, qr{lacks usr/share/luci/menu\.d}],
    ['no view',              sub { my $w = shift; unlink "$w/data/www/luci-static/resources/view/ctrl-exec/status.js" }, qr{lacks www/luci-static}],
    ['an ACL with a write section', sub { my $w = shift; my $f = "$w/data/usr/share/rpcd/acl.d/luci-app-ctrl-exec.json"; my $c = slurp($f); $c =~ s/"read"/"write": { "ubus": { "luci.ctrl-exec": [ "status" ] } },\n\t\t"read"/; spew($f, $c) }, qr/ACL with a write section/],
    ['a postinst that does not reload rpcd', sub { my $w = shift; spew("$w/control/postinst", "#!/bin/sh\nexit 0\n"); chmod 0755, "$w/control/postinst" }, qr/does not reload rpcd/],
);
for my $f (@faults) {
    my ($what, $mut, $re) = @$f;
    my $bad = mutated($mut);
    my ($rc, $o) = run_bash("check_luci_ipk '$bad' 9.9.9");
    isnt $rc, 0, "check fails for $what";
    like $o, $re, "... and says why ($what)";
}
{
    my $bad = mutated(sub { }, 'luci-app-ctrl-exec_9.9.9_x86_64.ipk');
    my ($rc, $o) = run_bash("check_luci_ipk '$bad' 9.9.9");
    isnt $rc, 0, 'check fails when the file name is not the _all name';
}

# --- the .apk, for real, when docker and the builder image are here ---
SKIP: {
    skip 'docker or the apk builder image is not here', 9
        unless system('docker info >/dev/null 2>&1') == 0
            && slurp("$root/openwrt/target.conf") =~ /^OWRT_APK_BUILD_IMAGE=(\S+)/m
            && system("docker image inspect $1 >/dev/null 2>&1") == 0;
    my $d2 = "$tmp/dist2";
    my $o = `bash $root/openwrt/build-luci.sh 9.9.9 $d2 2>&1`;
    is $? >> 8, 0, 'build-luci.sh builds the .apk too' or diag $o;
    my $apk = "$d2/luci-app-ctrl-exec_9.9.9_all.apk";
    ok -f $apk && -f "$apk.sha256", 'the .apk and its .sha256 are there';
    my ($rc, $out) = run_bash("check_luci_apk '$apk' 9.9.9");
    is $rc, 0, 'the apk check passes the real package' or diag $out;
    like $out, qr/luci-app-ctrl-exec_9\.9\.9_all\.apk is version 9\.9\.9 \(noarch\)/, 'it says what it verified';
    ($rc, $out) = run_bash("check_luci_apk '$apk' 9.9.10");
    isnt $rc, 0, 'the apk check fails when the version is not the release version';
    like $out, qr/has version '9\.9\.9', expected '9\.9\.10'/, 'and names both';

    # build_luci, the glue make-release.sh calls: builds, checks both packages
    # and (a real cut, not a dry run) prunes the other versions' artefacts.
    my $d3 = "$tmp/dist3";
    make_path($d3);
    spew("$d3/luci-app-ctrl-exec_0.0.1_all.ipk", 'old');
    spew("$d3/luci-app-ctrl-exec_0.0.1_all.apk.sha256", 'old');
    spew("$d3/ctrl-exec-agent_0.0.1_x86_64.ipk", 'the agent\'s, left alone');
    ($rc, $out) = run_bash("DRY_RUN=0; build_luci '$d3' 9.9.9");
    is $rc, 0, 'build_luci builds and checks both packages' or diag $out;
    like $out, qr/Pruned 2 stale luci-app-ctrl-exec artefact/, 'and prunes the other versions\' packages';
    ok -f "$d3/ctrl-exec-agent_0.0.1_x86_64.ipk" && !-e "$d3/luci-app-ctrl-exec_0.0.1_all.ipk", '... only its own';
}

done_testing;

