#!/usr/bin/perl
# t/release-tarball-src.t
#
# T-098 (R-039): the release tarball ships src/ctrl-exec-executor.c, the cut
# fails when it does not, the .sha256 files name the bare file so
# `sha256sum -c` works next to a downloaded tarball, and install.sh names a
# missing executor source as the problem (not a failed build).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path);

my $mr = "$Bin/../make-release.sh";
my $install_sh = "$Bin/../install.sh";
sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; <$fh> }
sub spew  { open(my $fh, '>', $_[0]) or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my $src = slurp($mr);
like $src, qr/^SHIP_DIRS=\(.*\bsrc\b.*\)/m, 'make-release.sh stages src/';
like $src, qr{\["src/ctrl-exec-executor\.c"\]="src/\$\{BRAND\}-exec-executor\.c"},
    'brand rebuild renames the executor source with the brand (install.sh names it after substitution)';

# Pull the two helper functions out of make-release.sh (running the script
# itself would cut a release).
sub fn {
    my ($name) = @_;
    $src =~ /^(\Q$name\E\(\) \{\n.*?^\})/ms or die "no function $name in make-release.sh";
    return $1;
}
my $helpers = join "\n", 'die() { echo "$*" >&2; exit 1; }', 'info() { echo "$*"; }',
    fn('write_checksum'), fn('check_tarball_version');

my $tmp = tempdir(CLEANUP => 1);
sub run_bash {
    my ($body) = @_;
    spew("$tmp/run.sh", "set -euo pipefail\n$helpers\n$body\n");
    my $out = `bash $tmp/run.sh 2>&1`;
    return ($? >> 8, $out);
}

# A staged tree like make-release.sh builds, with and without src/.
sub make_tarball {
    my ($dir, $with_src) = @_;
    my $name = 'ctrl-exec-9.9.9';
    make_path("$dir/stage/$name/lib");
    spew("$dir/stage/$name/VERSION", "9.9.9\n");
    spew("$dir/stage/$name/sbom.json",
         '{"metadata":{"component":{"version":"9.9.9"}}}');
    if ($with_src) {
        make_path("$dir/stage/$name/src");
        spew("$dir/stage/$name/src/ctrl-exec-executor.c", "int main(void){return 0;}\n");
    }
    make_path("$dir/dist");
    system('tar', '-czf', "$dir/dist/$name.tar.gz", '-C', "$dir/stage", $name) == 0 or die;
    return "$dir/dist/$name.tar.gz";
}

# --- the release check ---
{
    my $d = "$tmp/with";   make_path($d);
    my $tb = make_tarball($d, 1);
    my ($rc, $out) = run_bash("check_tarball_version '$tb' 9.9.9");
    is $rc, 0, 'check passes when the tarball has src/ctrl-exec-executor.c' or diag $out;

    my $e = "$tmp/without"; make_path($e);
    my $tb2 = make_tarball($e, 0);
    ($rc, $out) = run_bash("check_tarball_version '$tb2' 9.9.9");
    isnt $rc, 0, 'check fails when the tarball lacks the executor source';
    like $out, qr{lacks src/ctrl-exec-executor\.c}, 'the failure names the missing file';

    # --- the checksum file verifies with sha256sum -c from the download folder ---
    ($rc, $out) = run_bash("write_checksum '$tb'");
    is $rc, 0, 'write_checksum runs' or diag $out;
    like slurp("$tb.sha256"), qr/^[0-9a-f]{64}  ctrl-exec-9\.9\.9\.tar\.gz\n\z/,
        'checksum file names the bare file name';
    my $dl = "$tmp/download"; make_path($dl);
    system('cp', $tb, "$tb.sha256", $dl) == 0 or die;
    my $v = `cd $dl && sha256sum -c ctrl-exec-9.9.9.tar.gz.sha256 2>&1`;
    is $? >> 8, 0, 'sha256sum -c passes in the folder the files were copied to' or diag $v;
}

# --- install.sh: a missing source is named as such ---
{
    my $r = tempdir(CLEANUP => 1);
    make_path("$r/sbin", "$r/etc", "$r/tree/src", "$r/pathbin");
    for my $t (qw(bash sh sed grep cat mkdir chmod dirname basename tr head id rm cp mv ln env echo printf)) {
        for my $dd (qw(/usr/bin /bin)) { if (-x "$dd/$t") { symlink "$dd/$t", "$r/pathbin/$t"; last } }
    }
    # a gcc that would succeed: proves the missing file is caught before any compile
    spew("$r/pathbin/gcc", "#!/bin/sh\nexit 0\n"); chmod 0755, "$r/pathbin/gcc";
    my $example = slurp("$Bin/../etc/agent.conf.example");
    spew("$r/etc/agent.conf", $example);
    my $script = <<"END";
set -euo pipefail
source "$install_sh"
SOURCE_DIR="$r/tree"
SBIN_DIR="$r/sbin"
SYSTEMD_DIR="$r/systemd"
AGENT_CONF_DIR="$r/etc"
HAS_SYSTEMD=false
PKG_MGR=apt
SUDO_CMD=sudo
build_executor
settle_executor_conf "\$AGENT_CONF_DIR/agent.conf" new
print_executor_notice
END
    spew("$r/run.sh", $script);
    local $ENV{PATH} = "$r/pathbin";
    my $out = `$r/pathbin/bash $r/run.sh 2>&1`;
    is $? >> 8, 0, 'missing source: install carries on' or diag $out;
    like $out, qr{Missing: the executor source file \S+/src/ctrl-exec-executor\.c}, 'notice names the missing source file';
    unlike $out, qr/a working build of/, 'notice does not blame the build';
    unlike $out, qr/apt-get install gcc libcap-dev/, 'notice does not tell the operator to install gcc/libcap-dev';
    like $out, qr{sudo \./install\.sh --agent}, 'notice still says to re-run';
    unlike slurp("$r/etc/agent.conf"), qr/^executor_socket\s*=/m, 'new agent.conf has executor_socket commented out';
    ok !-e "$r/sbin/ctrl-exec-executor", 'no executor installed';
}

done_testing;
