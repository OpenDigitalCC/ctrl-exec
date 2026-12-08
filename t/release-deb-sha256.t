#!/usr/bin/perl
# t/release-deb-sha256.t
#
# T-131: make-release.sh writes a .sha256 beside each .deb (bare file name, so
# `sha256sum -c` works where the package was downloaded), as it does for the
# .ipk and .apk, and the list of them all, ctrl-exec_<version>_debs.sha256.
# The hashes are what ctrl-exec-self-upgrade --sha256 takes. Stale-version
# checksum files are pruned with the debs, and the release commits them.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path);

my $mr = $ENV{MAKE_RELEASE} // "$Bin/../make-release.sh";
sub slurp { open(my $fh, '<', $_[0]) or return ''; local $/; <$fh> }
sub spew  { open(my $fh, '>', $_[0]) or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my $src = slurp($mr);
sub fn {
    my ($name) = @_;
    $src =~ /^(\Q$name\E\(\) \{\n.*?^\})/ms or return '';
    return $1;
}
my $f = fn('write_deb_checksums');
ok $f, 'make-release.sh has write_deb_checksums' or BAIL_OUT('no write_deb_checksums');
like fn('build_debs'), qr/^\s*write_deb_checksums "\$dist" "\$version"$/m, 'build_debs calls it';

my $t = tempdir(CLEANUP => 1);
my $dist = "$t/dist";
make_path($dist);
spew("$dist/ctrl-exec-common_9.9.9_all.deb", "common\n");
spew("$dist/ctrl-exec-agent_9.9.9_amd64.deb", "agent\n");
spew("$dist/ctrl-exec-dispatcher_9.9.9_all.deb", "dispatcher\n");
spew("$dist/ctrl-exec-agent_9.9.8_amd64.deb", "old\n");
spew("$t/run.sh", join "\n", 'set -euo pipefail', 'info() { echo "$*"; }',
     fn('write_checksum'), $f, "write_deb_checksums '$dist' 9.9.9", '');
my $out = `bash '$t/run.sh' 2>&1`;
is $?, 0, 'write_deb_checksums runs' or diag $out;

for my $p (qw(common_9.9.9_all agent_9.9.9_amd64 dispatcher_9.9.9_all)) {
    my $deb = "ctrl-exec-$p.deb";
    my $sum = slurp("$dist/$deb.sha256");
    like $sum, qr/^[0-9a-f]{64}  \Q$deb\E\n\z/, "$deb.sha256: hash and bare name";
}
ok !-e "$dist/ctrl-exec-agent_9.9.8_amd64.deb.sha256", 'another version is not summed';
my $list = slurp("$dist/ctrl-exec_9.9.9_debs.sha256");
is scalar(() = $list =~ /^[0-9a-f]{64}  ctrl-exec-[a-z]+_9\.9\.9_[a-z0-9]+\.deb$/mg), 3, 'the list names the three debs';
my $check = `cd '$dist' && sha256sum -c ctrl-exec_9.9.9_debs.sha256 2>&1`;
is $?, 0, 'sha256sum -c of the list passes in the folder' or diag $check;

like $src, qr/"\$dist"\/ctrl-exec\*\.deb\.sha256 \\\n\s*"\$dist"\/ctrl-exec_\*_debs\.sha256/, 'stale checksum files are pruned with the debs';
like $src, qr/git add "\$DIST_DIR"\/ctrl-exec\*_"\$\{VERSION\}"_\*\.deb \\\n\s*"\$DIST_DIR"\/ctrl-exec\*_"\$\{VERSION\}"_\*\.deb\.sha256 "\$DIST_DIR"\/ctrl-exec_"\$\{VERSION\}"_debs\.sha256/,
    'the release commits them';
like $src, qr/"\$DIST_DIR"\/ctrl-exec\*_"\$\{VERSION\}"_\*\.deb\.sha256 \\\n\s*"\$DIST_DIR"\/ctrl-exec_"\$\{VERSION\}"_debs\.sha256 \\/,
    'a dry run removes them';

done_testing;
