#!/usr/bin/perl
# t/self-upgrade-package.t
#
# T-131: ctrl-exec-self-upgrade ships in the agent package, at
# /usr/lib/ctrl-exec/ctrl-exec-self-upgrade, and is never enabled by it (no
# scripts.conf entry); the postinst creates /var/lib/ctrl-exec-upgrade (and
# incoming/, kept/, runs/) root:root 0700 and leaves an existing one alone;
# the script is POSIX sh (shellcheck -s sh, when shellcheck is here).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use File::Temp qw(tempdir);
use File::Path qw(make_path);

sub slurp { open(my $fh, '<', $_[0]) or die "$_[0]: $!"; local $/; <$fh> }
sub spew  { open(my $fh, '>', $_[0]) or die "$_[0]: $!"; print $fh $_[1]; close $fh }

my $root = "$Bin/..";
my $script = "$root/libexec/ctrl-exec-self-upgrade";
ok -f $script && -x _, 'libexec/ctrl-exec-self-upgrade exists and is executable';
like slurp($script), qr{\A#!/bin/sh\n}, 'it is a /bin/sh script';

like slurp("$root/debian/rules"),
    qr{install -m755 libexec/ctrl-exec-self-upgrade debian/tmp/usr/lib/ctrl-exec/ctrl-exec-self-upgrade},
    'debian/rules installs it 0755 under /usr/lib/ctrl-exec';
like slurp("$root/debian/ctrl-exec-agent.install"), qr{^usr/lib/ctrl-exec/ctrl-exec-self-upgrade$}m,
    'the agent package ships it';
unlike slurp("$root/debian/ctrl-exec-dispatcher.install"), qr/self-upgrade/, 'the dispatcher package does not';
unlike slurp("$root/etc/scripts.conf.example"), qr/^\s*ctrl-exec-self-upgrade\s*=/m,
    'the shipped scripts.conf does not enable it';

# The postinst's directory block, re-rooted (as t/debian-migrate.t does) and
# run without root: chown is a no-op here.
my $pi = slurp("$root/debian/ctrl-exec-agent.postinst");
my ($block) = $pi =~ /(        for d in \/var\/lib\/ctrl-exec-upgrade .*?\n        done\n)/s;
ok $block, 'the agent postinst creates the upgrade directory' or BAIL_OUT('block not found');
my $r = tempdir(CLEANUP => 1);
(my $b = $block) =~ s{/var/lib/}{$r/var/lib/}g;
$b =~ s/chown root:root "\$d"/:/;
spew("$r/block.sh", "set -e\n$b");
is system('sh', "$r/block.sh"), 0, 'the block runs';
for my $d ('', '/incoming', '/kept', '/runs') {
    my $m = (stat "$r/var/lib/ctrl-exec-upgrade$d")[2];
    is sprintf('%o', $m & 07777), '700', "ctrl-exec-upgrade$d is 0700";
}
like $block, qr/chown root:root "\$d"/, 'owned by root';
chmod 0750, "$r/var/lib/ctrl-exec-upgrade";
is system('sh', "$r/block.sh"), 0, 'the block runs again';
is sprintf('%o', (stat "$r/var/lib/ctrl-exec-upgrade")[2] & 07777), '750', 'an existing directory is left alone';

# OpenWrt (T-131 phase 2): the .ipk and .apk ship it 0755 at the same path,
# and its setup (openwrt/agent-setup) creates /etc/ctrl-exec-upgrade (on flash: /var is RAM
# there) root:root 0700, leaving an existing one alone.
my $bi = slurp("$root/openwrt/build-ipk.sh");
like $bi, qr{^cp "\$REPO/libexec/ctrl-exec-self-upgrade" "\$R/usr/lib/ctrl-exec/ctrl-exec-self-upgrade"$}m,
    'openwrt/build-ipk.sh stages it under /usr/lib/ctrl-exec (the .ipk and the .apk)';
like $bi, qr{^chmod 0755 [^\n]*\\\n    "\$R/usr/lib/ctrl-exec/ctrl-exec-self-upgrade" \\$}m, 'mode 0755';
my $pp = slurp("$root/openwrt/agent-setup");
my ($oblock) = $pp =~ /(for d in \/etc\/ctrl-exec-upgrade .*?\ndone\n)/s;
ok $oblock, 'openwrt/agent-setup (run by postinst-pkg and at first boot) creates the upgrade directory' or BAIL_OUT('block not found');
unlike $pp, qr{/var/lib/ctrl-exec-upgrade}, 'not under /var (RAM on OpenWrt)';
unlike slurp("$root/openwrt/keep.d"), qr/ctrl-exec-upgrade/, 'sysupgrade does not keep it';
(my $ob = $oblock) =~ s{/etc/ctrl-exec-upgrade}{$r/etc/ctrl-exec-upgrade}g;
$ob =~ s/chown root:root "\$d"/:/;
spew("$r/oblock.sh", "set -e\n$ob");
is system('sh', "$r/oblock.sh"), 0, 'the OpenWrt block runs';
for my $d ('', '/incoming', '/kept', '/runs') {
    is sprintf('%o', (stat "$r/etc/ctrl-exec-upgrade$d")[2] & 07777), '700', "etc/ctrl-exec-upgrade$d is 0700";
}
like $oblock, qr/chown root:root "\$d"/, 'owned by root';
chmod 0750, "$r/etc/ctrl-exec-upgrade";
is system('sh', "$r/oblock.sh"), 0, 'the OpenWrt block runs again';
is sprintf('%o', (stat "$r/etc/ctrl-exec-upgrade")[2] & 07777), '750', 'an existing directory is left alone';

SKIP: {
    skip 'shellcheck not installed', 1 unless `sh -c 'command -v shellcheck'`;
    my $out = `shellcheck -s sh '$script' 2>&1`;
    is $?, 0, 'shellcheck -s sh: clean' or diag $out;
}

done_testing;
