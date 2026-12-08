#!/usr/bin/perl
# t/luci-app-backend.t
#
# T-140 (R-066): the rpcd backend of luci-app-ctrl-exec, openwrt/luci-app-ctrl-exec/
# root/usr/libexec/rpcd/luci.ctrl-exec, driven with `list` and `call <method>`
# against a fake root (stub agent, stub init scripts, stub uci, a fixture
# /etc/ctrl-exec-agent). The backend is busybox ash plus jshn, which this host
# does not have, so the checks run in the OpenWrt rootfs images of
# openwrt/target.conf (24.10 and 25.12), with no network:
# openwrt/test-luci-backend-inside.sh prints one "ok" or "FAIL" line per check
# and each line is one test here. Skipped without docker or the images (nothing
# is pulled from here). The JSON shapes, paired 0/1/2, the redaction rule, the
# refusals of `file` and "nothing was written" are all in that script.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);

my $root = "$Bin/..";
plan skip_all => 'needs a source checkout (openwrt/)'
    unless -f "$root/openwrt/test-luci-backend-inside.sh";

my $conf = do { open(my $fh, '<', "$root/openwrt/target.conf") or die; local $/; <$fh> };
my @images = map { $conf =~ /^$_=(\S+)/m ? $1 : () } qw(OWRT_TEST_IMAGE OWRT_APK_TEST_IMAGE);
plan skip_all => 'target.conf names no test images' unless @images;

plan skip_all => 'docker is not here' unless system('docker info >/dev/null 2>&1') == 0;
my @have = grep { system("docker image inspect $_ >/dev/null 2>&1") == 0 } @images;
plan skip_all => 'no OpenWrt test image is present (docker pull ' . join(' ', @images) . ')' unless @have;

for my $image (@have) {
    my $out = '';
    {
        open(my $ph, '-|', 'docker', 'run', '--rm', '--pull', 'never', '--network', 'none',
             '--cpus', '1', '--memory', '256m', '-v', "$root:/src:ro", $image,
             '/bin/sh', '/src/openwrt/test-luci-backend-inside.sh',
             '/src/openwrt/luci-app-ctrl-exec/root/usr/libexec/rpcd/luci.ctrl-exec') or die "docker: $!";
        local $/;
        $out = <$ph> // '';
        close $ph;
    }
    my ($n, $bad) = (0, 0);
    for my $line (split /\n/, $out) {
        if    ($line =~ /^ok   - (.*)/)   { ok(1, "$image: $1"); $n++ }
        elsif ($line =~ /^FAIL - (.*)/)   { ok(0, "$image: $1"); $n++; $bad++ }
    }
    cmp_ok($n, '>', 100, "$image: the checks ran ($n)");
    like($out, qr/^== \d+ passed, 0 failed$/m, "$image: the script's own summary")
        or diag $out;
}

done_testing;
