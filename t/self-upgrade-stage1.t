#!/usr/bin/perl
# t/self-upgrade-stage1.t
#
# T-131: stage 1 of libexec/ctrl-exec-self-upgrade - the run that checks a
# bundle and hands the install to a systemd unit. The grammar (exit 2), every
# refusal (exit 3), a missing archive (exit 4), NO CHANGE, the preview (exit
# 10, nothing changed) and a start (the unit's command line, the lock, the
# plan, the kept rollback set). The script runs as the executor would run it
# (this process is its executor handler in a fake /proc) with dpkg, apt-get
# and systemd stubbed (t/lib/SelfUpgradeRig.pm).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/lib";
use SelfUpgradeRig;
use Archive::Tar;

plan skip_all => 'needs dpkg-deb and sha256sum'
    unless -x '/usr/bin/dpkg-deb' && -x '/usr/bin/dpkg' && `sh -c 'command -v sha256sum'`;

ok -f $SelfUpgradeRig::SCRIPT, 'the script exists' or BAIL_OUT("no $SelfUpgradeRig::SCRIPT");

my $H64 = 'a' x 64;

# --- grammar: exit 2 --------------------------------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    for my $case (
        [ 'no argument' ],
        [ 'unknown command', 'frobnicate' ],
        [ 'a path as file', 'upgrade', '--file', '../x.tar.gz', '--sha256', $H64 ],
        [ 'a slash in file', 'upgrade', '--file', 'a/b', '--sha256', $H64 ],
        [ 'a dotfile', 'upgrade', '--file', '.x', '--sha256', $H64 ],
        [ 'a space', 'upgrade', '--file', 'a b', '--sha256', $H64 ],
        [ 'a shell character', 'upgrade', '--file', 'x;id', '--sha256', $H64 ],
        [ 'no --file', 'upgrade', '--sha256', $H64 ],
        [ 'no --sha256', 'upgrade', '--file', 'x.tar.gz' ],
        [ 'short sha256', 'upgrade', '--file', 'x.tar.gz', '--sha256', 'abc' ],
        [ 'non-hex sha256', 'upgrade', '--file', 'x.tar.gz', '--sha256', 'g' x 64 ],
        [ 'empty list value', 'upgrade', '--file', 'x.tar.gz', '--sha256', "$H64,,$H64" ],
        [ 'two --file', 'upgrade', '--file', 'x', '--file', 'y', '--sha256', $H64 ],
        [ 'unknown option', 'upgrade', '--file', 'x', '--sha256', $H64, '--force' ],
        [ 'status without id', 'status' ],
        [ 'status with a bad id', 'status', 'xyz' ],
        [ 'show with an argument', 'show', 'x' ],
        [ 'a URL', 'upgrade', '--file', 'http://example.com/x', '--sha256', $H64 ],
    ) {
        my ($what, @args) = @$case;
        my $r = $rig->run(@args);
        is $r->{rc}, 2, "usage: $what -> exit 2";
    }
    unlike $rig->calls, qr/apt-get|systemd-run/, 'usage errors touch nothing';
}

# --- refusals before the archive is read ------------------------------------------
sub refused {
    my ($rig, $what, $re, @args) = @_;
    my $r = $rig->run(@args);
    is $r->{rc}, 3, "refused: $what -> exit 3" or diag $r->{err};
    like $r->{err}, $re, "refused: $what - says why";
    is_deeply [ $rig->runs ], [], "refused: $what - no run directory left";
    unlike $rig->calls, qr/systemd-run/, "refused: $what - no unit started";
    return $r;
}

{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
    my @up = ('upgrade', '--file', $n, '--sha256', $sha);

    $rig->flag('uid', "1001\n");
    refused($rig, 'not root', qr/needs run_as = root under the executor/, @up);
    $rig->unflag('uid');

    $rig->proc_entry(100, 'bash', 1);
    refused($rig, 'not under the executor', qr/not a child of ctrl-exec-executor/, @up);
    $rig->proc_entry(100, 'ctrl-exec-execu', 1);

    rmdir "$rig->{r}/run/systemd/system";
    refused($rig, 'no systemd (a container image)', qr/package manager not supported .*systemd running/, @up);
    mkdir "$rig->{r}/run/systemd/system";


    unlink "$rig->{s}/installed/ctrl-exec-agent";
    refused($rig, 'not installed by dpkg', qr/not installed by dpkg/, @up);
    $rig->install_state('ctrl-exec-agent', '1.0.0');

    $rig->install_state('ctrl-exec-dispatcher', '1.0.0');
    refused($rig, 'a dispatcher host and a bundle without the dispatcher package', qr/no ctrl-exec-dispatcher at 1\.1\.0/, @up);
    unlink "$rig->{s}/installed/ctrl-exec-dispatcher";

    chmod 0770, $rig->{dir};
    refused($rig, 'group-writable directory', qr/writable by its group/, @up);
    chmod 0702, $rig->{dir};
    refused($rig, 'world-writable directory', qr/writable by other/, @up);
    chmod 0700, $rig->{dir};

    SelfUpgradeRig::spew("$rig->{dir}/lock", "0123456789abcdef\n");
    $rig->flag('unit-0123456789abcdef.active');
    refused($rig, 'the lock is held', qr/another upgrade is in progress \(id 0123456789abcdef\)/, @up);
    unlink "$rig->{dir}/lock";
    $rig->unflag('unit-0123456789abcdef.active');

    $rig->flag('units', "ctrl-exec-self-upgrade-feedfacefeedface.service loaded active running x\n");
    refused($rig, 'an upgrade unit running', qr/an upgrade unit is running/, @up);
    $rig->unflag('units');

    my $r = $rig->run('upgrade', '--file', 'missing.tar.gz', '--sha256', $H64);
    is $r->{rc}, 4, 'archive not in incoming/ -> exit 4';
    like $r->{err}, qr/no archive missing\.tar\.gz/, 'missing archive: says so';

    symlink("$rig->{dir}/incoming/$n", "$rig->{dir}/incoming/link.tar.gz");
    $r = $rig->run('upgrade', '--file', 'link.tar.gz', '--sha256', $sha);
    is $r->{rc}, 4, 'a symlink in incoming/ is not an archive -> exit 4';

    # a stale lock (its run's unit is gone) is reconciled, not a refusal
    my $stale = 'fedcba9876543210';
    mkdir "$rig->{dir}/runs/$stale";
    SelfUpgradeRig::spew("$rig->{dir}/runs/$stale/status", "id=$stale\nstate=installing\nfrom=0.9\nto=1.0.0\n");
    SelfUpgradeRig::spew("$rig->{dir}/lock", "$stale\n");
    $r = $rig->run(@up, '--preview');
    is $r->{rc}, 10, 'a lock left by a lost run does not block' or diag $r->{err};
    my $st = $rig->status_kv($stale);
    is $st->{state}, 'failed', 'the lost run is marked failed';
    like $st->{reason}, qr/ended without a result/, 'with the T-128 reason';
    ok !-e "$rig->{dir}/lock", 'and its lock is gone';
}

# --- the archive and its packages -------------------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    my $c = $rig->deb('common', '1.1.0');
    my $a = $rig->deb('agent', '1.1.0');
    my $sha = join ',', map { $rig->sha($_) } $c, $a;
    my $up = sub { ('upgrade', '--file', $_[0], '--sha256', $_[1] // $sha, '--no-rollback') };

    SelfUpgradeRig::spew("$rig->{dir}/incoming/plain.tar.gz", "not an archive\n");
    refused($rig, 'not a gzip tar', qr/not a gzip tar archive/, $up->('plain.tar.gz'));

    $rig->bundle('extra.tar.gz', [ $c, $a ], extra => { 'README' => "x\n" });
    refused($rig, 'a member that is not a package', qr/not a ctrl-exec package.*README/, $up->('extra.tar.gz'));

    $rig->bundle('link.tar.gz', [ $c, $a ], symlink => 'ctrl-exec-dispatcher_1.1.0_all.deb');
    refused($rig, 'a symlink member', qr/not a regular file or a directory/, $up->('link.tar.gz'));

    # member names with .. and an absolute one (Archive::Tar writes them as
    # given; tar itself would strip them)
    for my $bad ('../ctrl-exec-common_1.1.0_all.deb', '/tmp/ctrl-exec-common_1.1.0_all.deb',
                 'x/../ctrl-exec-common_1.1.0_all.deb') {
        my $at = Archive::Tar->new;
        $at->add_data($bad, SelfUpgradeRig::slurp($c));
        $at->add_data('ctrl-exec-agent_1.1.0_amd64.deb', SelfUpgradeRig::slurp($a));
        $at->write("$rig->{dir}/incoming/trav.tar.gz", COMPRESS_GZIP) or die $at->error;
        refused($rig, "member name $bad", qr/member name not allowed|nested more than one/, $up->('trav.tar.gz'));
    }
    {
        my $st = "$rig->{t}/deep";
        system('mkdir', '-p', "$st/a/b");
        system('cp', $c, "$st/a/b/");
        system('tar', '-czf', "$rig->{dir}/incoming/deep.tar.gz", '-C', $st, 'a') == 0 or die;
        refused($rig, 'nested two directories', qr/more than one directory deep/, $up->('deep.tar.gz'));
    }

    my $ipk = "$rig->{t}/ctrl-exec-agent_1.1.0_x86_64.ipk";
    SelfUpgradeRig::spew($ipk, "x\n");
    $rig->bundle('ipk.tar.gz', [ $ipk ]);
    refused($rig, 'another package format', qr/not this host's package format/, $up->('ipk.tar.gz', $rig->sha($ipk)));

    $rig->bundle('sha.tar.gz', [ $c, $a ]);
    my $r = refused($rig, 'a wrong sha256', qr/ctrl-exec-common_1\.1\.0_all\.deb: sha256 [0-9a-f]{64} is not in --sha256/,
                    $up->('sha.tar.gz', join(',', 'b' x 64, $rig->sha($a))));
    refused($rig, 'a sha256 matching no package', qr/--sha256 c{64} matches no package/,
            $up->('sha.tar.gz', "$sha," . ('c' x 64)));

    my $wrongname = $rig->deb('agent', '1.1.0', package => 'ctrl-exec-evil');
    $rig->bundle('name.tar.gz', [ $c, $wrongname ]);
    refused($rig, 'control data names another package', qr/control data names package 'ctrl-exec-evil'/,
            $up->('name.tar.gz', join(',', $rig->sha($c), $rig->sha($wrongname))));

    my $wrongver = $rig->deb('agent', '1.1.0', control_version => '6.6.6');
    $rig->bundle('ver.tar.gz', [ $c, $wrongver ]);
    refused($rig, 'control data names another version', qr/control data names version '6\.6\.6'/,
            $up->('ver.tar.gz', join(',', $rig->sha($c), $rig->sha($wrongver))));

    my $arm = $rig->deb('agent', '1.1.0', arch => 'arm64');
    $rig->bundle('arch.tar.gz', [ $c, $arm ]);
    refused($rig, 'an architecture this host does not install', qr/architecture arm64, this host installs amd64/,
            $up->('arch.tar.gz', join(',', $rig->sha($c), $rig->sha($arm))));

    my $c2 = $rig->deb('common', '1.2.0');
    $rig->bundle('mix.tar.gz', [ $c2, $a ]);
    refused($rig, 'mixed target versions', qr/more than one target version/,
            $up->('mix.tar.gz', join(',', $rig->sha($c2), $rig->sha($a))));

    $rig->bundle('miss.tar.gz', [ $a ]);
    refused($rig, 'an installed component missing', qr/no ctrl-exec-common at 1\.1\.0/,
            $up->('miss.tar.gz', $rig->sha($a)));

    my $d = $rig->deb('dispatcher', '1.1.0', arch => 'all');
    $rig->bundle('add.tar.gz', [ $c, $a, $d ]);
    refused($rig, 'a component not installed', qr/ctrl-exec-dispatcher is not installed here/,
            $up->('add.tar.gz', join(',', $sha, $rig->sha($d))));

    $rig->bundle('ok.tar.gz', [ $c, $a ]);
    $rig->flag('sim-extra', "Inst libfoo1 (2.0 Debian:13/stable [amd64])\n");
    refused($rig, 'a dependency that would need a download', qr/dependency libfoo1 would need a download/, $up->('ok.tar.gz'));
    $rig->flag('sim-extra', "Remv perl-thing [1.0]\n");
    refused($rig, 'an install that would remove a package', qr/would remove perl-thing/, $up->('ok.tar.gz'));
    $rig->unflag('sim-extra');
    $rig->flag('sim-rc', "100\n");
    $rig->flag('sim-extra', "E: Unmet dependencies.\n");
    refused($rig, 'an install apt says would fail', qr/the install would fail: E: Unmet dependencies/, $up->('ok.tar.gz'));
    $rig->unflag('sim-rc');
    $rig->unflag('sim-extra');

    $rig->flag('df-avail', "10\n");
    refused($rig, 'too little space', qr/not enough space on .*: 10 KiB free, \d+ KiB needed/, $up->('ok.tar.gz'));
    $rig->unflag('df-avail');

    $rig->install_state('ctrl-exec-agent', '1.0.0');
    SelfUpgradeRig::spew("$rig->{s}/installed/ctrl-exec-agent.status", "install ok half-configured");
    refused($rig, 'a package not fully installed', qr/not fully installed \(dpkg status half-configured\)/, $up->('ok.tar.gz'));
    unlink "$rig->{s}/installed/ctrl-exec-agent.status";

    $rig->install_state('ctrl-exec-common', '0.9.0');
    refused($rig, 'installed packages at different versions', qr/different versions/, $up->('ok.tar.gz'));
    $rig->install_state('ctrl-exec-common', '1.0.0');

    # runs in flight: another handler of the same executor
    $rig->proc_entry(201, 'ctrl-exec-execu', 100);
    refused($rig, 'runs in flight', qr/1 other run\(s\) in flight/, $up->('ok.tar.gz'));
    unlink "$rig->{r}/proc/201/stat";

    # the same bundle under one top directory, and with ./ names, is accepted
    $rig->bundle('top.tar.gz', [ $c, $a ], top => 'release');
    $r = $rig->run($up->('top.tar.gz'), '--preview');
    is $r->{rc}, 10, 'members under one top directory: accepted (preview)' or diag $r->{err};
}

# --- downgrade, no rollback set, NO CHANGE --------------------------------------------
{
    my $rig = SelfUpgradeRig->new(installed => { common => '2.0.0', agent => '2.0.0' });
    my ($n, $sha) = $rig->std_bundle('old.tar.gz', '1.9.0', seed => '2.0.0');
    refused($rig, 'a downgrade without --allow-downgrade', qr/lower than the installed 2\.0\.0: a downgrade needs --allow-downgrade/,
            'upgrade', '--file', $n, '--sha256', $sha);
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--allow-downgrade', '--preview');
    is $r->{rc}, 10, 'a downgrade with --allow-downgrade: preview' or diag $r->{err};
    like $r->{out}, qr/^direction: downgrade$/m, 'preview names the downgrade';
    like $rig->calls, qr/apt-get install --simulate --no-download --allow-downgrades/, 'the simulation allows the downgrade';

    my ($n2, $sha2) = $rig->std_bundle('same.tar.gz', '2.0.0');
    $r = $rig->run('upgrade', '--file', $n2, '--sha256', $sha2);
    is $r->{rc}, 0, 'the installed version: exit 0';
    like $r->{out}, qr/^NO CHANGE - ctrl-exec 2\.0\.0 is installed$/m, 'NO CHANGE';
    is_deeply [ $rig->runs ], [], 'NO CHANGE leaves no run';
}
{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0');
    refused($rig, 'no rollback set', qr/no rollback set is kept for the installed 1\.0\.0: add its packages to the bundle, or pass --no-rollback/,
            'upgrade', '--file', $n, '--sha256', $sha);
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--no-rollback', '--preview');
    is $r->{rc}, 10, 'no rollback set with --no-rollback: preview' or diag $r->{err};
    like $r->{out}, qr/^rollback: none \(--no-rollback\)$/m, 'preview says there is no rollback';
    $rig->keep('1.0.0');
    $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
    is $r->{rc}, 10, 'a kept set for the installed version: accepted' or diag $r->{err};
    like $r->{out}, qr/^rollback: the kept set \(1\.0\.0\)$/m, 'preview names the kept set';

    $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview', '--no-rollback');
    $rig->flag('uid', "5\n");
    $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
    is $r->{rc}, 3, 'a preview of a refused upgrade is refused (exit 3)';
}

# --- preview: every line, nothing changed -----------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
    is $r->{rc}, 10, 'preview: exit 10' or diag $r->{err};
    my $out = $r->{out};
    like $out, qr/\APREVIEW - nothing changed\n/, 'preview: heading';
    like $out, qr/^package ctrl-exec-common: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, 'preview: common';
    like $out, qr/^package ctrl-exec-agent: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, 'preview: agent';
    like $out, qr/^restarts: ctrl-exec-executor ctrl-exec-agent /m, 'preview: the services restarted';
    like $out, qr/^interrupts: no runs in flight$/m, 'preview: what it interrupts';
    like $out, qr/^rollback: from the bundle \(1\.0\.0\), kept on start$/m, 'preview: rollback from the bundle';
    like $out, qr/^space: .*needed \d+KiB$/m, 'preview: space';
    like $out, qr{^unit: systemd-run --unit=ctrl-exec-self-upgrade-[0-9a-f]{16} --collect --quiet --property=RuntimeMaxSec=900 /bin/sh /var/lib/ctrl-exec-upgrade/runs/[0-9a-f]{16}/stage2 [0-9a-f]{16}$}m,
        'preview: how the unit starts';
    is_deeply [ $rig->runs ], [], 'preview: no run directory';
    ok !-e "$rig->{dir}/lock", 'preview: no lock';
    is_deeply [ glob "$rig->{dir}/kept/*" ], [], 'preview: kept/ untouched';
    unlike $rig->calls, qr/systemd-run|apt-get install (?!--simulate)/, 'preview: no unit, no install';
    unlike $out, qr/warning|refused/i, 'preview: nothing but the plan on stdout';
}

# --- a start ------------------------------------------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0', bundle => { top => 'r' });
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', uc $sha);
    is $r->{rc}, 0, 'start: exit 0' or diag $r->{err};
    my ($id) = $r->{out} =~ /^id=([0-9a-f]{16})$/m;
    ok $id, 'start: prints the id';
    like $r->{out}, qr/^state=pending\nfrom=1\.0\.0\nto=1\.1\.0$/m, 'start: state, from, to';
    is SelfUpgradeRig::slurp("$rig->{dir}/lock"), "$id\n", 'start: the lock names the run';
    my $calls = $rig->calls;
    like $calls, qr{^systemd-run --unit=ctrl-exec-self-upgrade-$id --collect --quiet --property=RuntimeMaxSec=900 /bin/sh \Q$rig->{dir}\E/runs/$id/stage2 $id$}m,
        'start: the unit command line';
    my $st = $rig->status_kv($id);
    is $st->{state}, 'pending', 'start: status pending';
    is $st->{packages}, 'ctrl-exec-common,ctrl-exec-agent', 'start: status names the packages';
    is $st->{rollback}, 'bundle', 'start: rollback from the bundle';
    my $plan = SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/plan");
    like $plan, qr/^files=ctrl-exec-common_1\.1\.0_all\.deb ctrl-exec-agent_1\.1\.0_amd64\.deb$/m, 'start: the plan lists the target files';
    is SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/stage2"), SelfUpgradeRig::slurp($SelfUpgradeRig::SCRIPT),
        'start: stage2 is a copy of the installed script';
    is_deeply [ sort map { s{.*/}{}r } glob "$rig->{dir}/kept/*" ],
        [ 'ctrl-exec-agent_1.0.0_amd64.deb', 'ctrl-exec-common_1.0.0_all.deb' ],
        'start: the bundle\'s installed-version packages are the kept set';
    is_deeply [ sort map { s{.*/}{}r } glob "$rig->{dir}/runs/$id/pkg/*" ],
        [ 'ctrl-exec-agent_1.1.0_amd64.deb', 'ctrl-exec-common_1.1.0_all.deb' ],
        'start: the run holds the target packages only';
    my $mode = (stat "$rig->{dir}/runs/$id/status")[2] & 07777;
    is sprintf('%o', $mode), '600', 'start: files 0600';
    like $rig->syslog, qr/-t ctrl-exec-self-upgrade -p user\.notice -- run $id: upgrade 1\.0\.0 -> 1\.1\.0 started/,
        'start: logged';

    # a second upgrade while this one holds the lock (its unit active)
    $rig->flag("unit-$id.active");
    my $r2 = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
    is $r2->{rc}, 3, 'a second upgrade while one is in progress: refused';
}
{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
    $rig->flag('systemd-run-fail');
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
    is $r->{rc}, 1, 'systemd-run fails: exit 1';
    like $r->{err}, qr/could not start: systemd-run could not start the upgrade unit/, 'says so';
    ok !-e "$rig->{dir}/lock", 'the lock is released';
    my ($id) = $rig->runs;
    is $rig->status_kv($id)->{state}, 'failed', 'the run is recorded as failed';
}

done_testing;
