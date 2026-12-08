#!/usr/bin/perl
# t/self-upgrade-openwrt.t
#
# T-131 phase 2: libexec/ctrl-exec-self-upgrade on OpenWrt - opkg and .ipk
# (24.10), apk and .apk (25.12), procd over ubus. For each package manager:
# every refusal of stage 1 (exit 3), the preview (exit 10, nothing changed),
# a start (the ubus message that adds the procd instance, the lock, the plan,
# the kept set, the archive removed from flash), stage 2 (success; a health
# failure rolled back; the install failing; the rollback failing, with the
# OpenWrt recovery commands; --no-rollback), status (a lost procd instance,
# the finished instance removed from procd) and receive (the bundle as
# base64 on stdin, input=raw). The script runs as the executor would run it,
# with ubus, opkg, apk and the init scripts stubbed (t/lib/SelfUpgradeRig.pm).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/lib";
use SelfUpgradeRig;
use MIME::Base64 qw(encode_base64);

plan skip_all => 'needs dpkg (its version order stands in for opkg and apk) and sha256sum'
    unless -x '/usr/bin/dpkg' && `sh -c 'command -v sha256sum'`;

ok -f $SelfUpgradeRig::SCRIPT, 'the script exists' or BAIL_OUT("no $SelfUpgradeRig::SCRIPT");

my $H64 = 'a' x 64;

sub refused {
    my ($rig, $what, $re, @args) = @_;
    my $r = $rig->run(@args);
    is $r->{rc}, 3, "$rig->{pm}: refused: $what -> exit 3" or diag $r->{err};
    like $r->{err}, $re, "$rig->{pm}: refused: $what - says why";
    is_deeply [ $rig->runs ], [], "$rig->{pm}: refused: $what - no run directory left";
    unlike $rig->calls, qr/service add/, "$rig->{pm}: refused: $what - no procd instance added";
    return $r;
}

sub kept { my ($rig) = @_; [ sort map { s{.*/}{}r } glob "$rig->{dir}/kept/*" ] }

for my $pm (qw(opkg apk)) {
    my $ext = $pm eq 'opkg' ? 'ipk' : 'apk';
    my $owrt = sub { SelfUpgradeRig->new(os => 'openwrt', pm => $pm, @_) };

    # --- refusals before the archive is read ------------------------------------
    {
        my $rig = $owrt->();
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
        my @up = ('upgrade', '--file', $n, '--sha256', $sha);

        $rig->flag('uid', "1001\n");
        refused($rig, 'not root', qr/needs run_as = root under the executor/, @up);
        $rig->unflag('uid');

        $rig->proc_entry(100, 'sh', 1);
        refused($rig, 'not under the executor', qr/not a child of ctrl-exec-executor/, @up);
        $rig->proc_entry(100, 'ctrl-exec-execu', 1);

        $rig->flag('ubus-down');
        refused($rig, 'procd out of reach (a writable= profile)', qr/procd is not reachable over ubus .*must have no writable/, @up);
        $rig->unflag('ubus-down');

        unlink "$rig->{s}/installed/ctrl-exec-agent";
        refused($rig, "not installed by $pm (a tarball install)", qr/not installed by $pm: a tarball install/, @up);
        $rig->install_state('ctrl-exec-agent', '1.0.0');

        chmod 0770, $rig->{dir};
        refused($rig, 'group-writable directory', qr/etc\/ctrl-exec-upgrade is writable by its group/, @up);
        chmod 0702, $rig->{dir};
        refused($rig, 'world-writable directory', qr/writable by other/, @up);
        chmod 0700, $rig->{dir};
        rename $rig->{dir}, "$rig->{dir}.x";
        refused($rig, 'no upgrade directory', qr/no \S+\/etc\/ctrl-exec-upgrade \(the ctrl-exec-agent package creates it\)/, @up);
        rename "$rig->{dir}.x", $rig->{dir};

        SelfUpgradeRig::spew("$rig->{dir}/lock", "0123456789abcdef\n");
        $rig->flag('unit-0123456789abcdef.active');
        refused($rig, 'the lock is held', qr/another upgrade is in progress \(id 0123456789abcdef\)/, @up);
        unlink "$rig->{dir}/lock";
        refused($rig, 'a procd upgrade instance running', qr/an upgrade unit is running \(procd ctrl-exec-self-upgrade instance 0123456789abcdef\)/, @up);
        $rig->unflag('unit-0123456789abcdef.active');

        my $r = $rig->run('upgrade', '--file', 'missing.tar.gz', '--sha256', $H64);
        is $r->{rc}, 4, "$pm: archive not in incoming/ -> exit 4";
        unlike $rig->calls, qr/systemctl|systemd-run|dpkg|apt-get/, "$pm: nothing Debian is called on OpenWrt";
    }

    # --- the archive and its packages -------------------------------------------
    {
        my $rig = $owrt->();
        my $a = $rig->pkg('agent', '1.1.0');
        my $sha = $rig->sha($a);
        my $up = sub { ('upgrade', '--file', $_[0], '--sha256', $_[1] // $sha, '--no-rollback') };

        my $deb = $rig->deb('agent', '1.1.0');
        $rig->bundle('deb.tar.gz', [ $deb ]);
        refused($rig, 'a .deb', qr/not this host's package format \($pm\)/, $up->('deb.tar.gz', $rig->sha($deb)));

        my $other = "$rig->{t}/ctrl-exec-agent_1.1.0_x86_64." . ($ext eq 'ipk' ? 'apk' : 'ipk');
        SelfUpgradeRig::spew($other, "x\n");
        $rig->bundle('other.tar.gz', [ $other ]);
        refused($rig, 'the other OpenWrt format', qr/not this host's package format \($pm\)/, $up->('other.tar.gz', $rig->sha($other)));

        my $disp = "$rig->{t}/ctrl-exec-dispatcher_1.1.0_all.$ext";
        SelfUpgradeRig::spew($disp, "x\n");
        $rig->bundle('disp.tar.gz', [ $a, $disp ]);
        refused($rig, 'a package other than the agent', qr/not a ctrl-exec package for this host: ctrl-exec-dispatcher/,
                $up->('disp.tar.gz', "$sha," . $rig->sha($disp)));

        $rig->bundle('link.tar.gz', [ $a ], symlink => "ctrl-exec-agent_1.0.0_x86_64.$ext");
        refused($rig, 'a symlink member', qr/not a regular file or a directory/, $up->('link.tar.gz'));

        $rig->bundle('sha.tar.gz', [ $a ]);
        refused($rig, 'a wrong sha256', qr/ctrl-exec-agent_1\.1\.0_x86_64\.$ext: sha256 [0-9a-f]{64} is not in --sha256/,
                $up->('sha.tar.gz', 'b' x 64));

        my $wrongname = $rig->pkg('agent', '1.1.0', package => 'ctrl-exec-evil');
        $rig->bundle('name.tar.gz', [ $wrongname ]);
        refused($rig, 'metadata names another package', qr/control data names package 'ctrl-exec-evil'/,
                $up->('name.tar.gz', $rig->sha($wrongname)));

        my $wrongver = $rig->pkg('agent', '1.1.0', control_version => '6.6.6');
        $rig->bundle('ver.tar.gz', [ $wrongver ]);
        refused($rig, 'metadata names another version', qr/control data names version '6\.6\.6'/,
                $up->('ver.tar.gz', $rig->sha($wrongver)));

        my $mips = $rig->pkg('agent', '1.1.0', arch => 'mips_24kc');
        $rig->bundle('arch.tar.gz', [ $mips ]);
        refused($rig, 'an architecture this host does not install', qr/architecture mips_24kc, this host installs .*x86_64/,
                $up->('arch.tar.gz', $rig->sha($mips)));

        my $junk = "$rig->{t}/junk/ctrl-exec-agent_1.1.0_x86_64.$ext";
        mkdir "$rig->{t}/junk";
        SelfUpgradeRig::spew($junk, "not a package\n");
        $rig->bundle('junk.tar.gz', [ $junk ]);
        refused($rig, 'not a readable package', qr/not a readable $ext package/, $up->('junk.tar.gz', $rig->sha($junk)));

        my $newdep = $rig->pkg('agent', '1.1.0', depends => 'perl, openssl-util, perlbase-new');
        $rig->bundle('dep.tar.gz', [ $newdep ]);
        refused($rig, 'a dependency not installed', qr/dependency perlbase-new is not installed: it would need a download/,
                $up->('dep.tar.gz', $rig->sha($newdep)));

        $rig->bundle('ok.tar.gz', [ $a ]);
        $rig->flag('df-avail', "10\n");
        refused($rig, 'too little space', qr/not enough space on .*: 10 KiB free, 2\d\d KiB needed/, $up->('ok.tar.gz'));
        $rig->unflag('df-avail');

        $rig->proc_entry(201, 'ctrl-exec-execu', 100);
        refused($rig, 'runs in flight', qr/1 other run\(s\) in flight/, $up->('ok.tar.gz'));
        unlink "$rig->{r}/proc/201/stat";

        if ($pm eq 'opkg') {
            SelfUpgradeRig::spew("$rig->{s}/installed/ctrl-exec-agent.status", "install ok half-installed");
            refused($rig, 'a package not fully installed', qr/not fully installed \(opkg status half-installed\)/, $up->('ok.tar.gz'));
            unlink "$rig->{s}/installed/ctrl-exec-agent.status";
        }

        $rig->bundle('top.tar.gz', [ $a ], top => 'release');
        my $r = $rig->run($up->('top.tar.gz'), '--preview');
        is $r->{rc}, 10, "$pm: members under one top directory: accepted (preview)" or diag $r->{err};
    }

    # --- downgrade, no rollback set, NO CHANGE ----------------------------------------
    {
        my $rig = $owrt->(installed => { agent => '2.0.0' });
        my ($n, $sha) = $rig->std_bundle('old.tar.gz', '1.9.0', seed => '2.0.0');
        refused($rig, 'a downgrade without --allow-downgrade', qr/lower than the installed 2\.0\.0: a downgrade needs --allow-downgrade/,
                'upgrade', '--file', $n, '--sha256', $sha);
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--allow-downgrade', '--preview');
        is $r->{rc}, 10, "$pm: a downgrade with --allow-downgrade: preview" or diag $r->{err};
        like $r->{out}, qr/^direction: downgrade$/m, "$pm: preview names the downgrade";

        my ($n2, $sha2) = $rig->std_bundle('same.tar.gz', '2.0.0');
        $r = $rig->run('upgrade', '--file', $n2, '--sha256', $sha2);
        is $r->{rc}, 0, "$pm: the installed version: exit 0";
        like $r->{out}, qr/^NO CHANGE - ctrl-exec 2\.0\.0 is installed$/m, "$pm: NO CHANGE";
    }
    {
        my $rig = $owrt->();
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0');
        refused($rig, 'no rollback set', qr/no rollback set is kept for the installed 1\.0\.0/, 'upgrade', '--file', $n, '--sha256', $sha);
        $rig->keep('1.0.0');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
        is $r->{rc}, 10, "$pm: a kept set for the installed version: accepted" or diag $r->{err};
        like $r->{out}, qr/^rollback: the kept set \(1\.0\.0\)$/m, "$pm: preview names the kept set";
    }

    # --- preview ------------------------------------------------------------------
    {
        my $rig = $owrt->();
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
        is $r->{rc}, 10, "$pm: preview: exit 10" or diag $r->{err};
        my $out = $r->{out};
        like $out, qr/\APREVIEW - nothing changed\n/, "$pm: preview: heading";
        like $out, qr/^package ctrl-exec-agent: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, "$pm: preview: the agent";
        like $out, qr/^restarts: ctrl-exec-executor ctrl-exec-agent \(the active ones of ctrl-exec-executor, ctrl-exec-agent\)$/m,
            "$pm: preview: the services restarted";
        like $out, qr/^rollback: from the bundle \(1\.0\.0\), kept on start$/m, "$pm: preview: rollback";
        like $out, qr{^space: /usr=\d+KiB /etc/ctrl-exec-upgrade=\d+KiB; needed \d+KiB$}m, "$pm: preview: space";
        like $out, qr{^unit: ubus call service add \{"name":"ctrl-exec-self-upgrade","instances":\{"([0-9a-f]{16})":\{"command":\["/bin/sh","/etc/ctrl-exec-upgrade/runs/\1/stage2","\1"\]\}\}\}$}m,
            "$pm: preview: how the unit starts (procd over ubus)";
        is_deeply [ $rig->runs ], [], "$pm: preview: no run directory";
        ok -f "$rig->{dir}/incoming/$n", "$pm: preview: the archive stays";
        unlike $rig->calls, qr/service add|opkg install|apk add/, "$pm: preview: nothing added, nothing installed";
    }

    # --- a start ------------------------------------------------------------------
    {
        my $rig = $owrt->();
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
        is $r->{rc}, 0, "$pm: start: exit 0" or diag $r->{err};
        my ($id) = $r->{out} =~ /^id=([0-9a-f]{16})$/m;
        ok $id, "$pm: start: prints the id";
        like $rig->calls,
            qr{^ubus call service add \{"name":"ctrl-exec-self-upgrade","instances":\{"$id":\{"command":\["/bin/sh","\Q$rig->{dir}\E/runs/$id/stage2","$id"\]\}\}\}$}m,
            "$pm: start: procd instance added over ubus";
        is SelfUpgradeRig::slurp("$rig->{dir}/lock"), "$id\n", "$pm: start: the lock";
        is_deeply kept($rig), [ "ctrl-exec-agent_1.0.0_x86_64.$ext" ], "$pm: start: the bundle's 1.0.0 is the kept set";
        is_deeply [ map { s{.*/}{}r } glob "$rig->{dir}/runs/$id/pkg/*" ], [ "ctrl-exec-agent_1.1.0_x86_64.$ext" ],
            "$pm: start: the run holds the target";
        is sprintf('%o', (stat "$rig->{dir}/runs/$id/pkg/ctrl-exec-agent_1.1.0_x86_64.$ext")[2] & 07777), '600',
            "$pm: start: package copies 0600";
        ok !-e "$rig->{dir}/incoming/$n", "$pm: start: the archive is removed from flash";
        like $rig->syslog, qr/run $id: upgrade 1\.0\.0 -> 1\.1\.0 started \(procd ctrl-exec-self-upgrade instance $id/, "$pm: start: logged";
        unlike $rig->calls, qr/systemd-run/, "$pm: start: no systemd-run";
    }
    {
        my $rig = $owrt->();
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
        $rig->flag('ubus-add-fail');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
        is $r->{rc}, 1, "$pm: ubus add fails: exit 1";
        like $r->{err}, qr/could not start: ubus could not add the upgrade to procd/, "$pm: says so";
        ok !-e "$rig->{dir}/lock", "$pm: the lock is released";
        ok -f "$rig->{dir}/incoming/$n", "$pm: the archive stays for a retry";
    }

    # --- stage 2 --------------------------------------------------------------------
    my $upgrade = sub {
        my ($rig, %o) = @_;
        $rig->flag('unit-exec');
        $rig->keep('1.0.0') unless $o{no_rollback};
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, $o{no_rollback} ? '--no-rollback' : ());
        my ($id) = $r->{out} =~ /^id=([0-9a-f]{16})$/m;
        return ($id, $id ? $rig->status_kv($id) : {}, $r);
    };
    my $install_re = $pm eq 'opkg'
        ? sub { my $dg = $_[0] ? ' --force-downgrade' : ''; qr{^opkg install$dg \S+/$_[1]/ctrl-exec-agent_$_[2]_x86_64\.ipk$}m }
        : sub { qr{^apk add --allow-untrusted --no-network \S+/$_[1]/ctrl-exec-agent_$_[2]_x86_64\.apk$}m };
    {
        my $rig = $owrt->();
        my ($id, $st, $r) = $upgrade->($rig);
        is $r->{rc}, 0, "$pm: success: stage 1 exit 0" or diag $r->{err};
        is $st->{state}, 'done', "$pm: success: done" or diag $rig->status_file($id);
        is $rig->state_of('installed/ctrl-exec-agent'), '1.1.0', "$pm: success: agent at 1.1.0";
        like $rig->calls, $install_re->(0, "runs/$id/pkg", '1.1.0'), "$pm: success: the install command";
        like $rig->calls, qr{^init\.d/ctrl-exec-executor restart$}m, "$pm: the package's scripts restarted the services";
        is_deeply kept($rig), [ "ctrl-exec-agent_1.1.0_x86_64.$ext" ], "$pm: success: kept/ holds 1.1.0";
        ok !-e "$rig->{dir}/lock", "$pm: success: lock released";
        my $before = SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/before");
        like $before, qr/^active\.ctrl-exec-agent=1\npid\.ctrl-exec-agent=\d+$/m, "$pm: snapshot: the agent's procd pid";
        unlike $before, qr/ctrl-exec-api/, "$pm: snapshot: no API service on OpenWrt";

        # status of the done run removes the finished procd instance
        $r = $rig->run('status', $id);
        is $r->{rc}, 0, "$pm: status done: exit 0";
        like $rig->calls, qr/^ubus call service delete \{"name":"ctrl-exec-self-upgrade"\}$/m, "$pm: status removes the finished instance from procd";
        ok !-e "$rig->{s}/unit-$id.done", "$pm: and it is gone";
    }
    for my $case (
        [ 'the agent does not come back', sub { $_[0]->flag('broken-1.1.0') }, qr/^services: ctrl-exec-agent is not active/ ],
        [ 'self-ping fails', sub { $_[0]->flag('selfping-fail-1.1.0') }, qr/^self-ping: / ],
        [ 'nothing listens on the agent port', sub { $_[0]->flag('nolisten-1.1.0') }, qr/^listen: / ],
        [ 'the agent keeps restarting', sub { $_[0]->flag('flap-1.1.0') }, qr/^services: still restarting/ ],
        [ 'the install fails', sub { $_[0]->flag('fail-install-1.1.0') }, qr/^install: \Q@{[ $pm eq 'opkg' ? 'opkg install' : 'apk add' ]}\E failed/ ],
    ) {
        my ($what, $setup, $reason) = @$case;
        my $rig = $owrt->();
        $setup->($rig);
        my ($id, $st) = $upgrade->($rig);
        is $st->{state}, 'rolled-back', "$pm: $what: rolled back" or diag $rig->status_file($id);
        like $st->{reason} // '', $reason, "$pm: $what: the reason";
        is $rig->state_of('installed/ctrl-exec-agent'), '1.0.0', "$pm: $what: agent back at 1.0.0";
        like $rig->calls, $install_re->(1, 'kept', '1.0.0'), "$pm: $what: the kept set installed as a downgrade";
        ok !-e "$rig->{s}/opkg-no-downgrade-flag", "$pm: $what: opkg was not left refusing the downgrade";
        is_deeply kept($rig), [ "ctrl-exec-agent_1.0.0_x86_64.$ext" ], "$pm: $what: kept/ still 1.0.0";
        ok !-e "$rig->{dir}/lock", "$pm: $what: lock released";
    }
    {
        my $rig = $owrt->();
        $rig->flag('broken-1.1.0');
        $rig->flag('fail-install-1.0.0');
        my ($id, $st) = $upgrade->($rig);
        is $st->{state}, 'rollback-failed', "$pm: rollback install fails: rollback-failed" or diag $rig->status_file($id);
        like $st->{reason}, qr/^services: ctrl-exec-agent is not active.*; rollback: the rollback install failed/, "$pm: both reasons";
        my @rec = @{ $st->{recovery} // [] };
        my $inst = $pm eq 'opkg' ? 'opkg install --force-downgrade' : 'apk add --allow-untrusted --no-network';
        if ($pm eq 'opkg') {
            is shift(@rec), 'opkg flag installed ctrl-exec-agent', "$pm: recovery: the agent flagged installed first (opkg keeps its dependencies)";
        }
        like $rec[0], qr{^\Q$inst\E \S+/etc/ctrl-exec-upgrade/kept/ctrl-exec-agent_1\.0\.0_x86_64\.$ext$}, "$pm: recovery: install the kept set";
        is $rec[1], '/etc/init.d/ctrl-exec-executor restart', "$pm: recovery: restart the executor";
        is $rec[2], '/etc/init.d/ctrl-exec-agent restart', "$pm: recovery: restart the agent";
        like $rec[3], qr/^ctrl-exec-agent self-check && ctrl-exec-agent self-ping$/, "$pm: recovery: check";
        like $rig->syslog, qr/-p user\.err -- run $id: rollback failed; recover at the console: (?:opkg flag installed ctrl-exec-agent; )?\Q$inst\E /, "$pm: the recovery is in syslog";
        ok !-e "$rig->{dir}/lock", "$pm: rollback-failed: lock released";
    }
    # 0.14.18: a package manager that drops a dependency during the install
    if ($pm eq 'opkg') {
        # the bench router: the new version's postinst fails (opkg leaves it
        # unpacked); the rollback's opkg install then took perl-net-ssleay (one
        # other dependent, auto-installed) for an orphan and removed it
        my $rig = $owrt->();
        $rig->flag('fail-install-1.1.0');
        $rig->flag('opkg-orphans', 'perl');
        my ($id, $st) = $upgrade->($rig);
        is $st->{state}, 'rolled-back', "$pm: postinst fails, opkg orphan removal: rolled back" or diag $rig->status_file($id);
        is $rig->state_of('installed/perl'), '1', "$pm: the dependency is still installed";
        like $rig->calls, qr/^opkg flag installed ctrl-exec-agent\nopkg install --force-downgrade /m,
            "$pm: the unpacked agent flagged installed before the rollback install";
        like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr/ctrl-exec-agent is 'unpacked 1\.1\.0'; flagged installed/,
            "$pm: and the run's log says so";
    }
    {
        my $rig = $owrt->();
        $rig->flag('remove-on-install', 'perl');
        my ($id, $st) = $upgrade->($rig);
        is $st->{state}, 'rollback-failed', "$pm: a dependency removed by the install: rollback-failed" or diag $rig->status_file($id);
        like $st->{reason}, qr/^dependency: perl no longer installed \(removed by $pm; self-upgrade never downloads\); rollback: dependency: perl no longer installed/,
            "$pm: the reason names the dependency, for the install and the rollback";
        my @rec = @{ $st->{recovery} // [] };
        is $rec[0], ($pm eq 'opkg' ? 'opkg install perl' : 'apk add perl'), "$pm: recovery: install the dependency first";
        like $rig->syslog, qr/-p user\.err -- run $id: after the install, perl no longer installed/, "$pm: logged";
    }
    {
        my $rig = $owrt->();
        $rig->flag('selfcheck-fail-1.1.0');
        my ($id, $st) = $upgrade->($rig, no_rollback => 1);
        is $st->{state}, 'failed', "$pm: --no-rollback and a failure: failed" or diag $rig->status_file($id);
        is $rig->state_of('installed/ctrl-exec-agent'), '1.1.0', "$pm: left as installed";
    }

    # --- status: a lost procd instance -----------------------------------------------
    {
        my $rig = $owrt->();
        my $lost = 'fedcba9876543210';
        mkdir "$rig->{dir}/runs/$lost";
        SelfUpgradeRig::spew("$rig->{dir}/runs/$lost/status", "id=$lost\nstate=installing\nfrom=1.0.0\nto=1.1.0\nstarted=1\n");
        SelfUpgradeRig::spew("$rig->{dir}/lock", "$lost\n");
        $rig->flag('ubus-down');
        my $r = $rig->run('status', $lost);
        is $r->{rc}, 0, "$pm: procd out of reach: the run is not declared lost";
        like $r->{out}, qr/^state=installing$/m, "$pm: still installing";
        $rig->unflag('ubus-down');
        $rig->flag("unit-$lost.active");
        $r = $rig->run('status', $lost);
        like $r->{out}, qr/^state=installing$/m, "$pm: instance running: installing";
        $rig->unflag("unit-$lost.active");
        $r = $rig->run('status', $lost);
        is $r->{rc}, 1, "$pm: instance gone (a reboot): exit 1";
        like $r->{out}, qr/^reason=the upgrade unit ended without a result \(was installing\)$/m, "$pm: lost: the reason";
        ok !-e "$rig->{dir}/lock", "$pm: lost: lock freed";

        $rig->keep('1.0.0');
        $r = $rig->run('show');
        like $r->{out}, qr/^kept:\n  ctrl-exec-agent_1\.0\.0_x86_64\.$ext\n/m, "$pm: show: the kept set";
        like $r->{out}, qr/^installed:\n  ctrl-exec-agent 1\.0\.0\nkept:/m, "$pm: show: installed";
    }

    # --- receive: the bundle as the run's input (input=raw, base64) --------------
    {
        my $rig = $owrt->();
        my $bytes = join '', map { chr($_ % 256) } 0 .. 70000;
        my $run_in = sub {
            my ($in, @args) = @_;
            SelfUpgradeRig::spew("$rig->{t}/stdin", $in);
            open(my $save, '<&', \*STDIN) or die;
            open(STDIN, '<', "$rig->{t}/stdin") or die;
            my $r = $rig->run(@args);
            open(STDIN, '<&', $save) or die;
            return $r;
        };
        my $r = $run_in->(encode_base64($bytes), 'receive', '--file', 'b.tar.gz');
        is $r->{rc}, 0, "$pm: receive: exit 0" or diag $r->{err};
        is SelfUpgradeRig::slurp("$rig->{dir}/incoming/b.tar.gz"), $bytes, "$pm: receive: the bytes decoded exactly";
        like $r->{out}, qr/^received=b\.tar\.gz\nbytes=70001\nsha256=[0-9a-f]{64}$/, "$pm: receive: says what it wrote";
        is sprintf('%o', (stat "$rig->{dir}/incoming/b.tar.gz")[2] & 07777), '600', "$pm: receive: 0600";
        for my $l (1, 2, 3) {
            my $b = substr($bytes, 0, 300 + $l);
            $r = $run_in->(encode_base64($b, ''), 'receive', '--file', "p$l.tar.gz");
            is SelfUpgradeRig::slurp("$rig->{dir}/incoming/p$l.tar.gz"), $b, "$pm: receive: padding case $l";
        }
        $r = $run_in->(qq({"script":"x","args":[]}\n), 'receive', '--file', 'c.tar.gz');
        is $r->{rc}, 3, "$pm: receive: the context JSON (an entry without input=raw) -> exit 3";
        like $r->{err}, qr/the input is not base64/, "$pm: says so";
        ok !-e "$rig->{dir}/incoming/c.tar.gz" && !-e "$rig->{dir}/incoming/.c.tar.gz.part", "$pm: and writes nothing";
        $r = $run_in->('', 'receive', '--file', 'd.tar.gz');
        is $r->{rc}, 3, "$pm: receive: empty input -> exit 3";
        $r = $run_in->('QUJD=', 'receive', '--file', 'e.tar.gz');
        is $r->{rc}, 3, "$pm: receive: a length that is not a base64 one -> exit 3";
        for my $bad ([ 'receive' ], [ 'receive', '--file' ], [ 'receive', '--file', '../x' ],
                     [ 'receive', '--file', '.x' ], [ 'receive', '--file', 'x', 'y' ]) {
            $r = $run_in->('QUJD', @$bad);
            is $r->{rc}, 2, "$pm: receive usage: @$bad -> exit 2";
        }
        $rig->flag('uid', "1001\n");
        $r = $run_in->('QUJD', 'receive', '--file', 'f.tar.gz');
        is $r->{rc}, 3, "$pm: receive: not root -> refused";
        $rig->unflag('uid');

        # received, then upgraded as on Debian
        my $p = $rig->pkg('agent', '1.1.0');
        $rig->bundle('tmp.tar.gz', [ $p, $rig->pkg('agent', '1.0.0') ]);
        my $tgz = SelfUpgradeRig::slurp("$rig->{dir}/incoming/tmp.tar.gz");
        unlink "$rig->{dir}/incoming/tmp.tar.gz";
        $r = $run_in->(encode_base64($tgz), 'receive', '--file', 'up.tar.gz');
        is $r->{rc}, 0, "$pm: receive a bundle" or diag $r->{err};
        $r = $rig->run('upgrade', '--file', 'up.tar.gz', '--sha256',
                       join(',', $rig->sha($p), $rig->sha($rig->pkg('agent', '1.0.0'))), '--preview');
        is $r->{rc}, 10, "$pm: and upgrade --preview reads it" or diag $r->{err};
    }
}

# --- the Debian path is untouched by a stray OpenWrt marker? No: the marker is
# what makes a host OpenWrt. A Debian root without it still uses systemd.
{
    my $rig = SelfUpgradeRig->new;
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', seed => '1.0.0');
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
    is $r->{rc}, 10, 'debian: preview' or diag $r->{err};
    like $r->{out}, qr/^unit: systemd-run /m, 'debian: still systemd-run';
    like $r->{out}, qr/^restarts: .*\(the active ones of ctrl-exec-executor, ctrl-exec-agent, ctrl-exec-api\)$/m,
        'debian: the same restart line as phase 1';
}

done_testing;
