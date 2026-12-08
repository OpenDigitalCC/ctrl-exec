#!/usr/bin/perl
# t/self-upgrade-dispatcher.t
#
# T-131 phase 3: libexec/ctrl-exec-self-upgrade on a dispatcher host
# (ctrl-exec-common, -agent and -dispatcher installed). Stage 1: the bundle
# must hold all three at one version (each missing or mismatched package is
# refused, exit 3), the rollback set is three packages, the preview names the
# API restart and the maintenance run. Stage 2: the three install together,
# ctrl-exec-api is restarted (and left alone when it was down), the
# maintenance run is waited for and then refused when it does not end, and
# each dispatcher check - version, API, doctor, certificate, CA, registry -
# fails the upgrade in turn and rolls all three packages back; a new problem
# outside the checks is a note. t/lib/SelfUpgradeRig.pm.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/lib";
use SelfUpgradeRig;

plan skip_all => 'needs dpkg-deb and sha256sum'
    unless -x '/usr/bin/dpkg-deb' && -x '/usr/bin/dpkg' && `sh -c 'command -v sha256sum'`;

sub rig { SelfUpgradeRig->new(dispatcher => 1, @_) }

sub kept { my ($rig) = @_; [ sort map { s{.*/}{}r } glob "$rig->{dir}/kept/*.deb" ] }
my @KEPT_OLD = map { "ctrl-exec-$_" } ('agent_1.0.0_amd64.deb', 'common_1.0.0_all.deb', 'dispatcher_1.0.0_all.deb');
my @KEPT_NEW = map { s/1\.0\.0/1.1.0/r } @KEPT_OLD;

# upgrade(<rig>, %o): 1.0.0 -> 1.1.0 of all three packages; stage 2 runs at once.
sub upgrade {
    my ($rig, %o) = @_;
    $rig->flag('systemd-run-exec');
    $rig->keep('1.0.0', dispatcher => 1) unless $o{seed};
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', dispatcher => 1, $o{seed} ? (seed => '1.0.0') : ());
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
    my ($id) = $r->{out} =~ /^id=([0-9a-f]{16})$/m;
    return ($id, $id ? $rig->status_kv($id) : {}, $r);
}

sub refused {
    my ($rig, $what, $re, @args) = @_;
    my $r = $rig->run(@args);
    is $r->{rc}, 3, "refused: $what -> exit 3" or diag $r->{err};
    like $r->{err}, $re, "refused: $what - says why";
    is_deeply [ $rig->runs ], [], "refused: $what - no run directory left";
    unlike $rig->calls, qr/systemd-run/, "refused: $what - no unit started";
}

# --- stage 1: the bundle -------------------------------------------------------------
{
    my $rig = rig();
    $rig->keep('1.0.0', dispatcher => 1);
    my $c = $rig->deb('common', '1.1.0');
    my $a = $rig->deb('agent', '1.1.0');
    my $d = $rig->deb('dispatcher', '1.1.0');
    my $up = sub { my ($name, @debs) = @_; $rig->bundle($name, \@debs);
                   ('upgrade', '--file', $name, '--sha256', join(',', map { $rig->sha($_) } @debs)) };

    # the complete bundle: preview
    my @ok = $up->('ok.tar.gz', $c, $a, $d);
    my $r = $rig->run(@ok, '--preview');
    is $r->{rc}, 10, 'complete bundle: preview exit 10' or diag $r->{err};
    like $r->{out}, qr/^package ctrl-exec-common: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, 'preview: common';
    like $r->{out}, qr/^package ctrl-exec-agent: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, 'preview: agent';
    like $r->{out}, qr/^package ctrl-exec-dispatcher: 1\.0\.0 -> 1\.1\.0, sha256 matched$/m, 'preview: dispatcher';
    like $r->{out}, qr/^restarts: ctrl-exec-executor ctrl-exec-agent ctrl-exec-api /m, 'preview: the API restarts';
    like $r->{out}, qr/^interrupts: no runs in flight; ctrl-exec-api restarts, so API calls in progress are cut/m,
        'preview: what the API restart interrupts';
    like $r->{out}, qr/^maintenance: ctrl-exec-maintenance\.service is idle; stage 2 waits up to 120s/m, 'preview: maintenance idle';
    like $r->{out}, qr/^rollback: the kept set \(1\.0\.0\)$/m, 'preview: rollback set';
    is_deeply [ $rig->runs ], [], 'preview: nothing left';

    $rig->flag('svc/ctrl-exec-maintenance.activating');
    $r = $rig->run(@ok, '--preview');
    like $r->{out}, qr/^maintenance: ctrl-exec-maintenance\.service is running now; stage 2 waits up to 120s for it, then refuses$/m,
        'preview: maintenance running now';
    $rig->unflag('svc/ctrl-exec-maintenance.activating');

    # an agent-only preview says what it always said
    # (the agent-only host is covered by self-upgrade-stage1.t)

    # every one of the three missing in turn
    refused($rig, 'the dispatcher package missing', qr/no ctrl-exec-dispatcher at 1\.1\.0 \(every installed ctrl-exec package must be in it\)/,
            $up->('nod.tar.gz', $c, $a));
    refused($rig, 'the agent package missing', qr/no ctrl-exec-agent at 1\.1\.0/, $up->('noa.tar.gz', $c, $d));
    refused($rig, 'the common package missing', qr/no ctrl-exec-common at 1\.1\.0/, $up->('noc.tar.gz', $a, $d));

    # one version
    my $d2 = $rig->deb('dispatcher', '1.2.0');
    refused($rig, 'the three at two target versions', qr/more than one target version/, $up->('mix.tar.gz', $c, $a, $d2));

    # the dispatcher host's rollback set is three packages
    unlink glob "$rig->{dir}/kept/ctrl-exec-dispatcher_*";
    refused($rig, 'a kept set without the dispatcher package', qr/no rollback set is kept for the installed 1\.0\.0/, @ok);
    $r = $rig->run(@ok, '--no-rollback', '--preview');
    is $r->{rc}, 10, '--no-rollback previews without a kept set';
    like $r->{out}, qr/^rollback: none \(--no-rollback\)$/m, 'and says none';

    # the bundle carries the installed version: all three of it seed the set
    my @old = map { $rig->deb($_, '1.0.0') } qw(common agent dispatcher);
    my @all = ($c, $a, $d, @old);
    $rig->bundle('seed.tar.gz', \@all);
    $r = $rig->run('upgrade', '--file', 'seed.tar.gz', '--sha256', join(',', map { $rig->sha($_) } @all), '--preview');
    is $r->{rc}, 10, 'a bundle with the installed three: preview' or diag $r->{err};
    like $r->{out}, qr/^rollback: from the bundle \(1\.0\.0\), kept on start$/m, 'seeds the rollback set';

    # an installed set at two versions is refused
    $rig->install_state('ctrl-exec-dispatcher', '0.9.0');
    refused($rig, 'the installed packages at different versions', qr/different versions/, @ok);
}

# --- stage 2: the upgrade ------------------------------------------------------------
{
    my $rig = rig();
    my ($id, $st, $r) = upgrade($rig, seed => 1);
    is $r->{rc}, 0, 'success: stage 1 exit 0' or diag $r->{err};
    is $st->{state}, 'done', 'success: done' or diag $rig->status_file($id);
    is $st->{packages}, 'ctrl-exec-common,ctrl-exec-agent,ctrl-exec-dispatcher', 'success: status names the three packages';
    is $rig->state_of("installed/ctrl-exec-$_"), '1.1.0', "success: $_ at 1.1.0" for qw(common agent dispatcher);
    is_deeply kept($rig), \@KEPT_NEW, 'success: kept/ holds the three at 1.1.0';
    my $calls = $rig->calls;
    like $calls, qr/^systemctl restart ctrl-exec-api\.service$/m, 'success: ctrl-exec-api restarted by the install';
    like $calls, qr{^apt-get install -y .*pkg/ctrl-exec-common_1\.1\.0_all\.deb \S+pkg/ctrl-exec-agent_1\.1\.0_amd64\.deb \S+pkg/ctrl-exec-dispatcher_1\.1\.0_all\.deb$}m,
        'success: one install command for the three';
    like $calls, qr/^ctrl-exec-dispatcher --version$/m, 'health: the dispatcher version asked';
    like $calls, qr/^ctrl-exec-dispatcher doctor --json$/m, 'health: the dispatcher doctor run';
    my $before = SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/before");
    like $before, qr/^version\.ctrl-exec-dispatcher=installed 1\.0\.0$/m, 'snapshot: the dispatcher version';
    like $before, qr/^active\.ctrl-exec-api=1$/m, 'snapshot: the API was active';
    like $before, qr/^sha\.dcert=[0-9a-f]{64}$/m, 'snapshot: the dispatcher certificate';
    like $before, qr/^sha\.dca=[0-9a-f]{64}$/m, 'snapshot: the CA certificate';
    like $before, qr/^registry=2$/m, 'snapshot: the registry count';
    ok !-e "$rig->{dir}/lock", 'success: lock released';
}

# the API was not running: it is not started, and that is not a failure
{
    my $rig = rig(services => [qw(ctrl-exec-executor ctrl-exec-agent)]);
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'API inactive before: done' or diag $rig->status_file($id);
    unlike $rig->calls, qr/^systemctl (?:try-)?(?:re)?start ctrl-exec-api/m, q(API inactive before: never started);
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/before"), qr/^active\.ctrl-exec-api=0$/m, 'snapshot says so';
}

# the API restart was not done by the install: stage 2 restarts it once
{
    my $rig = rig();
    $rig->flag('no-restart');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'API not restarted by the install: restarted once, done' or diag $rig->status_file($id);
    like $rig->calls, qr/^systemctl restart ctrl-exec-api\.service$/m, 'stage 2 restarted the API';
}

# --- the maintenance run is waited for ---------------------------------------------
{
    my $rig = rig();
    $rig->flag('svc/ctrl-exec-maintenance.activating');
    $rig->flag('maint-ends-after', "3\n");
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'maintenance ends during the wait: the upgrade runs' or diag $rig->status_file($id);
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr/ctrl-exec-maintenance\.service is running; waiting up to 120s/,
        'the log says it waited';
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr/state waiting/, 'the run was in state waiting';
    my @sleeps = $rig->calls =~ /^sleep (\d+)$/mg;
    ok scalar(grep { $_ == 5 } @sleeps) >= 3, 'it slept between looks';
}
{
    my $rig = rig();
    $rig->flag('svc/ctrl-exec-maintenance.activating');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'failed', 'maintenance never ends: failed' or diag $rig->status_file($id);
    is $st->{refused}, 'maintenance-active', 'the refusal is named (refused=maintenance-active)';
    like $st->{reason}, qr/^ctrl-exec-maintenance\.service was still running after 120s: nothing was installed/, 'the reason';
    is $rig->state_of('installed/ctrl-exec-dispatcher'), '1.0.0', 'nothing installed';
    unlike $rig->calls, qr/apt-get install -y/, 'no install command ran';
    unlike $rig->calls, qr/--allow-downgrades/, 'and no rollback ran';
    ok !-e "$rig->{dir}/lock", 'the lock is released';
    my $s = $rig->run('status', $id);
    is $s->{rc}, 1, 'status exits 1 for the refused run';
}
{
    # an agent-only host does not look at the maintenance unit
    my $rig = SelfUpgradeRig->new;
    $rig->flag('svc/ctrl-exec-maintenance.activating');
    $rig->flag('systemd-run-exec');
    $rig->keep('1.0.0');
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0');
    $rig->run('upgrade', '--file', $n, '--sha256', $sha);
    unlike $rig->calls, qr/is-active ctrl-exec-maintenance/, 'agent-only host: maintenance never asked';
    my ($id) = $rig->runs;
    is $rig->status_kv($id)->{state}, 'done', 'agent-only host: done';
}

# --- each dispatcher check failing in turn -> all three rolled back ----------------------
for my $case (
    [ 'the dispatcher reports another version', sub { $_[0]->flag('dispver-wrong-1.1.0') },
      qr/^dispatcher: ctrl-exec-dispatcher --version reports '0\.0\.1', not 1\.1\.0/ ],
    [ 'ctrl-exec-api does not stay up', sub { $_[0]->flag('api-broken-1.1.0') },
      qr/^services: ctrl-exec-api is not active/ ],
    [ 'doctor reports a new config problem', sub {
          SelfUpgradeRig::spew("$_[0]{s}/ddoctor-1.1.0.json",
              '{"findings":[{"check":"api-config","fix":"","fixed":false,"severity":"problem","what":"x"}],"ok":false}') },
      qr/^dispatcher: doctor reports a new problem 'api-config'/ ],
    [ 'doctor gives no report', sub { SelfUpgradeRig::spew("$_[0]{s}/ddoctor-1.1.0.json", "not json\n") },
      qr/^dispatcher: doctor --json gave no report/ ],
    [ 'the registry loses an entry', sub { $_[0]->flag('change-registry-1.1.0') },
      qr/^pairing: the registry holds 1 agents, 2 before/ ],
) {
    my ($what, $setup, $reason) = @$case;
    my $rig = rig();
    $setup->($rig);
    my ($id, $st, $r) = upgrade($rig);
    is $r->{rc}, 0, "$what: stage 1 started" or diag $r->{err};
    # a registry entry the install removed is not put back by reinstalling the old packages
    my $expect = $what =~ /registry/ ? 'rollback-failed' : 'rolled-back';
    is $st->{state}, $expect, "$what: $expect" or diag $rig->status_file($id);
    like $st->{reason} // '', $reason, "$what: the reason names the failed check";
    if ($expect eq 'rolled-back') {
        is $rig->state_of("installed/ctrl-exec-$_"), '1.0.0', "$what: $_ back at 1.0.0" for qw(common agent dispatcher);
        is_deeply kept($rig), \@KEPT_OLD, "$what: kept/ still holds the three at 1.0.0";
    }
    like $rig->calls, qr{^apt-get install -y --allow-downgrades .*kept/ctrl-exec-common_1\.0\.0_all\.deb \S+kept/ctrl-exec-agent_1\.0\.0_amd64\.deb \S+kept/ctrl-exec-dispatcher_1\.0\.0_all\.deb$}m,
        "$what: the kept three were installed with --allow-downgrades";
    ok !-e "$rig->{dir}/lock", "$what: lock released";
}

# --- the certificate and CA changed by the install: the rollback cannot restore them ---
for my $case ([ 'dcert', 'dispatcher certificate' ], [ 'dca', 'CA certificate' ]) {
    my ($k, $what) = @$case;
    my $rig = rig();
    $rig->flag("change-$k-1.1.0");
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rollback-failed', "$what changed: rollback-failed" or diag $rig->status_file($id);
    like $st->{reason}, qr/^pairing: the dispatcher's $k \(\S+\.crt\) changed; rollback: pairing: /, "$what changed: the reason names it";
    is $rig->state_of('installed/ctrl-exec-dispatcher'), '1.0.0', "$what changed: the old packages were installed";
    my @rec = @{ $st->{recovery} // [] };
    is $rec[0], 'dpkg --configure -a', "$what changed: recovery commands";
}

# --- a legacy-layout host (config in /etc/ctrl-exec, run in place) ------------------
{
    my $rig = rig(legacy_dir => 1);
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'legacy directory: done' or diag $rig->status_file($id);
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/before"), qr/^sha\.dcert=[0-9a-f]{64}$/m,
        'legacy directory: the certificate under /etc/ctrl-exec is in the snapshot';
}
{
    my $rig = rig(legacy_dir => 1);
    $rig->flag('change-dcert-1.1.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rollback-failed', 'legacy directory, certificate changed: detected' or diag $rig->status_file($id);
    like $st->{reason}, qr{^pairing: the dispatcher's dcert \(\S+/etc/ctrl-exec/dispatcher\.crt\) changed},
        'legacy directory: the reason names the file under /etc/ctrl-exec';
}
{
    my $rig = rig(legacy_dir => 1);
    $rig->flag('change-dca-1.1.0');
    my ($id, $st) = upgrade($rig);
    like $st->{reason} // '', qr{dca \(\S+/etc/ctrl-exec/ca\.crt\) changed}, 'legacy directory, CA changed: detected';
}
# the new directory wins when it holds a config too
{
    my $rig = rig();
    SelfUpgradeRig::spew("$rig->{r}/etc/ctrl-exec/ctrl-exec.conf", "cert = x\n") if mkdir "$rig->{r}/etc/ctrl-exec";
    $rig->flag('change-dcert-1.1.0');
    my ($id, $st) = upgrade($rig);
    like $st->{reason} // '', qr{etc/ctrl-exec-dispatcher/dispatcher\.crt\) changed}, 'both directories: the new one is used';
}

# --- a dispatcher certificate absent before the install: a note ---------------------
{
    my $rig = rig(no_dcert => 1);
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'certificate absent before: not a refusal, done' or diag $rig->status_file($id);
    ok scalar(grep { /^the dispatcher dcert file \(\S+dispatcher\.crt\) is absent before the install: the check of it proves nothing$/ } @{ $st->{note} // [] }),
        'certificate absent before: a note says the check proves nothing' or diag $rig->status_file($id);
    ok !scalar(grep { /dca file/ } @{ $st->{note} // [] }), 'no note for the CA that is there';
}
{
    my $rig = rig();
    my ($id, $st) = upgrade($rig);
    ok !scalar(grep { /absent before/ } @{ $st->{note} // [] }), 'files present: no such note';
}

# --- a new doctor problem outside the checks: a note --------------------------------
{
    my $rig = rig();
    SelfUpgradeRig::spew("$rig->{s}/ddoctor-1.1.0.json",
        '{"findings":[{"check":"agent-cert-pinned-expiry","fix":"","fixed":false,"severity":"problem","what":"x"}],"ok":false}');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'a new problem outside the checks: done' or diag $rig->status_file($id);
    ok scalar(grep { /^dispatcher doctor: new problem 'agent-cert-pinned-expiry'/ } @{ $st->{note} // [] }), 'it is a note';
}
# a config problem that was there before is not new
{
    my $rig = rig();
    my $j = '{"findings":[{"check":"api-config","fix":"","fixed":false,"severity":"problem","what":"x"}],"ok":false}';
    SelfUpgradeRig::spew("$rig->{s}/ddoctor-1.0.0.json", $j);
    SelfUpgradeRig::spew("$rig->{s}/ddoctor-1.1.0.json", $j);
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'a problem that was there before: done' or diag $rig->status_file($id);
}

# --- install failing on a dispatcher host -> all three back ---------------------------
{
    my $rig = rig();
    $rig->flag('fail-install-1.1.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rolled-back', 'install fails: rolled back' or diag $rig->status_file($id);
    is $rig->state_of("installed/ctrl-exec-$_"), '1.0.0', "install fails: $_ at 1.0.0" for qw(common agent dispatcher);
}

# --- show covers the three -------------------------------------------------------------
{
    my $rig = rig();
    $rig->keep('1.0.0', dispatcher => 1);
    my $r = $rig->run('show');
    like $r->{out}, qr/^  ctrl-exec-dispatcher 1\.0\.0$/m, 'show: the dispatcher installed';
    like $r->{out}, qr/^  ctrl-exec-dispatcher_1\.0\.0_all\.deb$/m, 'show: the dispatcher in the kept set';
}

done_testing;
