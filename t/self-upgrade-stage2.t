#!/usr/bin/perl
# t/self-upgrade-stage2.t
#
# T-131: stage 2 of libexec/ctrl-exec-self-upgrade - the unit that installs,
# checks the host against the snapshot taken before the install, and rolls
# back to the kept set. systemd-run is stubbed to run the unit's command at
# once, so each case is one upgrade call followed by its final state. Cases:
# success; each health check failing in turn (rollback, the check named as
# the reason); a check failing before and after (no rollback, a note); a
# service not restarted by the install (restarted once, then passes); the
# install failing; the rollback failing (rollback-failed with the recovery
# commands); --no-rollback and a failure (failed). t/lib/SelfUpgradeRig.pm.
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

ok -f $SelfUpgradeRig::SCRIPT, 'the script exists' or BAIL_OUT("no $SelfUpgradeRig::SCRIPT");

# upgrade(<rig>, %o): 1.0.0 -> 1.1.0 (o{seed} adds the 1.0.0 packages to the
# bundle, else kept/ holds them unless o{no_rollback}); stage 2 runs at once.
# Returns (id, status hash, stage-1 result).
sub upgrade {
    my ($rig, %o) = @_;
    $rig->flag('systemd-run-exec');
    $rig->keep('1.0.0') unless $o{seed} || $o{no_rollback};
    my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0', $o{seed} ? (seed => '1.0.0') : ());
    my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha, $o{no_rollback} ? '--no-rollback' : ());
    my ($id) = $r->{out} =~ /^id=([0-9a-f]{16})$/m;
    return ($id, $id ? $rig->status_kv($id) : {}, $r);
}

sub kept { my ($rig) = @_; [ sort map { s{.*/}{}r } glob "$rig->{dir}/kept/*.deb" ] }
my @KEPT_OLD = ('ctrl-exec-agent_1.0.0_amd64.deb', 'ctrl-exec-common_1.0.0_all.deb');
my @KEPT_NEW = ('ctrl-exec-agent_1.1.0_amd64.deb', 'ctrl-exec-common_1.1.0_all.deb');

# --- success ------------------------------------------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    my ($id, $st, $r) = upgrade($rig, seed => 1);
    is $r->{rc}, 0, 'success: stage 1 exit 0' or diag $r->{err};
    is $st->{state}, 'done', 'success: state done' or diag $rig->status_file($id);
    ok $st->{finished} >= $st->{started}, 'success: finished recorded';
    is $rig->state_of('installed/ctrl-exec-agent'), '1.1.0', 'success: agent at 1.1.0';
    is $rig->state_of('installed/ctrl-exec-common'), '1.1.0', 'success: common at 1.1.0';
    is_deeply kept($rig), \@KEPT_NEW, 'success: kept/ now holds the installed 1.1.0';
    ok !-e "$rig->{dir}/runs/$id/pkg", 'success: the run\'s package copies are removed';
    ok !-e "$rig->{dir}/lock", 'success: lock released';
    my $calls = $rig->calls;
    like $calls, qr/^sleep 0$/m, 'success: stage 2 waits before it starts';
    like $calls, qr{^apt-get install -y -o Dir::Etc::SourceList=\S+/runs/$id/apt/sources\.list -o Dir::Etc::SourceParts=\S+/runs/$id/apt/sources\.list\.d -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold \S+/runs/$id/pkg/ctrl-exec-common_1\.1\.0_all\.deb \S+/runs/$id/pkg/ctrl-exec-agent_1\.1\.0_amd64\.deb$}m,
        'success: the install command, with an empty source list (offline)';
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr{apt-get install \S+/runs/$id/pkg/ctrl-exec-common_1\.1\.0_all\.deb \S+/runs/$id/pkg/ctrl-exec-agent_1\.1\.0_amd64\.deb},
        'success: the log names the package files';
    ok !-e "$rig->{dir}/runs/$id/apt", 'success: the empty source list is removed';
    unlike $calls, qr/--allow-downgrades/, 'success: an upgrade does not allow downgrades';
    my $before = SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/before");
    like $before, qr/^version\.ctrl-exec-agent=installed 1\.0\.0$/m, 'snapshot: versions';
    like $before, qr/^active\.ctrl-exec-agent=1$/m, 'snapshot: services';
    like $before, qr/^pid\.ctrl-exec-agent=\d+$/m, 'snapshot: pids';
    like $before, qr/^active\.ctrl-exec-api=0$/m, 'snapshot: an inactive service';
    like $before, qr/^check\.(executor|selfcheck|selfping)=pass$/m, 'snapshot: checks';
    like $before, qr/^sha\.cert=[0-9a-f]{64}$/m, 'snapshot: pairing files';
    like $calls, qr/^ctrl-exec-agent self-check$/m, 'health: self-check run';
    like $calls, qr/^ctrl-exec-agent self-ping$/m, 'health: self-ping run';
    like $calls, qr/^ctrl-exec-agent doctor --json$/m, 'health: doctor run';
    my $log = SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log");
    like $log, qr/state installing/, 'the run log records the states';
    like $rig->syslog, qr/run $id: done \(1\.0\.0 -> 1\.1\.0\)/, 'success: logged to syslog';

    # the next upgrade has a kept set (the one just installed)
    $rig->unflag('systemd-run-exec');
    my ($n, $sha) = $rig->std_bundle('c.tar.gz', '1.2.0');
    my $r2 = $rig->run('upgrade', '--file', $n, '--sha256', $sha, '--preview');
    is $r2->{rc}, 10, 'after a success the next upgrade needs no seed' or diag $r2->{err};
    like $r2->{out}, qr/^rollback: the kept set \(1\.1\.0\)$/m, 'and rolls back to the new kept set';
}

# --- each health check failing in turn -> rolled back -------------------------------
for my $case (
    [ 'the agent does not stay up', sub { $_[0]->flag('broken-1.1.0') }, qr/^services: ctrl-exec-agent is not active/ ],
    [ 'self-check fails', sub { $_[0]->flag('selfcheck-fail-1.1.0') }, qr/^self-check: / ],
    [ 'self-ping fails', sub { $_[0]->flag('selfping-fail-1.1.0') }, qr/^self-ping: / ],
    [ 'nothing listens on the agent port', sub { $_[0]->flag('nolisten-1.1.0') }, qr/^listen: nothing listens on the agent's port 7443$/ ],
    [ 'the agent keeps restarting (active at each look, a new pid each time)', sub { $_[0]->flag('flap-1.1.0') }, qr/^services: still restarting \(/ ],
    [ 'the executor has a problem', sub { $_[0]->flag('executor-fail-1.1.0') }, qr/^executor: doctor reports an executor problem/ ],
    [ 'a package not at the target', sub {
          # the install "succeeds" but leaves the agent at the old version
          my $rig = shift;
          SelfUpgradeRig::spew("$rig->{bin}/apt-get.real", SelfUpgradeRig::slurp("$rig->{bin}/apt-get"));
          SelfUpgradeRig::spew("$rig->{s}/fail-install-none", '');
          SelfUpgradeRig::spew("$rig->{bin}/apt-get", <<'SH');
#!/bin/sh
case "$*" in *--allow-downgrades*|*--simulate*) exec sh "$(dirname "$0")/apt-get.real" "$@" ;; esac
echo "apt-get $*" >> "$STUB_S/calls"
echo 1.1.0 > "$STUB_S/installed/ctrl-exec-common"
exit 0
SH
          chmod 0755, "$rig->{bin}/apt-get";
      }, qr/^package: ctrl-exec-agent is 'installed 1\.0\.0', not installed at 1\.1\.0/ ],
) {
    my ($what, $setup, $reason) = @$case;
    my $rig = SelfUpgradeRig->new;
    $setup->($rig);
    my ($id, $st, $r) = upgrade($rig);
    is $r->{rc}, 0, "$what: stage 1 started" or diag $r->{err};
    is $st->{state}, 'rolled-back', "$what: rolled back" or diag $rig->status_file($id);
    like $st->{reason} // '', $reason, "$what: the reason names the failed check";
    is $rig->state_of('installed/ctrl-exec-agent'), '1.0.0', "$what: agent back at 1.0.0";
    is $rig->state_of('installed/ctrl-exec-common'), '1.0.0', "$what: common back at 1.0.0";
    like $rig->calls, qr{^apt-get install -y --allow-downgrades -o Dir::Etc::SourceList=\S+ .*kept/ctrl-exec-common_1\.0\.0_all\.deb \S+kept/ctrl-exec-agent_1\.0\.0_amd64\.deb$}m,
        "$what: the kept set was installed with --allow-downgrades";
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr{apt-get install \S+kept/ctrl-exec-common_1\.0\.0_all\.deb \S+kept/ctrl-exec-agent_1\.0\.0_amd64\.deb},
        "$what: the log names the kept files";
    is_deeply kept($rig), \@KEPT_OLD, "$what: kept/ still holds 1.0.0";
    ok -f "$rig->{dir}/runs/$id/pkg/ctrl-exec-agent_1.1.0_amd64.deb", "$what: the target packages are left for inspection";
    ok !-e "$rig->{dir}/lock", "$what: lock released";
}

# --- pairing changed by the install: reinstalling the old packages does not
# restore the agent's files, so the rollback's own check fails too: the host
# needs the console, and the status says so -----------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('change-cert-1.1.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rollback-failed', 'pairing changed: rollback-failed' or diag $rig->status_file($id);
    like $st->{reason}, qr/^pairing: the agent's cert \(\S+agent\.crt\) changed; rollback: pairing: /,
        'pairing changed: the reason names the check';
    is $rig->state_of('installed/ctrl-exec-agent'), '1.0.0', 'pairing changed: the old packages were installed';
}

# --- the listen check failing before and after: a note, done ---------------------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('nolisten-1.0.0');
    $rig->flag('nolisten-1.1.0');
    $rig->net_refresh;
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'listen failing before and after: done' or diag $rig->status_file($id);
    ok scalar(grep { /^listen failed before the install/ } @{ $st->{note} // [] }),
        'listen failing before is a note';
}

# --- a check failing before and after: no rollback, a note ---------------------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('selfcheck-fail-1.0.0');
    $rig->flag('selfcheck-fail-1.1.0');
    SelfUpgradeRig::spew("$rig->{s}/doctor-1.1.0.json",
        '{"findings":[{"check":"newcheck","fix":"","fixed":false,"severity":"problem","what":"x"}],"ok":false}');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'a check failing before and after: done' or diag $rig->status_file($id);
    ok scalar(grep { /^selfcheck failed before the install/ } @{ $st->{note} // [] }),
        'the check that failed before is a note';
    ok scalar(grep { /^doctor: new problem 'newcheck'/ } @{ $st->{note} // [] }),
        'a new doctor problem outside the checks is a note, not a rollback';
}

# --- a service the install did not restart: restarted once, then passes --------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('no-restart');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'done', 'not restarted by the install: restarted once, done' or diag $rig->status_file($id);
    like $rig->calls, qr/^systemctl restart ctrl-exec-executor\.service$/m, 'the executor was restarted by stage 2';
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr/has the pid it had before the install; restarting it once/,
        'and the log says why';
}
{
    # the pid never changes (a restart that does not take): rolled back
    my $rig = SelfUpgradeRig->new;
    $rig->flag('no-restart');
    SelfUpgradeRig::spew("$rig->{bin}/systemctl", SelfUpgradeRig::slurp("$rig->{bin}/systemctl")
        =~ s/^    restart\|try-restart\)\n/    restart|try-restart)\n        [ "\$(cat "\$STUB_S\/installed\/ctrl-exec-agent")" = 1.1.0 ] && exit 0\n/mr);
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rolled-back', 'pid unchanged after a restart: rolled back' or diag $rig->status_file($id);
    like $st->{reason}, qr/^services: ctrl-exec-executor was not restarted \(same pid after a restart\)/, 'the reason says so';
}

# --- the install itself fails -> rolled back ---------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('fail-install-1.1.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rolled-back', 'install fails: rolled back' or diag $rig->status_file($id);
    like $st->{reason}, qr/^install: apt-get install failed/, 'install fails: the reason';
}

# --- the rollback fails -> rollback-failed with the recovery commands ----------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('broken-1.1.0');
    $rig->flag('fail-install-1.0.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rollback-failed', 'rollback install fails: rollback-failed' or diag $rig->status_file($id);
    like $st->{reason}, qr/^services: ctrl-exec-agent is not active.*; rollback: the rollback install failed/,
        'the reason names the first failure and the rollback\'s';
    my @rec = @{ $st->{recovery} // [] };
    is $rec[0], 'dpkg --configure -a', 'recovery: finish dpkg';
    like $rec[1], qr{^apt-get install --allow-downgrades .*/kept/ctrl-exec-common_1\.0\.0_all\.deb .*/kept/ctrl-exec-agent_1\.0\.0_amd64\.deb$},
        'recovery: install the kept set';
    like $rec[2], qr/^systemctl restart ctrl-exec-executor ctrl-exec-agent$/, 'recovery: restart';
    like $rig->syslog, qr/-p user\.err -- run $id: rollback failed; recover at the console/, 'the recovery is in syslog';
    like SelfUpgradeRig::slurp("$rig->{dir}/runs/$id/log"), qr/rollback failed; recover at the console/, 'and in the run log';
    ok !-e "$rig->{dir}/lock", 'rollback-failed: lock released';
    is_deeply kept($rig), \@KEPT_OLD, 'rollback-failed: the kept set is on disk for the console';
}
{
    my $rig = SelfUpgradeRig->new;
    # the rollback installs, but its health check fails: the agent, running
    # 1.0.0 in the snapshot, does not come back once restarted after it
    $rig->flag('broken-1.1.0');
    $rig->flag('broken-1.0.0');
    my ($id, $st) = upgrade($rig);
    is $st->{state}, 'rollback-failed', 'rollback health fails: rollback-failed' or diag $rig->status_file($id);
    like $st->{reason}, qr/; rollback: services: ctrl-exec-agent is not active/, 'the rollback\'s failed check is named';
    is $rig->state_of('installed/ctrl-exec-agent'), '1.0.0', 'the kept packages were installed';
}

# --- --no-rollback and a failure -> failed -------------------------------------------
{
    my $rig = SelfUpgradeRig->new;
    $rig->flag('selfcheck-fail-1.1.0');
    my ($id, $st) = upgrade($rig, no_rollback => 1);
    is $st->{state}, 'failed', '--no-rollback and a failure: failed' or diag $rig->status_file($id);
    like $st->{reason}, qr/^self-check: /, 'the reason';
    ok scalar(grep { /--no-rollback: the host is as the package manager left it/ } @{ $st->{note} // [] }), 'a note says nothing was rolled back';
    is $rig->state_of('installed/ctrl-exec-agent'), '1.1.0', 'left as installed';
    unlike $rig->calls, qr/--allow-downgrades/, 'no rollback install';
    ok !-e "$rig->{dir}/lock", 'lock released';
}

# --- stage 2 refuses a run it does not hold the lock for ------------------------------
{
    my $rig = SelfUpgradeRig->new;
    my ($id) = do {
        $rig->keep('1.0.0');
        my ($n, $sha) = $rig->std_bundle('b.tar.gz', '1.1.0');
        my $r = $rig->run('upgrade', '--file', $n, '--sha256', $sha);
        $r->{out} =~ /^id=([0-9a-f]{16})$/m;
    };
    SelfUpgradeRig::spew("$rig->{dir}/lock", "0000000000000000\n");
    my $r = $rig->run_as("$rig->{dir}/runs/$id/stage2", $id);
    is $r->{rc}, 1, 'stage 2 without the lock: exit 1';
    is $rig->status_kv($id)->{state}, 'failed', 'and the run is failed';
    unlike $rig->calls, qr/apt-get install -y/, 'nothing installed';
    $r = $rig->run_as("$rig->{dir}/runs/$id/stage2", '../x');
    is $r->{rc}, 2, 'stage 2 with a bad id: exit 2';
}

done_testing;
