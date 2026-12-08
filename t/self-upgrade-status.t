#!/usr/bin/perl
# t/self-upgrade-status.t
#
# T-131: `ctrl-exec-self-upgrade status <id>` and `show`. status prints the
# run's key=value lines and exits 0 for pending, installing, checking,
# rolling-back and done, 1 for failed, rolled-back and rollback-failed, 4 for
# an unknown id; a run in a non-final state whose unit is gone (a reboot) is
# reported, and recorded, as failed and its lock freed. show lists the
# installed versions, the kept set, the lock and the last five runs.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/lib";
use SelfUpgradeRig;

ok -f $SelfUpgradeRig::SCRIPT, 'the script exists' or BAIL_OUT("no $SelfUpgradeRig::SCRIPT");

my $rig = SelfUpgradeRig->new;
my $n = 0;
sub fake_run {
    my ($state, %o) = @_;
    my $id = sprintf '%016x', 0xa0 + $n++;
    mkdir "$rig->{dir}/runs/$id";
    SelfUpgradeRig::spew("$rig->{dir}/runs/$id/status", join '',
        "id=$id\nstate=$state\nfrom=1.0.0\nto=1.1.0\npackages=ctrl-exec-common,ctrl-exec-agent\n",
        "started=" . (1000 + $n) . "\n");
    $rig->flag("unit-$id.active") if $o{unit};
    return $id;
}

my %want = (pending => 0, installing => 0, checking => 0, 'rolling-back' => 0, done => 0,
            failed => 1, 'rolled-back' => 1, 'rollback-failed' => 1);
for my $state (sort keys %want) {
    my $id = fake_run($state, unit => 1);
    my $r = $rig->run('status', $id);
    is $r->{rc}, $want{$state}, "status $state: exit $want{$state}";
    like $r->{out}, qr/^id=$id\nstate=\Q$state\E\nfrom=1\.0\.0\nto=1\.1\.0\n/, "status $state: key=value lines";
}

my $r = $rig->run('status', 'ffffffffffffffff');
is $r->{rc}, 4, 'status of an unknown id: exit 4';
like $r->{err}, qr/unknown id ffffffffffffffff/, 'says so';

# a run left installing by a reboot: its unit is gone
my $lost = fake_run('installing');
SelfUpgradeRig::spew("$rig->{dir}/lock", "$lost\n");
$r = $rig->run('status', $lost);
is $r->{rc}, 1, 'a lost run: exit 1';
like $r->{out}, qr/^state=failed$/m, 'a lost run: failed';
like $r->{out}, qr/^reason=the upgrade unit ended without a result \(was installing\)$/m, 'a lost run: the reason';
like $r->{out}, qr/^finished=\d+$/m, 'a lost run: finished';
is $rig->status_kv($lost)->{state}, 'failed', 'a lost run: recorded on disk';
ok !-e "$rig->{dir}/lock", 'a lost run: its lock is freed';
like $rig->syslog, qr/run $lost: the upgrade unit ended without a result/, 'a lost run: logged';

# a final state is never rewritten, whether or not the unit is there
my $done = fake_run('done');
$r = $rig->run('status', $done);
is $r->{rc}, 0, 'done without a unit: still done';

# show
$rig->keep('1.0.0');
$r = $rig->run('show');
is $r->{rc}, 0, 'show: exit 0';
like $r->{out}, qr/^installed:\n  ctrl-exec-common 1\.0\.0\n  ctrl-exec-agent 1\.0\.0\n/m, 'show: installed versions';
like $r->{out}, qr/^kept:\n  ctrl-exec-agent_1\.0\.0_amd64\.deb\n  ctrl-exec-common_1\.0\.0_all\.deb\n/m, 'show: the kept set';
like $r->{out}, qr/^lock: none$/m, 'show: the lock';
my @lines = $r->{out} =~ /^  ([0-9a-f]{16}) /mg;
is scalar(@lines), 5, 'show: at most five runs';
is $lines[0], $done, 'show: newest first';
like $r->{out}, qr/^  $done done 1\.0\.0 -> 1\.1\.0 started=\d+$/m, 'show: a run line';

# status and show change nothing but a lost run's state
unlike $rig->calls, qr/apt-get|systemd-run|systemctl (restart|try-restart)/, 'status and show install and start nothing';

done_testing;
