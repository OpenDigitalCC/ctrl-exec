#!/usr/bin/perl
# tools/registry-bench.pl - time the agent registry at fleet size (T-025).
#
# Builds a registry of N agent records (default 10,000) in a temporary
# directory, then times, in this one process:
#   list_agents        first call, then a second call (nothing changed)
#   list_agents        after one record is rewritten
#   discovery          Exec::API's /discovery handler with every registered
#                      agent: the registry part only (names, resolution to
#                      targets); the auth hook, the agent fan-out and the reply
#                      are stubbed. First call, second call, and in a forked
#                      child of this process (the API forks one per request)
# and reports the resident memory after. Not part of the test suite. Run it
# alone, at low priority, as the project's heavy-run rule says:
#
#   nice -n 19 taskset -c 0,1 timeout 10m perl -Ilib tools/registry-bench.pl [N]
#
# It reads and writes only its own temporary directory, and makes no network
# access.
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw(tempdir);
use Time::HiRes qw(time);
use JSON       qw(encode_json);

use Exec::Registry qw();
use Exec::API      qw();
use Exec::Auth     qw();
use Exec::Engine   qw();

my $N   = shift // 10_000;
my $dir = tempdir(CLEANUP => 1);

# Every Registry entry point reads this directory instead of the default one.
{
    no warnings qw(redefine once);
    for my $f (qw(list_agents list_hostnames get_agent did_you_mean)) {
        my $real = \&{"Exec::Registry::$f"};
        no strict 'refs';
        *{"Exec::Registry::$f"} = sub (@a) { $real->(@a, registry_dir => $dir) };
    }
    my $real_rd = \&Exec::Registry::resolve_dispatch;
    *Exec::Registry::resolve_dispatch = sub ($refs, %o) { $real_rd->($refs, %o, registry_dir => $dir) };
    *Exec::Auth::check = sub { { ok => 1 } };
    *Exec::Engine::capabilities_all = sub (%o) {
        [ map { { host => $_->{name}, status => 'error', error => 'bench' } } @{ $o{hosts} } ] };
    *Exec::API::_send_json = sub ($conn, $status, $data) { $$conn = scalar keys %{ $data->{hosts} } };
}

# A record shaped like a real one (about 450 bytes).
sub record ($i) {
    my $h = sprintf 'agent-%05d.fleet.example', $i;
    return { hostname => $h, ip => '10.' . int($i / 65536) % 256 . '.' . int($i / 256) % 256 . '.' . $i % 256,
             paired => '2026-11-01T10:00:00Z', expiry => 'Nov  1 10:00:00 2027 GMT',
             reqid => sprintf('%016x', $i), dispatcher_serial => 'ab' x 16,
             serial_status => 'current', serial_confirmed => '2026-11-02T10:00:00Z',
             agent_cn => $h, agent_cn_source => 'pairing', port => 7443, lookup_by => 'hostname',
             cert_algorithm => 'rsa', mldsa => 1, version => '0.14.30',
             tags => { role => 'web', site => 'dc' . $i % 4 } };
}

my $t0 = time;
for my $i (1 .. $N) {
    open my $fh, '>', sprintf('%s/agent-%05d.fleet.example.json', $dir, $i) or die $!;
    print $fh encode_json(record($i));
    close $fh;
}
printf "registry: %d records in %s (built in %.2fs)\n", $N, $dir, time - $t0;
# The records of a real registry were written well before they are read: wait
# until they are older than $SETTLE (2 s, whole-second times), the age at which
# the list_agents cache (T-025) keeps a record it has read rather than read it
# again.
Time::HiRes::sleep(3.5);

sub timed ($label, $code) {
    my $t = time;
    my $r = $code->();
    printf "%-44s %8.1f ms  (%s)\n", $label, (time - $t) * 1000, $r;
    return $r;
}

sub discovery () {
    my $conn;
    Exec::API::_handle_discovery(\$conn, '127.0.0.1', '', {});
    return "$conn hosts";
}

timed('list_agents, first call',  sub { scalar @{ Exec::Registry::list_agents() } . ' agents' });
timed('list_agents, second call', sub { scalar @{ Exec::Registry::list_agents() } . ' agents' });
Exec::Registry::update_agent_tags(hostname => 'agent-00001.fleet.example', tags => { role => 'db' },
    registry_dir => $dir);
timed('list_agents, after one record is rewritten', sub { scalar @{ Exec::Registry::list_agents() } . ' agents' });
timed('discovery (registry part), first call',  \&discovery);
timed('discovery (registry part), second call', \&discovery);

pipe(my $r, my $w) or die $!;
my $pid = fork() // die "fork: $!";
unless ($pid) {
    close $r;
    my $t = time;
    my $out = discovery();
    printf $w "%-44s %8.1f ms  (%s)\n", 'discovery, in a forked child (per request)', (time - $t) * 1000, $out;
    close $w;
    require POSIX;
    POSIX::_exit(0);
}
close $w;
print <$r>;
waitpid $pid, 0;

open my $st, '<', '/proc/self/status' or die $!;
print grep { /^VmRSS/ } <$st>;
