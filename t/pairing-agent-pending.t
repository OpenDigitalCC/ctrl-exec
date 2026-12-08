#!/usr/bin/perl
# t/pairing-agent-pending.t
#
# T-135: while request-pairing waits for approval, its pairing code is readable
# (stdout flushed at once even into a file, the pairing-request file in the
# state directory, one log line), and the file is gone when the wait ends
# (approved, denied or timed out). request-pairing --wait retries while the
# dispatcher is unreachable or closed, until it opens or the time is up;
# the default (0) fails at once as before.
#
# Runs the real mode_request_pairing against a real pairing listener; the
# agent's /etc and /var/lib paths are redirected to a temp directory in a
# driver script (see t/pairing-background-detach.t).

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp  qw(tempdir);
use JSON        qw(decode_json);
use FindBin     qw($Bin);
use POSIX       qw();
use Time::HiRes qw(sleep time);
use lib         "$Bin/../lib", "$Bin/lib";
use ChildGuard  qw(guarded_fork);

use Exec::CA      qw();
use Exec::Pairing qw();

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;

require IO::Select;
require IO::Socket::INET;

my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
ChildGuard::deadline(240);

sub slurp ($p) { open my $fh, '<', $p or return ''; local $/; return scalar <$fh> }

my $ca_dir = "$dir/ca";
mkdir $ca_dir or die;
{
    open my $se, '>&', \*STDERR or die;
    open STDERR, '>', '/dev/null';
    Exec::CA::generate_ca(ca_dir => $ca_dir, bits => 2048);
    Exec::CA::generate_dispatcher_cert(ca_dir => $ca_dir, bits => 2048,
        cert => "$ca_dir/dispatcher.crt", key => "$ca_dir/dispatcher.key");
    open STDERR, '>&', $se;
}
my $rdir = "$dir/registry";
mkdir $rdir or die;

# A real pairing listener; port 0 picks one, reported through a pipe.
my $n = 0;
sub start_listener ($pdir, $port = 0) {
    pipe my $pr, my $pw or die;
    my $pid = guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        close $pr;
        $pw->autoflush(1);
        open STDIN,  '<', '/dev/null';
        open STDOUT, '>', "$pdir.out";
        eval {
            Exec::Pairing::run_pairing_mode(
                port => $port, cert => "$ca_dir/dispatcher.crt", key => "$ca_dir/dispatcher.key",
                ca_dir => $ca_dir, pairing_dir => $pdir, timeout => 150,
                log_fn => sub ($e) { print $pw "$e->{PORT}\n" if $e->{ACTION} eq 'pairing-mode-start' },
            );
        };
        POSIX::_exit($@ ? 1 : 0);
    }
    close $pw;
    my $p = IO::Select->new($pr)->can_read(15) ? scalar <$pr> : undef;
    chomp $p if defined $p;
    return ($pid, $p);
}

sub free_port {
    my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp')
        or die "no free port: $!";
    my $p = $s->sockport;
    close $s;
    return $p;
}

my $pdir1 = "$dir/pairing1";
my ($lpid, $port) = start_listener($pdir1);
plan skip_all => 'pairing listener did not start' unless defined $port && $port =~ /\A\d+\z/;

my $driver = "$dir/driver.pl";
{
    open my $fh, '>', $driver or die;
    print $fh <<'PERL';
use strict; use warnings; use feature qw(signatures); no warnings qw(experimental::signatures);
my ($src, $agent, $port, $mode, $wait, $timeout) = @ARGV;
my $code = do { open my $in, "<", $src or die; local $/; <$in> };
# The agent's installed places, for the modules the code loads (T-166).
require Exec::Paths;
$Exec::Paths::AGENT_CONF_DIR  = $agent;
$Exec::Paths::AGENT_STATE_DIR = "$agent/state";
eval "package main;\n#line 1 \"$src\"\n$code\n1" or die $@;
require Exec::Agent::AgentPairing;
{
    no warnings 'redefine';
    my $orig = \&Exec::Agent::AgentPairing::store_certs;
    *Exec::Agent::AgentPairing::store_certs = sub (%o) {
        $orig->(%o, cert_dir => $agent, trusted_path => "$agent/state/dispatchers");
    };
    my $gen = \&Exec::Agent::AgentPairing::generate_key_and_csr;
    *Exec::Agent::AgentPairing::generate_key_and_csr = sub (%o) { $gen->(%o, bits => 3072) };
}
$Exec::Agent::AgentPairing::PENDING_REQUEST_PATH = "$agent/state/pairing-request";
$main::WAIT_INTERVAL = 1;
mkdir "$agent/state";
main::mode_request_pairing({ dispatcher => '127.0.0.1', port => $port, timeout => $timeout // 100,
    ($mode eq 'bg' ? (background => 1) : ()), (length $wait ? (wait => $wait) : ()) });
PERL
    close $fh;
}

# Start the agent with stdout and stderr in files. Returns { pid, out, err, state, t0 }.
sub run_agent ($port, $mode = 'fg', $wait = undef, $timeout = undef) {
    $n++;
    my $agent = "$dir/agent$n";
    mkdir $agent or die;
    mkdir "$agent/state" or die;
    my $pid = guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        open STDIN,  '<', '/dev/null';
        open STDOUT, '>', "$agent.out" or POSIX::_exit(98);
        open STDERR, '>', "$agent.err" or POSIX::_exit(98);
        { no warnings "exec"; exec $^X, "-I$Bin/../lib", $driver, "$Bin/../bin/ctrl-exec-agent", $agent, $port, $mode,
            (defined $wait ? $wait : ''), (defined $timeout ? $timeout : ()); }
        POSIX::_exit(99);
    }
    return { pid => $pid, out => "$agent.out", err => "$agent.err",
             pending => "$agent/state/pairing-request", agent => $agent, t0 => time };
}

sub wait_for ($cond, $secs = 90) {
    my $end = time + $secs;
    while (time < $end) { my $r = $cond->(); return $r if $r; sleep 0.1 }
    return;
}

sub queued ($pdir) {
    return wait_for(sub {
        my ($f) = glob "$pdir/*.json";
        return $f ? eval { decode_json(slurp($f)) } : undef;
    });
}

sub finished ($a, $secs = 60) {
    my $got;
    wait_for(sub { my $k = waitpid($a->{pid}, POSIX::WNOHANG()); if ($k == $a->{pid}) { $got = $?; return 1 } 0 }, $secs);
    return $got;
}

sub quietly ($code) {
    open my $so, '>&', \*STDOUT or die;
    open STDOUT, '>', '/dev/null';
    my @r = eval { $code->() };
    my $e = $@;
    open STDOUT, '>&', $so;
    die $e if $e;
    return @r;
}

sub approve ($pdir, $id) {
    quietly(sub { Exec::Pairing::approve_request(reqid => $id, ca_dir => $ca_dir,
        pairing_dir => $pdir, registry_dir => $rdir,
        dispatcher_cert => "$ca_dir/dispatcher.crt", dispatcher_id => 'd1') });
}

# Read key=value lines.
sub kv ($file) { return { map { /^(\w+)=(.*)$/ ? ($1 => $2) : () } split /\n/, slurp($file) } }

# --- foreground, stdout in a file: the code is there before the request ends

subtest 'foreground: code readable while waiting; file removed on approval' => sub {
    my $a = run_agent($port);
    my $q = queued($pdir1);
    ok $q, 'the request reached the dispatcher' or return;
    ok wait_for(sub { -s $a->{pending} }, 30), 'pairing-request file exists while the request waits';
    my $kv = kv($a->{pending});
    is $kv->{code}, $q->{code}, 'file holds the pairing code the dispatcher shows';
    is $kv->{request_id}, $q->{id}, 'and the request id';
    is $kv->{dispatcher}, '127.0.0.1', 'and the dispatcher';
    like $kv->{time}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'and the time';
    is sprintf('%04o', (stat $a->{pending})[2] & 07777), '0640', 'mode 0640';
    ok wait_for(sub { slurp($a->{out}) =~ /Pairing code: \d{6}/ }, 10),
        'stdout (a file) already has the code line, before the request ends';
    like slurp($a->{out}), qr/Pairing code: \Q$q->{code}\E /, 'and it is the same code';
    ok((grep { /pair-code/ && /\Q$q->{code}\E/ } split /\n/, slurp($a->{err})) == 1, "exactly one log line names the request and carries its code");
    unlike slurp($a->{err}) . slurp($a->{out}), qr/PRIVATE KEY/, 'no key material anywhere';
    approve($pdir1, $q->{id});
    my $st = finished($a);
    is $st, 0, 'request-pairing exits 0';
    ok !-e $a->{pending}, 'pairing-request file removed after approval';
    like slurp($a->{out}), qr/Pairing complete/, 'completed';
};

subtest 'foreground: file removed on denial' => sub {
    my $a = run_agent($port);
    my $q = queued($pdir1);
    ok $q, 'queued' or return;
    ok wait_for(sub { -s $a->{pending} }, 30), 'file exists while waiting';
    quietly(sub { Exec::Pairing::deny_request(reqid => $q->{id}, pairing_dir => $pdir1) });
    my $st = finished($a);
    isnt $st, 0, 'request-pairing fails when denied';
    ok !-e $a->{pending}, 'pairing-request file removed after denial';
};

subtest 'background: file written, removed on approval' => sub {
    my $a = run_agent($port, 'bg');
    my $q = queued($pdir1);
    ok $q, 'queued' or return;
    ok wait_for(sub { -s $a->{pending} }, 30), 'file exists while the child waits';
    is kv($a->{pending})->{code}, $q->{code}, 'with the dispatcher\'s code';
    approve($pdir1, $q->{id});
    ok wait_for(sub { -s "$a->{agent}/agent.crt" }, 30), 'the child stored the certificate';
    ok wait_for(sub { !-e $a->{pending} }, 10), 'file removed after approval';
    finished($a, 5);
};

subtest 'background: file removed when the wait times out unapproved' => sub {
    my $a = run_agent($port, 'bg', undef, 3);
    my $q = queued($pdir1);
    ok $q, 'queued' or return;
    ok wait_for(sub { -s $a->{pending} }, 30), 'file exists while waiting';
    ok wait_for(sub { !-e $a->{pending} }, 20), 'file removed when the child gives up';
    finished($a, 5);
    quietly(sub { Exec::Pairing::deny_request(reqid => $q->{id}, pairing_dir => $pdir1) });
};

# --- --wait

subtest 'default (no --wait) fails at once, as before' => sub {
    my $dead = free_port();
    my $a = run_agent($dead);
    my $st = finished($a, 30);
    isnt $st, 0, 'fails';
    my $took = time - $a->{t0};
    cmp_ok $took, '<', 8, "at once (${\ sprintf '%.1f', $took}s, no waiting)";
    like slurp($a->{err}), qr/cannot reach ctrl-exec at 127\.0\.0\.1:$dead/, 'with the same message';
    unlike slurp($a->{err}) . slurp($a->{out}), qr/Gave up|Waiting for the dispatcher/, 'no waiting text';
    ok !-e $a->{pending}, 'no pairing-request file';
};

subtest '--wait 0 is the same as the default' => sub {
    my $dead = free_port();
    my $a = run_agent($dead, 'fg', 0);
    isnt finished($a, 30), 0, 'fails';
    unlike slurp($a->{err}) . slurp($a->{out}), qr/Gave up|Waiting for the dispatcher/, 'no waiting text';
};

subtest '--wait gives up after SECONDS naming the last reason' => sub {
    my $dead = free_port();
    my $a = run_agent($dead, 'fg', 4);
    my $st = finished($a, 40);
    isnt $st, 0, 'fails after the time';
    my $took = time - $a->{t0};
    cmp_ok $took, '>=', 3.5, sprintf('waited (%.1fs)', $took);
    cmp_ok $took, '<', 20, 'but not for long';
    my $err = slurp($a->{err});
    like $err, qr/cannot reach ctrl-exec at 127\.0\.0\.1:$dead/, 'names the reason';
    like $err, qr/Gave up after waiting 4 seconds/, 'says it waited';
    my @w = slurp($a->{out}) =~ /^(Waiting for the dispatcher: .*)$/mg;
    is scalar @w, 1, 'the wait is announced once, not on every retry';
    my @l = $err =~ /ACTION=pair-wait/g;
    is scalar @l, 1, 'and logged once';
};

subtest '--wait retries until pairing mode opens, then pairs' => sub {
    my $port2 = free_port();
    my $pdir2 = "$dir/pairing2";
    my $a = run_agent($port2, 'fg', 60);
    ok wait_for(sub { slurp($a->{out}) =~ /Waiting for the dispatcher/ }, 20), 'waits while closed';
    sleep 2.5;
    my ($lpid2, $p2) = start_listener($pdir2, $port2);
    is $p2, $port2, 'pairing mode opened';
    my $q = queued($pdir2);
    ok $q, 'the request arrives once it is open' or return;
    approve($pdir2, $q->{id});
    my $st = finished($a, 60);
    is $st, 0, 'pairs';
    my @w = slurp($a->{out}) =~ /^(Waiting for the dispatcher: .*)$/mg;
    is scalar @w, 1, 'announced once across the retries';
    like slurp($a->{out}), qr/Pairing complete/, 'complete';
    ok !-e $a->{pending}, 'file removed';
    kill 'TERM', -$lpid2, $lpid2; waitpid $lpid2, 0;
};

subtest '--wait rejects a non-number' => sub {
    my $dead = free_port();
    my $a = run_agent($dead, 'fg', 'soon');
    isnt finished($a, 30), 0, 'fails';
    like slurp($a->{err}), qr/--wait must be a whole number of seconds/, 'says why';
};

kill 'TERM', -$lpid, $lpid; waitpid $lpid, 0;
done_testing;
