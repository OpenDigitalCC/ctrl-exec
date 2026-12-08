#!/usr/bin/perl
# t/pairing-stop-waiting.t
#
# T-163: a pairing-listener handler child waiting for an operator to approve
# its request ends when the listener stops. On TERM it denies the queued
# request with the reason "pairing listener stopped", the waiting agent hears
# that reason, the request is no longer pending, and the child exits at once.
# The listener's own stop paths reach it: a TERM to the listener (what
# 'pairing-mode stop' sends) and the listener's timeout.
#
# Before T-163 the child kept the listener's INT/TERM handler (which only set a
# flag the child never read) and the listener never signalled it, so it stayed
# behind for up to the request's own 600-second timeout.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp  qw(tempdir);
use FindBin     qw($Bin);
use POSIX       qw(WNOHANG);
use Time::HiRes qw(time sleep);
use lib         "$Bin/../lib", "$Bin/lib";
use ChildGuard  qw(guarded_fork);

use Exec::Pairing qw();
use Exec::Agent::AgentPairing qw();

plan skip_all => 'openssl not available'
    unless system('openssl version >/dev/null 2>&1') == 0;

my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
ChildGuard::deadline(120);

{
    open my $save, '>&', \*STDERR or die;
    open STDERR, '>', '/dev/null';
    system('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-keyout', "$dir/d.key",
        '-out', "$dir/d.crt", '-days', '1', '-nodes', '-subj', '/CN=test-dispatcher') == 0
        or die "cert generation failed";
    system('openssl', 'genrsa', '-out', "$dir/a.key", '3072') == 0 or die "genrsa failed";
    system('openssl', 'req', '-new', '-key', "$dir/a.key", '-out', "$dir/a.csr",
        '-subj', '/CN=agent-one') == 0 or die "req failed";
    open STDERR, '>&', $save;
}
my $csr = do { open my $fh, '<', "$dir/a.csr" or die; local $/; <$fh> };

require IO::Select;

sub slurp_file ($f) { open my $fh, '<', $f or return undef; local $/; return scalar <$fh> }

# Fork a listener on a free port with the given timeout. The handler child
# writes its pid to $pdir.kid when it queues a request (its log line), and the
# reason of its pair-deny line to $pdir.deny. Returns (pid, port).
sub start_listener ($pdir, $timeout) {
    pipe my $r, my $w or die "pipe: $!";
    my $pid = guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        close $r;
        $w->autoflush(1);
        open STDIN,  '<', '/dev/null';
        open STDOUT, '>', "$pdir.out";
        eval {
            Exec::Pairing::run_pairing_mode(
                port => 0, cert => "$dir/d.crt", key => "$dir/d.key",
                pairing_dir => $pdir, timeout => $timeout,
                log_fn => sub ($e) {
                    print $w "$e->{PORT}\n" if $e->{ACTION} eq 'pairing-mode-start';
                    if ($e->{ACTION} eq 'pair-request') {
                        open my $fh, '>', "$pdir.kid" or return;
                        print $fh $$;
                    }
                    if ($e->{ACTION} eq 'pair-deny') {
                        open my $fh, '>', "$pdir.deny" or return;
                        print $fh $e->{REASON} // '';
                    }
                },
            );
        };
        print STDERR "pairing listener: $@" if $@;
        POSIX::_exit($@ ? 1 : 0);
    }
    close $w;
    my $port;
    $port = <$r> if IO::Select->new($r)->can_read(10);
    close $r;
    chomp $port if defined $port;
    return ($pid, (defined $port && $port =~ /\A\d+\z/ ? $port : undef));
}

# Whether $pid is a running process (a zombie is not).
sub running ($pid) {
    my $s = slurp_file("/proc/$pid/stat") // return 0;
    $s =~ s/\A.*\)\s+//s;
    return (split ' ', $s)[0] ne 'Z';
}

# Wait at most $secs for $cond; returns its last value.
sub within ($secs, $cond) {
    my $until = time + $secs;
    my $v;
    until (($v = $cond->()) || time >= $until) { sleep 0.05 }
    return $v;
}

sub stop_helper ($pid) {
    return unless $pid;
    kill 'KILL', -$pid, $pid;
    waitpid $pid, 0;
}

# One request queued and waiting; then $stop stops the listener. Checks what
# T-163 requires of the waiting handler.
sub stop_case ($name, $timeout, $stop) {
    my $pdir = "$dir/$name";
    my ($lpid, $port) = start_listener($pdir, $timeout);
    ok $port, 'the listener started' or return stop_helper($lpid);

    my $sub = Exec::Agent::AgentPairing::submit_pairing_request(
        'ctrl-exec' => '127.0.0.1', port => $port, timeout => 10,
        csr_pem => $csr, hostname => 'agent-one');
    ok $sub->{ok}, 'the request was queued' or do { diag $sub->{error}; return stop_helper($lpid) };
    my $kid = within(5, sub { slurp_file("$pdir.kid") });
    ok $kid && $kid =~ /\A\d+\z/, 'the handler child is known' or return stop_helper($lpid);
    is scalar @{ Exec::Pairing::list_requests(pairing_dir => $pdir) }, 1, 'one request pending';
    ok running($kid), 'the handler child is waiting';

    my $t0 = $stop->($lpid);
    my $gone = within(1, sub { !running($kid) });
    my $took = time - $t0;
    ok $gone, 'the handler child is gone within a second of the stop'
        or diag sprintf 'still running after %.1fs', $took;

    my $res = IO::Select->new($sub->{sock})->can_read(3)
        ? Exec::Agent::AgentPairing::await_pairing_result(sock => $sub->{sock}, nonce => $sub->{nonce})
        : { ok => 0, error => '(no answer within 3s)' };
    ok !$res->{ok}, 'the agent was not paired';
    is $res->{error}, 'pairing listener stopped', 'the agent was told why';
    is scalar @{ Exec::Pairing::list_requests(pairing_dir => $pdir) }, 0,
        'the request is no longer pending';
    is slurp_file("$pdir.deny"), 'listener-stopped', 'logged: pair-deny REASON=listener-stopped';

    ok within(5, sub { waitpid($lpid, WNOHANG) == $lpid }), 'the listener exited';
    stop_helper($lpid);
}

subtest 'TERM to the listener (pairing-mode stop)' => sub {
    stop_case('term', 60, sub ($lpid) {
        my $t = time;
        kill 'TERM', $lpid;   # the listener alone, not its process group
        return $t;
    });
};

subtest "the listener's timeout" => sub {
    stop_case('timeout', 4, sub ($lpid) {
        # The listener stops itself at its deadline; the second counts from
        # the moment it is gone.
        within(10, sub { !running($lpid) });
        return time;
    });
};

done_testing;
