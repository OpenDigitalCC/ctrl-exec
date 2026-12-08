#!/usr/bin/perl
# Exec::Pairing::Listener (T-033): the pairing listener's process lifecycle,
# tested against the library. The CLI's path through it is
# t/pairing-bind-background.t (a real detached listener); t/dispatcher-cli-lib.t
# checks that the CLI calls these functions and keeps no copy.
#
# Mocked: Exec::Pairing::run_pairing_mode (the listener) and the rotation check
# loop, Exec::Log::log_action (recorded). Each serve() forks one check-loop
# child, which sleeps before doing anything and is reaped at once.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp qw(tempdir);
use POSIX      qw();
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::Pairing::Listener qw();

my $dir = tempdir(CLEANUP => 1);
my $pidfile = "$dir/sub/pairing-mode.pid";

my (@log, %listener_args, $listener);
{
    no warnings qw(redefine once);
    *Exec::Log::log_action = sub { push @log, [ @_ ] };
    *Exec::Pairing::run_pairing_mode = sub (%a) { %listener_args = %a; $listener->() };
    *Exec::Rotation::check_and_rotate = sub { };
    *Exec::Rotation::broadcast_serial = sub { };
    *Exec::Rotation::expire_stale_agents = sub { };
    *Exec::Rotation::run_check_loop = sub { };
}

subtest 'pidfile' => sub {
    is Exec::Pairing::Listener::read_pidfile($pidfile), undef, 'none: undef';
    Exec::Pairing::Listener::write_pidfile($pidfile, 4242);
    is Exec::Pairing::Listener::read_pidfile($pidfile), 4242, 'written and read (directory made)';
    open my $fh, '>', $pidfile or die;
    print $fh "junk\n";
    close $fh;
    is Exec::Pairing::Listener::read_pidfile($pidfile), undef, 'not a PID: undef';
};

subtest 'assert_not_running' => sub {
    Exec::Pairing::Listener::write_pidfile($pidfile, $$);
    eval { Exec::Pairing::Listener::assert_not_running($pidfile) };
    like $@, qr/\APairing mode is already running in the background \(PID $$\)\.\nStop it first with: ctrl-exec-dispatcher pairing-mode stop\n\z/,
        'a live PID: refused';
    my $dead = fork() // die;
    POSIX::_exit(0) unless $dead;
    waitpid $dead, 0;
    Exec::Pairing::Listener::write_pidfile($pidfile, $dead);
    ok eval { Exec::Pairing::Listener::assert_not_running($pidfile); 1 }, 'a dead PID: allowed';
    ok !-e $pidfile, 'its stale pidfile removed';
};

subtest 'stop' => sub {
    unlink $pidfile;
    is_deeply Exec::Pairing::Listener::stop($pidfile), { state => 'none' }, 'no pidfile: none';

    my $dead = fork() // die;
    POSIX::_exit(0) unless $dead;
    waitpid $dead, 0;
    Exec::Pairing::Listener::write_pidfile($pidfile, $dead);
    is_deeply Exec::Pairing::Listener::stop($pidfile), { state => 'stale', pid => $dead }, 'dead PID: stale';
    ok !-e $pidfile, 'stale pidfile removed';

    my $live = fork() // die;
    unless ($live) { $SIG{TERM} = q(DEFAULT); sleep 30; POSIX::_exit(0) }
    # The stopped child is reaped by this process, so kill 0 sees it gone.
    local $SIG{CHLD} = sub { waitpid $live, 0 };
    Exec::Pairing::Listener::write_pidfile($pidfile, $live);
    @log = ();
    is_deeply Exec::Pairing::Listener::stop($pidfile), { state => 'stopped', pid => $live }, 'live PID: stopped';
    ok !-e $pidfile, 'pidfile removed';
    is_deeply [ map { $_->[1] } @log ], [ { ACTION => 'pairing-mode-stop', PID => $live } ], 'logged';
};

subtest 'serve' => sub {
    $listener = sub { 'timeout' };
    my $config = { cert => '/c.crt', key => '/c.key', pairing_max_queue => 3, cert_days => 9,
                   cert_algorithm => 'rsa' };
    ok eval { Exec::Pairing::Listener::serve(config => $config, timeout => 30, bind => '127.0.0.1',
        port => 7555, dispatcher_id => 'd9'); 1 }, 'returns when the listener stops' or diag $@;
    is_deeply { map { $_ => $listener_args{$_} } qw(port bind cert key max_queue timeout dispatcher_id cert_days cert_algorithm) },
        { port => 7555, bind => '127.0.0.1', cert => '/c.crt', key => '/c.key', max_queue => 3,
          timeout => 30, dispatcher_id => 'd9', cert_days => 9, cert_algorithm => 'rsa' },
        'the listener gets the config and the endpoint';
    is waitpid(-1, 1), -1, 'the check loop child is reaped';

    $listener = sub { die "Cannot start pairing server: held\n" };
    eval { Exec::Pairing::Listener::serve(config => {}, timeout => 1, port => 7555) };
    is $@, "Cannot start pairing server: held\n", "the listener's error";
    is waitpid(-1, 1), -1, 'reaped on a failed start too';
};

done_testing;
