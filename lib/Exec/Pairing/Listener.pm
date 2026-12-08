package Exec::Pairing::Listener;

# The pairing listener's process lifecycle for `ctrl-exec-dispatcher
# pairing-mode` (T-033: moved here from the CLI, which keeps the options, the
# precondition messages and the printing): the listener plus the cert-renewal
# check loop beside it, the detached background session and its pidfile, and
# stopping that session. The listener itself is Exec::Pairing::run_pairing_mode.

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use Exec::Log      qw();
use Exec::Pairing  qw();
use Exec::Rotation qw();
use Exec::DispatcherConfig qw();

# Run the pairing listener plus the cert-renewal check loop, reaping the child
# on every exit (timeout, quit, or signal). Shared by foreground and background.
#   config, timeout, bind, port, dispatcher_id; on_ready (optional coderef)
# Returns when the listener stops; dies with the listener's error when it could
# not run (the port is held, ...), the check loop reaped first.
sub serve (%o) {
    my $config = $o{config};
    # Fork the cert-renewal check loop. It runs independently; we TERM it when
    # the pairing listener stops so it is never left orphaned.
    my $check_pid = fork();
    if (!defined $check_pid) {
        warn "Warning: could not fork renewal check loop: $!\n";
        $check_pid = 0;
    }
    elsif ($check_pid == 0) {
        # Best-effort ordering nudge so the pairing listener binds before the
        # first rotation check logs - not a correctness requirement (the rotation
        # loop does not depend on the listener), so the exact delay is not load-bearing.
        sleep 5;
        eval {
            Exec::Rotation::check_and_rotate(config => $config);
            Exec::Rotation::broadcast_serial(config => $config);
            Exec::Rotation::expire_stale_agents(config => $config);
            Exec::Rotation::run_check_loop(config => $config);
        };
        exit 0;
    }

    # run_pairing_mode installs its own INT/TERM handling for as long as it runs
    # and RETURNS a reason string when it stops (timeout/quit/signal) instead of
    # exiting, so control always reaches the reap below; a second Ctrl-C during
    # the reap stops the dispatcher as usual.
    my $stopped = eval {
    Exec::Pairing::run_pairing_mode(
        on_ready      => $o{on_ready},
        port          => $o{port},
        bind          => $o{bind},
        ca_dir        => Exec::DispatcherConfig::conf_dir(),
        cert          => $config->{cert},
        key           => $config->{key},
        max_queue     => $config->{pairing_max_queue} // 10,
        rate_limit    => Exec::Pairing::build_rate_config($config),
        timeout       => $o{timeout},
        dispatcher_id => $o{dispatcher_id},
        cert_days     => $config->{cert_days},
        cert_algorithm => $config->{cert_algorithm},
        log_fn        => sub ($f) { Exec::Log::log_action('INFO', $f) },
    );
    1;
    };
    my $err = $@;

    # Reaped on a failed start too (the port is held), never left orphaned.
    if ($check_pid) {
        kill 'TERM', $check_pid;
        waitpid $check_pid, 0;
    }
    die $err unless $stopped;
    return;
}

# Start serve() as a detached background process that auto-stops after the
# timeout; its pidfile lets stop() find it.
#   pidfile, and serve()'s arguments (config, timeout, bind, port, dispatcher_id)
# Returns the child's PID once the listener is bound; dies with the child's
# message when it could not bind (no pidfile is left).
sub start_background (%o) {
    my $pidfile = delete $o{pidfile};
    # The child reports on this pipe once the listener is bound, or why it
    # could not be: one write, "ok <pid>" or "fail\n<message>".
    pipe(my $ready_r, my $ready_w) or die "pipe failed: $!\n";
    my $pid  = fork();
    die "fork failed: $!\n" unless defined $pid;

    if ($pid) {
        # Parent: wait for the child to say the listener is bound (or why not).
        close $ready_w;
        require IO::Select;
        my $msg = '';
        sysread($ready_r, $msg, 8192)
            if IO::Select->new($ready_r)->can_read(15);
        waitpid $pid, 0 if $msg =~ /^fail/;
        if ($msg =~ /^fail\n(.*)\z/s) {
            die $1;
        }
        die "Pairing mode failed to start - check syslog.\n"
            unless $msg =~ /^ok (\d+)\n/;
        return $1;
    }

    # Child: detach into a daemon, then serve until the timeout or a stop.
    require POSIX;
    POSIX::setsid();
    open STDIN,  '<', '/dev/null';
    open STDOUT, '>', '/dev/null';
    open STDERR, '>', '/dev/null';
    chdir '/';
    close $ready_r;

    Exec::Log::log_action('INFO',
        { ACTION => 'pairing-mode-start', PID => $$, TIMEOUT => $o{timeout} });
    # Ready: the pidfile is written only once the listener is bound.
    my $on_ready = sub {
        write_pidfile($pidfile, $$);
        syswrite $ready_w, "ok $$\n";
        close $ready_w;
        undef $ready_w;
    };
    eval { serve(%o, on_ready => $on_ready); };
    # Output is closed here: a start that failed (the port is held) is logged.
    if (my $err = $@) {
        my $full = $err;
        chomp $err;
        $err =~ s/\s*\n\s*/ /g;
        Exec::Log::log_action('ERROR', { ACTION => 'pairing-mode-failed', ERROR => $err });
        # A start that failed before ready tells the parent why.
        if ($ready_w) {
            syswrite $ready_w, "fail\n" . ($full =~ /\n\z/ ? $full : "$full\n");
            close $ready_w;
        }
    }
    unlink $pidfile;
    exit 0;
}

# Stop the background session whose PID is in $pidfile. Returns
#   { state => 'none' }               no session (no pidfile)
#   { state => 'stale', pid => }      its process is gone; the pidfile is removed
#   { state => 'stopped', pid => }    TERM sent and it exited (logged)
#   { state => 'running', pid => }    TERM sent; it has not exited within ~5s
sub stop ($pidfile) {
    my $pid = read_pidfile($pidfile);
    return { state => 'none' } unless defined $pid;
    if (!kill 0, $pid) {
        unlink $pidfile;
        return { state => 'stale', pid => $pid };
    }
    kill 'TERM', $pid;
    my $gone = 0;
    for (1 .. 50) {                            # up to ~5s
        unless (kill 0, $pid) { $gone = 1; last; }
        select undef, undef, undef, 0.1;
    }
    return { state => 'running', pid => $pid } unless $gone;
    unlink $pidfile;
    Exec::Log::log_action('INFO', { ACTION => 'pairing-mode-stop', PID => $pid });
    return { state => 'stopped', pid => $pid };
}

sub read_pidfile ($pidfile) {
    open my $fh, '<', $pidfile or return;
    my $line = <$fh>;
    close $fh;
    return unless defined $line;
    chomp $line;
    return ($line =~ /^(\d+)$/) ? $1 : undef;
}

sub write_pidfile ($pidfile, $pid) {
    (my $dir = $pidfile) =~ s{/[^/]+$}{};
    require File::Path;
    File::Path::make_path($dir) unless -d $dir;
    open my $fh, '>', $pidfile
        or die "Cannot write pidfile $pidfile: $!\n";
    print $fh "$pid\n";
    close $fh;
    return;
}

# Dies when a background session is running; removes a stale pidfile.
sub assert_not_running ($pidfile) {
    my $pid = read_pidfile($pidfile);
    return unless defined $pid;
    if (kill 0, $pid) {
        die "Pairing mode is already running in the background (PID $pid).\n"
          . "Stop it first with: ctrl-exec-dispatcher pairing-mode stop\n";
    }
    unlink $pidfile;   # stale pidfile from a crashed run
    return;
}

1;
