#!/usr/bin/perl
# t/exec-caller-name.t  (T-101, R-038)
#
# The caller's name through the C executor, unprivileged (a test build,
# CTRL_EXEC_EXEC_ALLOW_UNPRIV, profiles without run_as; run_as is in
# t/exec-caller-name-root.t). The agent front end (Exec::Agent::Server) is
# driven with executor_socket set: Server -> ExecClient frame v3 -> executor ->
# script.
#
# - A run with a name is sent as frame v3; the script gets ENVEXEC_CALLER_NAME
#   in every input mode, beside CTRL_EXEC_CONTEXT / CTRL_EXEC_INPUT.
# - A run without one is framed exactly as before (v1, or v2 with input).
# - The executor holds the name to its own rule: an invalid one in a v3 frame
#   is dropped (logged without the value) and the run proceeds without it.
# - Against the 0.14.8 executor (built from the v0.14.8 tag), a v3 frame is
#   refused as "malformed request" before anything runs; the agent sends the run
#   once more without the name, it runs exactly once, and a WARNING says the
#   executor needs a restart.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use ChildGuard ();
use IO::Socket::UNIX qw();
use JSON::PP ();
use POSIX qw();

use Exec::Agent::Config     qw();
use Exec::Agent::Server     qw();
use Exec::Agent::ExecClient qw();
use Exec::Log               qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;

my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}
my $JSON = JSON::PP->new->canonical;

umask 022;   # nothing group-writable: the executor refuses it (T-045)
my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
my $BIN = "$dir/ctrl-exec-executor";
system($cc, '-O2', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $dir;
mkdir "$dir/s" or die;
mkdir "$dir/out" or die;
sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }
sub slurp { my ($p) = @_; open my $fh, '<', $p or return undef; local $/; my $c = <$fh>; return $c }

# Each script records its environment, and appends one line per run to a counter.
for my $n (qw(ctx rawone flds)) {
    write_file("$dir/s/$n.sh", <<"SH", 0755);
#!/bin/sh
env > "$dir/out/env.$n"
cat > /dev/null
echo run >> "$dir/out/count.$n"
SH
}
my $agent_conf = "$dir/agent.conf";
write_file($agent_conf, "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $dir/s\n[profile default]\n");
my $scripts_conf = "$dir/scripts.conf";
write_file($scripts_conf, <<"CONF");
ctx    = $dir/s/ctx.sh
rawone = $dir/s/rawone.sh input=raw
flds   = $dir/s/flds.sh   input=fields
CONF
my ($allowlist, $skipped);
{
    local $SIG{__WARN__} = sub {};
    ($allowlist, $skipped) = Exec::Agent::Config::load_allowlist_full($scripts_conf, ["$dir/s"]);
}

sub start_executor {
    my ($bin, $sock, $log) = @_;
    my $pid = ChildGuard::guarded_fork() // die "fork: $!";
    if (!$pid) {
        open STDERR, '>>', $log or POSIX::_exit(127);
        $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
        $ENV{CE_TEST_TRUSTED_UID} = $>;
        $ENV{CE_TEST_TRUSTED_TOP} = $dir;
        $ENV{ENVEXEC_CALLER_NAME} = 'from-executor-env';   # must never reach the action
        exec($bin, 'serve', $sock, $agent_conf, $scripts_conf, scalar getpwuid($>))
            or POSIX::_exit(127);
    }
    for (1 .. 100) { return $pid if -S $sock; select undef, undef, undef, 0.05 }
    return;
}
sub stop_executor { my ($pid, $sock) = @_; kill 'TERM', $pid; waitpid $pid, 0; unlink $sock }

my $sock     = "$dir/exec.sock";
my $exec_log = "$dir/out/executor.log";
my $epid = start_executor($BIN, $sock, $exec_log)
    or do { fail 'executor created its socket'; done_testing; exit };
select undef, undef, undef, 0.2;   # the input directory is made after the socket

my %config = (script_dirs => ["$dir/s"], executor_socket => $sock);

sub post {
    my ($payload, %cfg) = @_;
    my $body = $JSON->encode($payload);
    my ($client, $server) = IO::Socket::UNIX->socketpair(
        IO::Socket::AF_UNIX(), IO::Socket::SOCK_STREAM(), 0) or die "socketpair: $!";
    print $client "POST /run HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    $client->shutdown(1);
    Exec::Agent::Server::handle_connection(
        $server, '10.0.0.5', $allowlist, { %config, %cfg }, {},
        { deadbeef => 'disp-1' }, 'deadbeef', {}, '9.9.9', $skipped,
    );
    $server->close;
    local $/;
    my $resp = <$client> // '';
    $client->close;
    $resp =~ s/\A.*?\r\n\r\n//s;
    return JSON::PP::decode_json($resp);
}
sub run {
    my ($script, %o) = @_;
    unlink "$dir/out/env.$script", "$dir/out/count.$script";
    @logs = ();
    my $cfg = delete $o{cfg} // {};
    return post({ script => $script, args => [], reqid => 'r1', username => 'u', token => 't', %o }, %$cfg);
}
sub runs_of { my $c = slurp("$dir/out/count.$_[0]") // ''; my @l = $c =~ /^run$/mg; return scalar @l }
sub run_line { my ($l) = grep { $_->{ACTION} eq 'run' } @logs; return $l // {} }

subtest 'a name reaches the script in every input mode' => sub {
    for my $case ([ ctx => undef ], [ rawone => { only => 'v' } ], [ flds => { key => 'v' } ]) {
        my ($s, $input) = @$case;
        my $r = run($s, caller_name => 'alice', (defined $input ? (input => $input) : ()));
        is $r->{exit}, 0, "$s: ran" or diag explain $r;
        my $env = slurp("$dir/out/env.$s") // '';
        like $env, qr/^ENVEXEC_CALLER_NAME=alice$/m, "$s: ENVEXEC_CALLER_NAME";
        like $env, qr/^CTRL_EXEC_CONTEXT=/m, "$s: CTRL_EXEC_CONTEXT kept" if $s ne 'ctx';
        like $env, qr/^CTRL_EXEC_INPUT=/m,   "$s: CTRL_EXEC_INPUT kept"   if $s eq 'flds';
        is runs_of($s), 1, "$s: ran once";
        is run_line()->{CALLER}, 'alice', "$s: CALLER on the run line";
    }
};

subtest 'no name: absent, and the executor\'s own environment is not passed on' => sub {
    my $r = run('ctx');
    is $r->{exit}, 0, 'ran';
    unlike slurp("$dir/out/env.ctx") // '', qr/^ENVEXEC_CALLER_NAME=/m, 'absent';
};

subtest 'the executor drops an invalid name in a v3 frame, and runs' => sub {
    # Straight to the executor, past the agent's own check.
    for my $bad ('a b', 'x' x 65, "a\0b", 'a;id', "caf\xc3\xa9") {
        unlink "$dir/out/env.ctx";
        my $r = Exec::Agent::ExecClient::run(socket => $sock, reqid => 'r', script => 'ctx',
            stdin => '{}', caller_name => $bad);
        is $r->{exit}, 0, 'ran' or diag explain $r;
        ok !$r->{executor_no_caller}, 'not mistaken for an old executor';
        unlike slurp("$dir/out/env.ctx") // '', qr/^ENVEXEC_CALLER_NAME=/m, 'variable absent';
    }
    like slurp($exec_log), qr/dropped an invalid caller name/, 'the executor logged the drop';
    unlike slurp($exec_log), qr/a;id|xxxxxxxx/, 'without the value';
};

subtest 'a malformed v3 frame is refused as a new executor refuses, never as an old one' => sub {
    my $inner = pack('N', 0xCE0E0003) . pack('N', 999);   # caller length past the frame
    my $s = IO::Socket::UNIX->new(Peer => $sock, Type => IO::Socket::UNIX::SOCK_STREAM()) or die;
    $s->syswrite(pack('N', length $inner) . $inner);
    my $hdr = ''; $s->sysread($hdr, 4);
    is unpack('l>', $hdr), -1, 'refused';
    my $rest = do { local $/; <$s> };
    like $rest, qr/malformed input frame/, '"malformed input frame"';
    unlike $rest, qr/malformed request/, 'not the old reply';
};

# Frames as ExecClient sends them, captured by a stand-in executor.
subtest 'without a name the frame is the one sent before (v1/v2); with one, v3' => sub {
    my $fsock = "$dir/frames.sock";
    my $srv = IO::Socket::UNIX->new(Local => $fsock, Type => IO::Socket::UNIX::SOCK_STREAM(), Listen => 5)
        or die "listen: $!";
    my $spid = ChildGuard::guarded_fork() // die;
    if (!$spid) {
        my $i = 0;
        while (my $c = $srv->accept) {
            my $hdr = ''; $c->sysread($hdr, 4);
            my $n = unpack 'N', $hdr; my $got = '';
            while (length $got < $n) { $c->sysread(my $b, $n - length $got) or last; $got .= $b }
            write_file("$dir/out/frame." . $i++, $hdr . $got);
            $c->syswrite(pack('l>', 0) . pack('N', 0) . pack('N', 0));
            close $c;
        }
        POSIX::_exit(0);
    }
    my $f = sub { pack('N', length $_[0]) . $_[0] };
    my %common = (socket => $fsock, reqid => 'r9', dispatcher_id => 'disp-1', script => 'ctx',
                  args => ['a1'], stdin => '{"x":1}');
    Exec::Agent::ExecClient::run(%common);
    Exec::Agent::ExecClient::run(%common, context => '{"c":1}', input => { k => 'v' });
    Exec::Agent::ExecClient::run(%common, caller_name => 'alice');
    kill 'TERM', $spid; waitpid $spid, 0;

    my $v1 = $f->('r9') . $f->('disp-1') . $f->('ctx') . $f->('{"x":1}') . pack('N', 1) . $f->('a1');
    is slurp("$dir/out/frame.0"), pack('N', length $v1) . $v1, 'no name, no input: the v1 frame';
    my $v2body = $f->('r9') . $f->('disp-1') . $f->('ctx') . $f->('{"x":1}') . $f->('{"c":1}')
               . pack('N', 1) . $f->('a1') . pack('N', 1) . $f->('k') . $f->('v');
    my $v2 = pack('N', 0xCE0E0002) . $v2body;
    is slurp("$dir/out/frame.1"), pack('N', length $v2) . $v2, 'no name, input: the v2 frame';
    my $v3body = $f->('r9') . $f->('disp-1') . $f->('ctx') . $f->('{"x":1}') . $f->('')
               . pack('N', 1) . $f->('a1') . pack('N', 0);
    my $v3 = pack('N', 0xCE0E0003) . $f->('alice') . $v3body;
    is slurp("$dir/out/frame.2"), pack('N', length $v3) . $v3, 'a name: the v3 frame';
};

stop_executor($epid, $sock);

# --- the 0.14.8 executor ------------------------------------------------------

my $old_src = "$dir/old-executor.c";
my $git = system("git -C '$Bin/..' show v0.14.8:src/ctrl-exec-executor.c > '$old_src' 2>/dev/null");
SKIP: {
    skip 'v0.14.8 source not available (no git or tag)', 1 if $git != 0 || !-s $old_src;
    my $OLD = "$dir/old-executor";
    skip 'could not compile the v0.14.8 executor', 1
        if system($cc, '-O2', '-o', $OLD, $old_src, '-lcap') != 0;
    my $osock = "$dir/old.sock";
    my $olog  = "$dir/out/old-executor.log";
    my $opid  = start_executor($OLD, $osock, $olog);
    skip 'the v0.14.8 executor did not start', 1 unless $opid;
    select undef, undef, undef, 0.2;

    subtest 'v0.14.8 executor: v3 refused before anything runs; the agent resends once' => sub {
        # 1. The raw v3 frame: the old executor answers "malformed request" and
        #    runs nothing.
        unlink "$dir/out/count.ctx";
        my $f = sub { pack('N', length $_[0]) . $_[0] };
        my $inner = pack('N', 0xCE0E0003) . $f->('alice') . $f->('r1') . $f->('disp-1') . $f->('ctx')
                  . $f->('{}') . $f->('') . pack('N', 0) . pack('N', 0);
        my $s = IO::Socket::UNIX->new(Peer => $osock, Type => IO::Socket::UNIX::SOCK_STREAM()) or die;
        $s->syswrite(pack('N', length $inner) . $inner);
        my $hdr = ''; $s->sysread($hdr, 4);
        my $rest = do { local $/; <$s> }; close $s;
        is unpack('l>', $hdr), -1, 'exit -1';
        is $rest, pack('N', 0) . $f->("executor: malformed request\n"), 'the old reply, nothing on stdout';
        select undef, undef, undef, 0.3;
        is runs_of('ctx'), 0, 'the script did not run';

        # 2. Through the agent: sent again without the name, runs exactly once.
        for my $case ([ ctx => undef ], [ flds => { key => 'v' } ]) {
            my ($sc, $input) = @$case;
            my $r = run($sc, caller_name => 'alice', (defined $input ? (input => $input) : ()),
                        cfg => { executor_socket => $osock });
            is $r->{exit}, 0, "$sc: the run proceeds" or diag explain $r;
            is runs_of($sc), 1, "$sc: the script ran exactly once";
            unlike slurp("$dir/out/env.$sc") // '', qr/^ENVEXEC_CALLER_NAME=/m, "$sc: without the name";
            my ($w) = grep { $_->{ACTION} eq 'caller-name' } @logs;
            ok $w && $w->{level} eq 'WARNING', "$sc: WARNING logged";
            like $w->{REASON} // '', qr/restart ctrl-exec-executor/, "$sc: it names the restart";
            ok !exists run_line()->{CALLER}, "$sc: no CALLER on the run line (the script had none)";
        }

        # 3. Without a name nothing changes against the old executor.
        my $r = run('ctx', cfg => { executor_socket => $osock });
        is $r->{exit}, 0, 'no name: runs';
        ok !grep({ $_->{ACTION} eq 'caller-name' } @logs), 'no warning';
    };
    stop_executor($opid, $osock);
}

done_testing;
