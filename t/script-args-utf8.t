#!/usr/bin/perl
# t/script-args-utf8.t  (T-174)
#
# A script argument that is not ASCII reaches the script as its UTF-8 bytes:
# through the executor (sync and async frames) and on the direct path, from a
# request's JSON (the API) and from the dispatcher's command line. The auth
# hook sees the same argument. An argument that is not UTF-8 is refused by the
# command line. The JSON documents in the frame are not encoded twice.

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
use JSON       qw(encode_json decode_json);
use POSIX      qw();

use Exec::Agent::ExecClient qw();
use Exec::Agent::Runner     qw();
use Exec::Auth              qw();

{
    no warnings qw(redefine once);
    *main::main = sub {};
    local $SIG{__WARN__} = sub { warn @_ unless $_[0] =~ /^Subroutine main redefined/ };
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}

my $TMP = ChildGuard::dir(tempdir(CLEANUP => 1));
umask 022;

sub spew  { open my $fh, '>', $_[0] or die "$_[0]: $!"; binmode $fh; print $fh $_[1]; close $fh }
sub slurp { open my $fh, '<', $_[0] or return ''; binmode $fh; local $/; my $c = <$fh>; $c // '' }

# The bytes as the command line gives them, and the characters they are:
# Latin-1, outside Latin-1, and 4 bytes; and a string that looks encoded twice.
my @bytes = ('plain', "/data/caf\xc3\xa9.bin", "\xe2\x82\xac 5", "\xf0\x9f\x98\x80", "\xc3\x83\xc2\xa9");
my @chars = ('plain', "/data/caf\x{e9}.bin", "\x{20ac} 5", "\x{1f600}", "\x{c3}\x{a9}");

# Writes its arguments, one per line, and its stdin: files, so nothing
# between the script and the test decodes them.
my $script = "$TMP/args.sh";
spew($script, "#!/bin/sh\nprintf '%s\\n' \"\$@\" > '$TMP/args.out'\ncat > '$TMP/stdin.out'\n");
chmod 0755, $script;
my $want = join '', map { "$_\n" } @bytes;

# What the agent has after the request's JSON, from each kind of caller.
sub sent { return decode_json(encode_json({ args => $_[0] }))->{args} }
my (undef, undef, $cli) = main::_parse_run_args('agent-01', 'args', '--', @bytes);
is_deeply $cli, \@chars, 'the command line: arguments are decoded to characters';
my %from = ('the API' => sent(\@chars), 'the command line' => sent($cli));

my $doc = encode_json({ note => "caf\x{e9}" });

# Direct path.
for my $who (sort keys %from) {
    unlink "$TMP/args.out";
    my $r = Exec::Agent::Runner::run_script($script, $from{$who}, { note => "caf\x{e9}" }, 10);
    is $r->{exit}, 0, "direct, from $who: ran";
    is slurp("$TMP/args.out"), $want, "direct, from $who: the script gets the UTF-8 bytes";
    is slurp("$TMP/stdin.out"), $doc, "direct, from $who: stdin is encoded once";
}
is_deeply $from{'the API'}, \@chars, 'the caller\'s arguments are left as they were';

# The auth hook.
my $hook = "$TMP/hook.sh";
spew($hook, "#!/bin/sh\nprintf '%s' \"\$ENVEXEC_ARGS\" > '$TMP/hook.args'\n"
          . "printf '%s' \"\$ENVEXEC_ARGS_JSON\" > '$TMP/hook.json'\n");
chmod 0755, $hook;
{
    my @warned;
    local $SIG{__WARN__} = sub { push @warned, @_ };
    my $r = Exec::Auth::check(action => 'run', script => 'args', hosts => ['agent-01'], args => $cli,
        username => '', token => '', source_ip => '127.0.0.1', caller => 'cli',
        config => { auth_hook => $hook });
    ok $r->{ok}, 'hook: allowed';
    is slurp("$TMP/hook.args"), join(' ', @bytes), 'hook: ENVEXEC_ARGS has the UTF-8 bytes';
    is_deeply decode_json(slurp("$TMP/hook.json")), \@chars, 'hook: ENVEXEC_ARGS_JSON decodes to the arguments';
    is_deeply [ grep { /Wide character/ } @warned ], [], 'hook: no wide-character warning';
}

# Not UTF-8: refused, naming the argument and not its value.
eval { main::_parse_run_args('agent-01', 'args', '--', 'ok', "SENTINEL\xff") };
like $@, qr/^Error: script argument 2 is not valid UTF-8 text/, 'an argument that is not UTF-8 is refused';
unlike $@, qr/SENTINEL/, 'its value is not echoed';

# Through the executor.
SKIP: {
    my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
    my $exe = "$TMP/ctrl-exec-executor";
    skip 'gcc or libcap not available', 1 unless $cc && -x $cc
        && system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $exe, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0;

    spew("$TMP/agent.conf", "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $TMP\n[profile default]\n");
    spew("$TMP/scripts.conf", "args = $script\n");
    my $sock = "$TMP/exec.sock";
    my $user = getpwuid($>);
    my $pid  = ChildGuard::guarded_fork() // die "fork: $!";
    if (!$pid) {
        $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
        $ENV{CE_TEST_TRUSTED_UID} = $>;
        $ENV{CE_TEST_TRUSTED_TOP} = $TMP;
        exec($exe, 'serve', $sock, "$TMP/agent.conf", "$TMP/scripts.conf", $user) or POSIX::_exit(127);
    }
    for (1 .. 200) { last if -S $sock; select undef, undef, undef, 0.05 }

    my %frame = (v1 => {}, v2 => { context => $doc }, v3 => { caller_name => 'alice' }, v4 => { async => 1 });
    for my $v (sort keys %frame) {
        for my $who (sort keys %from) {
            unlink "$TMP/args.out";
            my $r = eval { Exec::Agent::ExecClient::run(socket => $sock, reqid => 'r1', dispatcher_id => 'd',
                script => 'args', args => $from{$who}, stdin => $doc, %{ $frame{$v} }) } // { error => $@ };
            is $r->{exit}, 0, "executor $v, from $who: ran" or diag $r->{error} // $r->{stderr};
            is slurp("$TMP/args.out"), $want, "executor $v, from $who: the script gets the UTF-8 bytes";
            is slurp("$TMP/stdin.out"), $doc, "executor $v, from $who: stdin is encoded once";
        }
    }
    kill 'TERM', $pid;
    waitpid $pid, 0;
}

done_testing;
