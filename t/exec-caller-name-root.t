#!/usr/bin/perl
# t/exec-caller-name-root.t  (T-101)
#
# ENVEXEC_CALLER_NAME under the executor's privileged path, with the action's
# environment at its fullest: run_as with a passwd entry (HOME, USER, LOGNAME),
# input=fields (CTRL_EXEC_CONTEXT, CTRL_EXEC_INPUT) and a caller name in a v3
# frame. The action gets exactly PATH and those seven, so the fixed-size
# environment array holds its worst case; a context-mode run gets the name
# beside the passwd three; a run without a name has no such variable, and the
# executor's own ENVEXEC_CALLER_NAME never reaches the action.
#
# run_as needs the executor's privileged path, so this runs as root only (as
# t/exec-env-root.t). Off-host: inside the wedge rig container,
#
#     docker exec -w /opt/ctrl-exec <rig> prove -Ilib t/exec-caller-name-root.t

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
use POSIX qw();
use Config ();

use Exec::Agent::ExecClient qw();

plan skip_all => 'must run as root (run_as needs the privileged path)' unless $> == 0;

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;

my @nobody = getpwnam('nobody');
plan skip_all => 'no "nobody" user to drop to' unless @nobody;
my ($nobody_name, $nobody_home) = @nobody[0, 7];

# Under /run (root-owned, 0755): the executor refuses a script under a directory
# others can write (T-045).
my $TMP = ChildGuard::dir(tempdir(DIR => '/var/lib', CLEANUP => 1));
chmod 0755, $TMP;
my $BIN = "$TMP/ctrl-exec-executor";
system($cc, '-O2', '-Wall', '-Wextra', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile the executor';

# Perl, not sh: a shell adds PWD (and SHLVL) of its own, and the count of
# variables here must be exactly what execve was given.
my $perl = $Config::Config{perlpath};   # $^X can be a bare 'perl' (Alpine)
my $probe = "$TMP/probe.pl";
open my $p, '>', $probe or die $!;
print $p "#!$perl\nprint \"\$_=\$ENV{\$_}\\n\" for sort keys %ENV;\n";
close $p;
chmod 0755, $probe;

my $agent_conf = "$TMP/agent.conf";
open my $a, '>', $agent_conf or die $!;
print $a "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $TMP\n"
       . "[profile named]\nrun_as = nobody\n";
close $a;
my $scripts_conf = "$TMP/scripts.conf";
open my $s, '>', $scripts_conf or die $!;
print $s "ctx  = $probe profile=named\nflds = $probe profile=named input=fields\n";
close $s;

my $sock = "$TMP/exec.sock";
my $pid  = ChildGuard::guarded_fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    open STDERR, '>', "$TMP/serve.err";
    $ENV{ENVEXEC_CALLER_NAME} = 'leaked';
    $ENV{CE_MARKER}           = 'leaked';
    exec($BIN, 'serve', $sock, $agent_conf, $scripts_conf, 'root') or POSIX::_exit(127);
}
my $ready = 0;
for (1 .. 100) { if (-S $sock) { $ready = 1; last } select undef, undef, undef, 0.05 }
ok $ready, 'executor serving' or do { kill 'TERM', $pid; waitpid $pid, 0; done_testing; exit };

sub env_of {
    my (%o) = @_;
    my $r = Exec::Agent::ExecClient::run(socket => $sock, reqid => 'e1', args => [], stdin => '{}', %o);
    return { _no_run => "exit $r->{exit}: " . ($r->{stderr} // $r->{error} // '') } unless $r->{exit} == 0;
    my %env;
    for my $line (split /\n/, $r->{stdout} // '') {
        $env{$1} = $2 if $line =~ /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;
    }
    return \%env;
}

subtest 'the fullest environment: run_as + fields + caller name' => sub {
    my $env = env_of(script => 'flds', context => '{"script":"flds"}', input => { k => 'v' },
                     caller_name => 'alice');
    ok !$env->{_no_run}, 'probe ran' or diag($env->{_no_run}), return;
    is_deeply [ sort keys %$env ],
        [ sort qw(PATH HOME USER LOGNAME CTRL_EXEC_CONTEXT CTRL_EXEC_INPUT ENVEXEC_CALLER_NAME) ],
        'exactly PATH and the seven';
    is $env->{ENVEXEC_CALLER_NAME}, 'alice', 'ENVEXEC_CALLER_NAME';
    is $env->{USER}, $nobody_name, 'USER from passwd';
    is $env->{HOME}, $nobody_home, 'HOME from passwd';
    is $env->{CTRL_EXEC_CONTEXT}, '{"script":"flds"}', 'CTRL_EXEC_CONTEXT';
};

subtest 'context mode: the name beside the passwd three' => sub {
    my $env = env_of(script => 'ctx', caller_name => 'bob@example.com');
    ok !$env->{_no_run}, 'probe ran' or diag($env->{_no_run}), return;
    is_deeply [ sort keys %$env ], [ sort qw(PATH HOME USER LOGNAME ENVEXEC_CALLER_NAME) ], 'the five';
    is $env->{ENVEXEC_CALLER_NAME}, 'bob@example.com', 'ENVEXEC_CALLER_NAME';
};

subtest 'no name: absent; the executor\'s own value is not passed on' => sub {
    for my $o ([ script => 'ctx' ], [ script => 'flds', context => '{}', input => { k => 'v' } ]) {
        my $env = env_of(@$o);
        ok !$env->{_no_run}, 'probe ran' or diag($env->{_no_run}), next;
        ok !exists $env->{ENVEXEC_CALLER_NAME}, "$o->[1]: ENVEXEC_CALLER_NAME absent";
        ok !exists $env->{CE_MARKER}, "$o->[1]: nothing inherited";
    }
};

kill 'TERM', $pid; waitpid $pid, 0;
done_testing;
