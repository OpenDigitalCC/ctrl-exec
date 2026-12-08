#!/usr/bin/perl
# t/exec-sidecar.t  (T-056)
#
# The executor takes a script's input mode from its OWN reading of scripts.conf
# and the script's schema sidecar (<script>.schema.json, input.mode), never from
# the front end: a request that carries input to a script whose sidecar says
# fields gets the fields directory, a request that carries none is refused
# ("declares ... input=fields"), whatever the front end believed. An input= in
# scripts.conf wins over the sidecar; a sidecar that breaks the ownership rule,
# or is a symbolic link, is not read, so the default (context) stands.
# Unprivileged (a test build, CTRL_EXEC_EXEC_ALLOW_UNPRIV, seam as
# t/exec-input.t); the parity of the decision with the Perl front end is
# t/sidecar-parity.t.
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

use Exec::Agent::ExecClient qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;

umask 022;
my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
my $BIN = "$dir/ctrl-exec-executor";
system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';
sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m }
mkdir "$dir/s" or die;

# Each script prints its stdin and, when CTRL_EXEC_INPUT is set, the field files.
my $body = <<'SH';
#!/bin/sh
echo "stdin=[$(cat)]"
if [ -n "$CTRL_EXEC_INPUT" ]; then echo "dir=yes"; for f in "$CTRL_EXEC_INPUT"/*; do echo "file=$(basename "$f")=[$(cat "$f")]"; done; else echo "dir=no"; fi
SH
my $FIELDS = '{"input":{"mode":"fields"},"output":{"mode":"confidential"}}';
for my $n (qw(sc plain over gw lnk)) { write_file("$dir/s/$n.sh", $body, 0755) }
write_file("$dir/s/sc.sh.schema.json",   $FIELDS, 0644);
write_file("$dir/s/over.sh.schema.json", $FIELDS, 0644);
write_file("$dir/s/gw.sh.schema.json",   $FIELDS, 0664);
write_file("$dir/s/real.json",           $FIELDS, 0644);
symlink "real.json", "$dir/s/lnk.sh.schema.json" or die;

write_file("$dir/agent.conf", "port = 7443\ncert = /x\nkey = /y\nca = /z\nscript_dirs = $dir/s\n[profile default]\n");
write_file("$dir/scripts.conf", <<"CONF");
sc    = $dir/s/sc.sh
plain = $dir/s/plain.sh
over  = $dir/s/over.sh input=context
gw    = $dir/s/gw.sh
lnk   = $dir/s/lnk.sh
CONF

my $sock = "$dir/exec.sock";
my $pid = ChildGuard::guarded_fork() // die "fork: $!";
if (!$pid) {
    $ENV{CTRL_EXEC_EXEC_ALLOW_UNPRIV} = 1;
    $ENV{CE_TEST_TRUSTED_UID} = $>;
    $ENV{CE_TEST_TRUSTED_TOP} = $dir;
    open STDERR, '>', "$dir/exec.err" or POSIX::_exit(126);
    exec($BIN, 'serve', $sock, "$dir/agent.conf", "$dir/scripts.conf", scalar getpwuid($>)) or POSIX::_exit(127);
}
for (1 .. 100) { last if -S $sock && -d "$dir/input"; select undef, undef, undef, 0.05 }
ok -S $sock, 'executor serving' or do { kill 'TERM', $pid; waitpid $pid, 0; done_testing; exit };

sub run { my ($script, $input) = @_;
    return Exec::Agent::ExecClient::run(socket => $sock, reqid => 'r1', script => $script, args => [],
        stdin => '{"ctx":1}', context => '{"ctx":1}', (defined $input ? (input => $input) : ()));
}

# The sidecar says fields; scripts.conf says nothing.
my $r = run('sc', { cert => 'CERT-PEM', key => 'KEY-PEM' });
is $r->{exit}, 0, 'sidecar fields: a request with input runs' or diag explain $r;
like $r->{stdout}, qr/^dir=yes$/m, 'the fields directory is made';
like $r->{stdout}, qr/^file=cert=\[CERT-PEM\]$/m, 'a field is a file';
like $r->{stdout}, qr/^stdin=\[\]$/m, 'stdin is empty, as for input=fields';

# A v1 frame: what a front end that believed this script takes context would send.
$r = Exec::Agent::ExecClient::run(socket => $sock, reqid => 'r1', script => 'sc', args => [], stdin => '{"ctx":1}');
isnt $r->{exit}, 0, 'sidecar fields: a frame without input is refused (the front end is not believed)';
like $r->{stderr}, qr/declares 'sc' input=fields, but the request carried no input/, 'with the executor\'s own words';

# No sidecar: context.
$r = run('plain');
is $r->{exit}, 0, 'no sidecar: runs as context' or diag explain $r;
like $r->{stdout}, qr/^stdin=\[\{"ctx":1\}\]$/m, 'stdin carries the context';
$r = run('plain', { k => 'v' });
like $r->{stdout}, qr/^dir=no$/m, 'no sidecar: input does not make a fields directory';

# scripts.conf wins.
$r = run('over');
is $r->{exit}, 0, 'input=context in scripts.conf beats the sidecar' or diag explain $r;
like $r->{stdout}, qr/^stdin=\[\{"ctx":1\}\]$/m, 'as context';

# A sidecar that must not be read.
for my $n (qw(gw lnk)) {
    $r = run($n);
    is $r->{exit}, 0, "$n: the sidecar is ignored, the default (context) applies" or diag explain $r;
    like $r->{stdout}, qr/^stdin=\[\{"ctx":1\}\]$/m, "$n: context";
}
kill 'TERM', $pid; waitpid $pid, 0;

# The executor logs nothing about the sidecar per run: the front end's one
# warning per load is where it is reported (t/agent-sidecar.t).
open my $e, '<', "$dir/exec.err" or die; local $/; my $err = <$e> // ''; close $e;
unlike $err, qr/CERT-PEM|KEY-PEM/, 'no value in the executor log';

done_testing;
