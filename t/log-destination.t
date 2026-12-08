#!/usr/bin/perl
# t/log-destination.t  (T-118, R-046 item 4)
#
# A container has no syslog daemon, so CTRL_EXEC_LOG chooses where Exec::Log
# writes: syslog (the default, unchanged), stderr, or file:/absolute/path.
# Each case runs Exec::Log in a child perl with its own environment.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);

my $lib = "$Bin/../lib";
my $dir = tempdir(CLEANUP => 1);

# Run one log_action in a child; returns (stdout+stderr text, exit status).
sub run_log {
    my ($env) = @_;
    my $script = "$dir/child.pl";
    open my $sfh, '>', $script or die "write $script: $!";
    print {$sfh} q{use Exec::Log qw(); Exec::Log::init('ctrl-exec-api');
        Exec::Log::log_action('INFO', { ACTION => 'run', REQID => 'abcd1234', MSG => 'two words' });
        Exec::Log::log_action('WARNING', { ACTION => 'second' });};
    close $sfh;
    local %ENV = (PATH => $ENV{PATH}, (defined $env ? %$env : ()));
    my $out = `$^X -I$lib $script 2>&1`;
    return ($out, $? >> 8);
}

# --- stderr ---
{
    my ($out, $rc) = run_log({ CTRL_EXEC_LOG => 'stderr' });
    is $rc, 0, 'stderr: exits 0';
    like $out, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ctrl-exec-api\[\d+\]: INFO ACTION=run MSG="two words" REQID=abcd1234$/m,
        'stderr: the request-id line, with time, ident, pid and level';
    like $out, qr/: WARNING ACTION=second$/m, 'stderr: the second line follows';
}

# --- file ---
{
    my $path = "$dir/ce.log";
    my ($out, $rc) = run_log({ CTRL_EXEC_LOG => "file:$path" });
    is $rc, 0, 'file: exits 0';
    is $out, '', 'file: nothing on stderr';
    open my $fh, '<', $path or die "read $path: $!";
    my @lines = <$fh>;
    close $fh;
    is scalar @lines, 2, 'file: one line per entry';
    like $lines[0], qr/ctrl-exec-api\[\d+\]: INFO ACTION=run MSG="two words" REQID=abcd1234$/, 'file: the request-id line';

    # appended, not truncated, by a second process
    run_log({ CTRL_EXEC_LOG => "file:$path" });
    open $fh, '<', $path or die;
    @lines = <$fh>;
    close $fh;
    is scalar @lines, 4, 'file: a later process appends';
}

# --- a file that cannot be written: the line still appears, on stderr ---
{
    my ($out, $rc) = run_log({ CTRL_EXEC_LOG => "file:$dir/no-such-dir/ce.log" });
    is $rc, 0, 'unwritable file: exits 0';
    like $out, qr/cannot write log file \Q$dir\E\/no-such-dir\/ce\.log/, 'unwritable file: says so';
    like $out, qr/ACTION=run/, 'unwritable file: the line goes to stderr';
}

# --- default and unknown values ---
{
    # Unset: syslog (no daemon here, so nothing is printed and nothing fails).
    my ($out, $rc) = run_log(undef);
    is $rc, 0, 'unset: exits 0';
    unlike $out, qr/ACTION=run/, 'unset: the lines go to syslog, not to stderr';

    ($out, $rc) = run_log({ CTRL_EXEC_LOG => 'syslog' });
    unlike $out, qr/ACTION=run/, 'syslog: the same';

    ($out, $rc) = run_log({ CTRL_EXEC_LOG => 'elsewhere' });
    is $rc, 0, 'unknown value: exits 0';
    like $out, qr/CTRL_EXEC_LOG 'elsewhere' is not syslog, stderr or file:\/absolute\/path - using syslog/,
        'unknown value: named, syslog used';
    unlike $out, qr/ACTION=run/, 'unknown value: the lines go to syslog';

    ($out, $rc) = run_log({ CTRL_EXEC_LOG => 'file:relative.log' });
    like $out, qr/not syslog, stderr or file:/, 'a relative file path is refused the same way';
}

done_testing;
