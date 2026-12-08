#!/usr/bin/perl
# t/auth-hook-caller-name.t  (T-101, R-038)
#
# A dispatcher-side auth hook names the authenticated caller with one line
# 'caller=<name>' on its stdout, on an allow. Exec::Auth::check returns a valid
# name as caller_name; anything else is dropped and logged and the call is
# still allowed. The hook's stdout is read bounded and concurrently with its
# stdin, so a hook that writes a lot, or leaves a background process holding
# its stdout, neither deadlocks nor wedges the caller; the timeout still holds.
# Real hook scripts are run (Exec::Auth::check is not stubbed).

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use Time::HiRes qw(time);

use Exec::Auth qw();
use Exec::Log  qw();

my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}

my $dir = tempdir(CLEANUP => 1);
my $n   = 0;
sub hook {
    my ($body) = @_;
    my $p = "$dir/hook" . $n++ . '.sh';
    open my $fh, '>', $p or die $!;
    print $fh "#!/bin/sh\n$body\n";
    close $fh;
    chmod 0755, $p;
    return $p;
}
sub check {
    my ($hook, %o) = @_;
    @logs = ();
    return Exec::Auth::check(action => 'run', script => 's1', hosts => ['agent-01'],
        config => { auth_hook => $hook, auth_hook_timeout => $o{timeout} // 10 },
        (exists $o{caller} ? (caller => $o{caller}) : (caller => 'api', listener => 'tcp')),
        args => $o{args} // []);
}
sub dropped { grep { ($_->{ACTION} // '') eq 'auth-caller-name' && $_->{level} eq 'WARNING' } @logs }

subtest 'valid_caller_name' => sub {
    ok Exec::Auth::valid_caller_name($_), "ok: $_"
        for qw(alice a A.b_c-d@example.com 0), 'x' x 64;
    ok !Exec::Auth::valid_caller_name($_), 'refused: ' . (defined $_ ? "'$_'" : 'undef')
        for undef, '', 'x' x 65, 'a b', "alice\n", "a\0b", 'a/b', 'a;b', "caf\x{e9}", '$(id)', [];
};

subtest 'caller=alice on an allow is returned' => sub {
    my $r = check(hook(q{cat >/dev/null; echo caller=alice; exit 0}));
    ok $r->{ok}, 'allowed';
    is $r->{caller_name}, 'alice', 'caller_name';
    is scalar(dropped()), 0, 'nothing dropped';
};

subtest 'without a trailing newline, among other output' => sub {
    my $r = check(hook(q{echo hello; echo 'note: caller=bob'; printf caller=bob@example.com}));
    is $r->{caller_name}, 'bob@example.com', 'only a line starting caller= counts';
};

subtest 'no hook output, or other output only: no name' => sub {
    for my $body ('exit 0', 'echo allowed; echo user=alice') {
        my $r = check(hook($body));
        ok $r->{ok}, "allowed ($body)";
        ok !exists $r->{caller_name}, 'no caller_name key';
        is scalar(dropped()), 0, 'nothing logged as dropped';
    }
};

subtest 'invalid names are dropped and logged, the call still allowed' => sub {
    my @bad = ('caller=', 'caller=a b', 'caller=' . ('x' x 65), "caller=alice\r",
               'caller=a;rm', 'caller=$HOME');
    for my $line (@bad) {
        (my $q = $line) =~ s/'/'\\''/g;
        my $r = check(hook("printf '%s\\n' '$q'"));
        ok $r->{ok}, "allowed: $line";
        ok !exists $r->{caller_name}, 'no caller_name';
        is scalar(dropped()), 1, 'one WARNING';
        my ($w) = dropped();
        is $w->{REASON}, 'invalid name', 'reason';
        unlike join(' ', map { $_ // '' } %$w), qr/rm|HOME|xxxxx/, 'the value is not logged';
    }
};

subtest 'two caller= lines: ambiguous, dropped' => sub {
    my $r = check(hook(q{echo caller=alice; echo caller=bob}));
    ok $r->{ok}, 'allowed';
    ok !exists $r->{caller_name}, 'no caller_name';
    is +(dropped())[0]{REASON}, 'more than one caller= line', 'reason';
};

subtest 'a deny ignores stdout' => sub {
    for my $code (1, 2, 3) {
        my $r = check(hook("echo caller=alice; exit $code"));
        ok !$r->{ok}, "denied ($code)";
        ok !exists $r->{caller_name}, 'no caller_name';
    }
};

subtest 'the agent-side hook (no caller opt) is never read for a name' => sub {
    my $r = Exec::Auth::check(action => 'run', script => 's1',
        config => { auth_hook => hook('echo caller=alice') });
    ok $r->{ok}, 'allowed';
    ok !exists $r->{caller_name}, 'no caller_name';
};

subtest 'the CLI caller is read like the API' => sub {
    my $r = check(hook('echo caller=carol'), caller => 'cli');
    is $r->{caller_name}, 'carol', 'cli';
};

subtest 'a hook writing far more than a pipe buffer, without reading stdin' => sub {
    # 1 MiB of stdout before the caller line, and a stdin bigger than a pipe
    # buffer that the hook never reads: the old print-then-waitpid would block.
    my $big = [ ('y' x 1000) x 100 ];   # ~100 KB: over a pipe buffer, under the 128 KiB env string limit
    my $t0 = time;
    my $r = check(hook(q{head -c 1048576 /dev/zero | tr '\0' x; echo; echo caller=late; exit 0}),
                  args => $big, timeout => 20);
    my $took = time - $t0;
    ok $r->{ok}, 'allowed, no hang';
    ok $took < 15, sprintf('returned in %.1fs', $took);
    ok !exists $r->{caller_name}, 'a caller line past the first 4 KiB is not read';

    $r = check(hook(q{echo caller=early; head -c 200000 /dev/zero; exit 0}), args => $big);
    is $r->{caller_name}, 'early', 'a caller line in the first 4 KiB is, with 200 KB after it';
};

subtest 'a line cut at the 4 KiB limit is not read' => sub {
    # 4090 bytes then 'caller=alice...' runs over 4096: the kept part is a
    # fragment and must not be taken as a name.
    my $r = check(hook(q{head -c 4090 /dev/zero | tr '\0' '\n'; echo caller=alicexxxxxxxxxx}));
    ok !exists $r->{caller_name}, 'fragment ignored';
    is scalar(dropped()), 0, 'and not logged as invalid';
};

subtest 'a background process holding stdout does not hold the request' => sub {
    my $t0 = time;
    my $r = check(hook(qq{echo caller=dave; sleep 30 & echo \$! > $dir/bg.pid; exit 0}), timeout => 20);
    my $took = time - $t0;
    is $r->{caller_name}, 'dave', 'name read';
    ok $took < 10, sprintf('returned in %.1fs, not after the sleep', $took);
    open my $fh, '<', "$dir/bg.pid" or die; my $bg = <$fh>; close $fh; chomp $bg;
    kill 'TERM', $bg if $bg =~ /^\d+$/;
};

subtest 'the hook timeout still holds' => sub {
    my $t0 = time;
    my $r = check(hook(q{echo caller=erin; exec sleep 30}), timeout => 2);
    ok !$r->{ok}, 'denied on timeout';
    ok !exists $r->{caller_name}, 'no caller_name';
    ok time - $t0 < 10, 'returned after the timeout';
    ok scalar(grep { ($_->{ACTION} // '') eq 'auth-hook-timeout' } @logs), 'timeout logged';
};

done_testing;
