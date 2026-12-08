#!/usr/bin/perl
# t/test-guard.t
#
# T-166: no test reads or writes the host's installed ctrl-exec. Every test
# loads t/lib/NoHostPaths.pm first; it turns each default path of Exec::Paths
# into a tripwire, so a test that falls back to an installed path fails, on any
# host, whether or not the path exists there. Here:
#   - every t/*.t loads it before anything else;
#   - a test that uses a default path fails: in its own process (even when the
#     code catches the die) and through a child it starts (bin/...);
#   - building a path from a default, comparing one, and a test's own paths are
#     not uses;
#   - without the guard (production) the defaults are plain strings.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw(tempdir);

use Exec::Paths ();
use Exec::Agent::Config ();

sub slurp { open my $fh, '<', $_[0] or die "$_[0]: $!"; local $/; scalar <$fh> }
sub spew  { open my $fh, '>', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh }

subtest 'every test loads NoHostPaths first' => sub {
    opendir my $dh, $Bin or die "$Bin: $!";
    my @tests = sort grep { /\.t\z/ } readdir $dh;
    ok @tests > 100, scalar(@tests) . ' test files';
    for my $t (@tests) {
        my @use = grep { /^use / } split /\n/, slurp("$Bin/$t");
        is_deeply [ @use[0 .. 2] ],
            [ 'use FindBin ();', 'use lib "$FindBin::Bin/lib";',
              'use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)' ],
            "$t: the guard is its first use";
    }
};

subtest 'the defaults are tripwires; building, comparing and own paths are not uses' => sub {
    my @names = grep { defined ${ $Exec::Paths::{$_} } } sort grep { !/::/ } keys %Exec::Paths::;
    ok @names >= 6, "Exec::Paths defines @names";
    is ref ${ $Exec::Paths::{$_} }, 'NoHostPaths::Path', "$_ is a tripwire" for @names;
    my $p = Exec::Agent::Config::revoked_serials_path({});
    is ref $p, 'NoHostPaths::Path', 'a path built from a default is one too';
    like NoHostPaths::text($p), qr{/revoked-serials\z}, 'and its text can be read';
    ok $p ne '/elsewhere', 'comparing it is not a use';
    is Exec::Agent::Config::revoked_serials_path({ revoked_serials => '/tmp/x' }), '/tmp/x',
        "the test's own path is a plain string";
};

# A scratch test that uses a default path; it must fail under the guard.
my $d = tempdir(CLEANUP => 1);
spew("$d/leak.t", <<"PERL");
use lib '$Bin/lib';
use NoHostPaths ();
use strict;
use warnings;
use Test::More;
use lib '$Bin/../lib';
if (\$ENV{LEAK} eq 'child') {
    my \$out = `\$^X $Bin/../bin/ctrl-exec-agent --allowlist $d/none doctor 2>&1`;
}
else {
    require Exec::Agent::Config;
    eval { Exec::Agent::Config::load_config() };
}
ok 1, 'nothing failed on its own';
done_testing;
PERL

sub run_leak {
    my ($how) = @_;
    local $ENV{LEAK} = $how;
    # A fresh test, as prove starts one: not a child of this one.
    delete local $ENV{NOHOSTPATHS_DIR};
    delete local $ENV{PERL5OPT};
    delete local $ENV{NOHOSTPATHS_ROOT};
    my $out = `$^X $d/leak.t 2>&1`;
    return ($? >> 8, $out);
}

subtest 'a default used in the test process fails the test, though the die was caught' => sub {
    my ($rc, $out) = run_leak('inproc');
    is $rc, 255, 'exit 255';
    like $out, qr{^ok 1 - nothing failed on its own}m, 'every assertion passed';
    like $out, qr{^# NoHostPaths: installed default path \S+/agent\.conf used by \S+leak\.t}m,
        'the use is reported';
};

subtest 'a default used by a child (bin/ctrl-exec-agent) fails the test' => sub {
    my ($rc, $out) = run_leak('child');
    is $rc, 255, 'exit 255';
    like $out, qr{^# NoHostPaths: installed default path \S+/agent\.conf used by \S+ctrl-exec-agent}m,
        "the child's use is reported by the test";
};

# root() lasts for the rest of the test: this subtest comes after the leak ones.
subtest "a test's own root: every default resolves under it, in a child too" => sub {
    my $r = tempdir(CLEANUP => 1);
    local $ENV{NOHOSTPATHS_ROOT};
    my $p = Exec::Agent::Config::revoked_serials_path({});
    NoHostPaths::root($r);
    is "$p", "$r" . NoHostPaths::text($p), 'a path made before root() resolves under it';
    ok $p eq "$r" . NoHostPaths::text($p), 'and compares as that path';
    is "$Exec::Paths::AGENT_CONF_DIR", "$r/etc/ctrl-exec-agent", 'the defaults too';
    my $out = `$^X -I$Bin/../lib -MExec::Paths -e 'print "\$Exec::Paths::DISPATCHER_STATE_DIR\\n"' 2>&1`;
    is $out, "$r/var/lib/ctrl-exec\n", 'a child started after it';
};

subtest 'without the guard (production) the defaults are plain strings' => sub {
    delete local $ENV{NOHOSTPATHS_DIR};
    delete local $ENV{PERL5OPT};
    delete local $ENV{NOHOSTPATHS_ROOT};
    spew("$d/plain.pl", <<'PERL');
use strict;
use warnings;
use Exec::Agent::Config ();
no strict 'refs';
for my $name (sort keys %Exec::Paths::) {
    my $v = *{"Exec::Paths::$name"}{SCALAR} or next;
    print ref($$v) || 'plain', "\n" if defined $$v;
}
print ref(Exec::Agent::Config::revoked_serials_path({})) || 'plain', "\n";
print exists $INC{'NoHostPaths.pm'} ? "guarded\n" : "unguarded\n";
PERL
    my $out = `$^X -I$Bin/../lib $d/plain.pl 2>&1`;
    my @lines = split /\n/, $out;
    is pop(@lines), 'unguarded', 'NoHostPaths not loaded';
    ok @lines >= 7, 'every default and a built path read';
    is_deeply [ grep { $_ ne 'plain' } @lines ], [], 'all plain strings' or diag $out;
};

done_testing;
