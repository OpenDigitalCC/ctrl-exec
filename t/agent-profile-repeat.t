#!/usr/bin/perl
# t/agent-profile-repeat.t  (T-149)
#
# A [profile NAME] repeated within ONE file (agent.conf, or one profiles.d
# file) is merged key by key, the last value winning, as before - and now
# reported: the config reader records each repeat with its lines and the keys
# set to different values, self-check shows a WARNING, doctor a note, and the
# agent logs ACTION=profile-repeated once per load. A name defined in two files
# stays a ConfError (T-137).

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
NoHostPaths::own_root();    # the installed places under a temp root of its own
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";

use Exec::Agent::Config qw();
use Exec::Agent::Doctor qw();
use Exec::Log           qw();

my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}

my $dir = tempdir(CLEANUP => 1);
umask 022;
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $dir;

sub write_file { my ($p, $c) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; return $p }

my $CONF = "$dir/agent.conf";
my $SCR  = "$dir/scripts.conf";
my $PD   = "$dir/profiles.d";
my $REQ  = "port = 7443\ncert = $dir/c\nkey = $dir/k\nca = $dir/ca\n";    # 4 lines
write_file($SCR, '');

sub fresh { system('rm', '-rf', $PD); @logs = () }
sub conf  { write_file($CONF, $REQ . $_[0]); return Exec::Agent::Config::load_config($CONF) }

# The owner's file: root, then nobody, the same no_new_privileges.
my $REAL = "[profile default]\nrun_as = root\nno_new_privileges = yes\n\n"
         . "[profile default]\nrun_as = nobody\nno_new_privileges = yes\n";
# Lines: 5 [profile default], 6 run_as root, 7 nnp, 8 blank, 9 [profile default], 10 nobody, 11 nnp

subtest 'a repeat with a conflicting key: lines and winner recorded, last still wins' => sub {
    fresh();
    my $c = conf($REAL);
    is $c->{profiles}{default}{run_as}, 'nobody', 'effective run_as is the last value';
    my @r = @{ Exec::Agent::Config::profile_repeats($c) };
    is scalar(@r), 1, 'one repeat';
    is $r[0]{name}, 'default', 'named';
    is $r[0]{file}, $CONF, 'file';
    is_deeply $r[0]{lines}, [5, 9], 'both lines';
    is scalar(@{ $r[0]{conflicts} }), 1, 'one conflicting key (no_new_privileges is identical)';
    is $r[0]{conflicts}[0]{key}, 'run_as', 'run_as';
    is_deeply $r[0]{conflicts}[0]{values}, [ ['root', 6], ['nobody', 10] ], 'every value with its line, winner last';
    is Exec::Agent::Config::profile_repeat_text($r[0]),
        "profile 'default' is defined twice in '$CONF' (lines 5 and 9); "
        . "run_as: 'root' (line 6) is overridden by 'nobody' (line 10)", 'the message';
};

subtest 'a repeat with identical values: reported, no conflict' => sub {
    fresh();
    my $c = conf("[profile p]\nrun_as = root\n[profile p]\nrun_as = root\n");
    my @r = @{ Exec::Agent::Config::profile_repeats($c) };
    is scalar(@r), 1, 'the repeat is reported';
    is_deeply $r[0]{conflicts}, [], 'no conflict listed';
    is $c->{profiles}{p}{run_as}, 'root', 'effective value unchanged';
    like Exec::Agent::Config::profile_repeat_text($r[0]), qr/\(lines 5 and 7\); no key differs/, 'text says so';
};

subtest 'keys in one section only merge without a conflict; three sections' => sub {
    fresh();
    my $c = conf("[profile p]\nrun_as = a\n[profile p]\ncaps = CAP_CHOWN\n[profile p]\nrun_as = b\n");
    my ($r) = @{ Exec::Agent::Config::profile_repeats($c) };
    is_deeply $r->{lines}, [5, 7, 9], 'three lines';
    is_deeply [ map { $_->{key} } @{ $r->{conflicts} } ], ['run_as'], 'only run_as conflicts';
    is $c->{profiles}{p}{run_as}, 'b', 'last wins';
    is_deeply $c->{profiles}{p}{caps}, ["CAP_CHOWN"], 'merged key kept';
    like Exec::Agent::Config::profile_repeat_text($r),
        qr/defined 3 times in '\Q$CONF\E' \(lines 5, 7 and 9\); run_as: 'a' \(line 6\) is overridden by 'b' \(line 10\)/,
        'text';
};

subtest 'a repeat in one profiles.d file' => sub {
    fresh();
    mkdir $PD or die;
    my $f = write_file("$PD/app.conf", "[profile q]\nrun_as = root\n[profile q]\nrun_as = nobody\n");
    my $c = conf("[profile default]\nrun_as = root\n");
    my @r = @{ Exec::Agent::Config::profile_repeats($c) };
    is scalar(@r), 1, 'one repeat';
    is $r[0]{file}, $f, 'in the profiles.d file';
    is_deeply $r[0]{lines}, [1, 3], 'its lines';
    is $r[0]{conflicts}[0]{values}[1][0], 'nobody', 'winner';
    is $c->{profiles}{q}{run_as}, 'nobody', 'last wins';
    is $c->{profiles}{q}{source}, $f, 'source unchanged';
};

subtest 'no repeat: nothing reported' => sub {
    fresh();
    mkdir $PD or die;
    write_file("$PD/app.conf", "[profile q]\nrun_as = root\n");
    my $c = conf("[profile default]\nrun_as = root\n[profile other]\nrun_as = nobody\n");
    is_deeply Exec::Agent::Config::profile_repeats($c), [], 'none';
    Exec::Agent::Config::log_profile_repeats($c);
    is scalar(@logs), 0, 'nothing logged';
};

subtest 'a name in two files is still a ConfError' => sub {
    fresh();
    mkdir $PD or die;
    write_file("$PD/app.conf", "[profile default]\nrun_as = root\n");
    my $r = eval { conf("[profile default]\nrun_as = root\n"); 1 };
    ok !$r && Exec::Agent::Config::is_conf_error($@), 'refused' or diag $@;
    like "$@", qr/Profile 'default' is defined twice: in '\Q$CONF\E' line 5 and in/, 'both files named';
};

subtest 'the log: one line per repeated profile per load' => sub {
    fresh();
    my $c = conf($REAL);
    Exec::Agent::Config::log_profile_repeats($c);
    is scalar(@logs), 1, 'one line';
    is $logs[0]{level}, 'WARNING', 'a warning';
    is $logs[0]{ACTION}, 'profile-repeated', 'ACTION';
    is $logs[0]{PROFILE}, 'default', 'PROFILE';
    is $logs[0]{LINES}, '5,9', 'LINES';
    like $logs[0]{REASON}, qr/run_as: 'root' \(line 6\) is overridden by 'nobody' \(line 10\); the later value wins/, 'REASON';
};

subtest 'doctor: a note naming both lines, the winner and the fix' => sub {
    fresh();
    write_file($CONF, $REQ . $REAL);
    my $f = Exec::Agent::Doctor::checks(config => $CONF, allowlist => $SCR, listening => sub { 1 });
    my @n = grep { $_->{check} eq 'profile-repeated' } @$f;
    is scalar(@n), 1, 'one finding';
    is $n[0]{severity}, 'note', 'a note';
    like $n[0]{what}, qr/profile 'default' is defined twice in '\Q$CONF\E' \(lines 5 and 9\); run_as: 'root' \(line 6\) is overridden by 'nobody' \(line 10\)/,
        'what';
    like $n[0]{fix}, qr/^merge the sections into one/, 'fix';
    write_file($CONF, $REQ . "[profile default]\nrun_as = root\n");
    $f = Exec::Agent::Doctor::checks(config => $CONF, allowlist => $SCR, listening => sub { 1 });
    is scalar(grep { $_->{check} eq 'profile-repeated' } @$f), 0, 'no repeat: no finding';
};

subtest 'self-check shows a WARNING line' => sub {
    fresh();
    write_file($CONF, $REQ . $REAL);
    my $cmd = join ' ', map { "'$_'" } ($^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog',
        "$Bin/../bin/ctrl-exec-agent", '--config', $CONF, '--allowlist', $SCR, 'self-check');
    my $out = `$cmd 2>&1`;
    like $out, qr/^  WARNING: profile 'default' is defined twice in '\Q$CONF\E' \(lines 5 and 9\); run_as: 'root' \(line 6\) is overridden by 'nobody' \(line 10\); the later value wins\. Merge the sections into one\.$/m,
        'the warning line' or diag $out;
    write_file($CONF, $REQ . "[profile default]\nrun_as = root\n");
    $out = `$cmd 2>&1`;
    unlike $out, qr/WARNING/, 'no repeat: no warning' or diag $out;
};

done_testing;
