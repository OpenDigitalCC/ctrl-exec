#!/usr/bin/perl
# t/agent-config-dirs.t  (T-137)
#
# scripts.d/*.conf and profiles.d/*.conf beside scripts.conf and agent.conf: one
# file per application, read after the main file in byte order of name. A name
# defined twice is a config error naming both files - never an override - at
# start (exit 78) and on reload (refused, the running configuration kept).
# Names that do not match NAME.conf are ignored and listed. A profiles.d file
# holds [profile] sections only. The same ownership policy as for scripts
# (script_ownership) applies to the directories and their files. The running
# agent notices a file added, changed or removed, /audit says which file each
# script came from, and doctor and self-check list the files.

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
use JSON::PP ();

use Exec::Agent::Config qw();
use Exec::Agent::Server qw();
use Exec::Agent::Doctor qw();
use Exec::Log           qw();

Exec::Log::init('test');
my @logs;
{
    no warnings 'redefine';
    *Exec::Log::log_action = sub { push @logs, { level => $_[0], %{ $_[1] } } };
}

my $dir = tempdir(CLEANUP => 1);
umask 022;
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $dir;

sub write_file { my ($p, $c, $m) = @_; open my $fh, '>', $p or die "$p: $!"; print $fh $c; close $fh; chmod $m, $p if $m; return $p }
sub drop { unlink @_ }

# Three scripts, one per application; world-readable root of the test.
mkdir "$dir/s" or die;
write_file("$dir/s/$_.sh", "#!/bin/sh\necho $_\n", 0755) for qw(main a b c);

my $CONF = "$dir/agent.conf";
my $SCR  = "$dir/scripts.conf";
my $PD   = "$dir/profiles.d";
my $SD   = "$dir/scripts.d";
my $REQUIRED = "port = 7443\ncert = $dir/c\nkey = $dir/k\nca = $dir/ca\n";

sub reset_tree {
    system('rm', '-rf', $PD, $SD);
    write_file($CONF, $REQUIRED . "[profile default]\n");
    write_file($SCR,  "main = $dir/s/main.sh\n");
}

sub load_all {
    my $config = Exec::Agent::Config::load_config($CONF);
    my ($al, $sk) = Exec::Agent::Config::load_scripts($SCR, $config);
    return ($config, $al, $sk);
}

# What a failed load died with: its text, with the ConfError flag.
sub load_error {
    my $r = eval { load_all(); 1 };
    return $r ? undef : $@;
}

subtest 'directories absent: as before, entries carry their source' => sub {
    reset_tree();
    my ($config, $al, $sk) = load_all();
    is_deeply [ sort keys %$al ], ['main'], 'the one script';
    is $al->{main}{source}, $SCR, 'its source is scripts.conf';
    is $config->{profiles}{default}{source}, $CONF, 'the profile source is agent.conf';
    is scalar(keys %$sk), 0, 'nothing skipped';
    is_deeply [ Exec::Agent::Config::conf_dir_state($SD)->{files} ], [[]], 'no files listed';
    ok !Exec::Agent::Config::conf_dir_state($SD)->{present}, 'the directory is not present';
    # Empty directories are the same.
    mkdir $PD; mkdir $SD;
    ($config, $al) = load_all();
    is_deeply [ sort keys %$al ], ['main'], 'empty directories: the same scripts';
    is_deeply [ sort keys %{ $config->{profiles} } ], ['default'], 'and the same profiles';
};

subtest 'the directories are derived from the main files' => sub {
    is Exec::Agent::Config::profiles_dir_for('/x/y/agent.conf'), '/x/y/profiles.d', 'profiles.d';
    is Exec::Agent::Config::scripts_dir_for('/x/y/scripts.conf'), '/x/y/scripts.d', 'scripts.d';
    is Exec::Agent::Config::scripts_dir_for('/p/q/other.conf'), '/p/q/scripts.d', 'beside a non-default name';
};

subtest 'two applications add scripts and profiles; one is replaced, then removed' => sub {
    reset_tree();
    mkdir $PD or die; mkdir $SD or die;
    write_file("$PD/app-a.conf", "[profile pa]\nrun_as = nobody\n");
    write_file("$PD/app-b.conf", "[profile pb]\ncaps = CAP_KILL\n");
    # a names a profile of b's file and one of its own; b names agent.conf's.
    write_file("$SD/app-a.conf", "a = $dir/s/a.sh profile=pa\na2 = $dir/s/a.sh profile=pb\n");
    write_file("$SD/app-b.conf", "b = $dir/s/b.sh profile=pb\nb2 = $dir/s/b.sh\n");
    my ($config, $al, $sk) = load_all();
    is_deeply [ sort keys %$al ], [qw(a a2 b b2 main)], 'all scripts load';
    is_deeply [ sort keys %{ $config->{profiles} } ], [qw(default pa pb)], 'all profiles load';
    is $al->{a}{source}, "$SD/app-a.conf", 'a comes from app-a.conf';
    is $al->{b2}{source}, "$SD/app-b.conf", 'b2 comes from app-b.conf';
    is $config->{profiles}{pb}{source}, "$PD/app-b.conf", 'pb comes from app-b.conf';
    is $al->{a2}{profile}, 'pb', 'a script may name a profile from another file';
    is_deeply $config->{profiles}{pb}{caps}, ['CAP_KILL'], 'the profile is normalised like any other';
    is scalar(keys %$sk), 0, 'nothing skipped';

    # A reload plan from this state.
    my $plan = Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk);
    is_deeply [ sort keys %{ $plan->{allowlist} } ], [qw(a a2 b b2 main)], 'a reload keeps them';

    # app-a is replaced: one script goes, one comes. app-b is not touched.
    my $b_before = join '|', map { "$_=" . $plan->{allowlist}{$_}{path} } grep { /^b/ } sort keys %{ $plan->{allowlist} };
    write_file("$SD/app-a.conf", "a = $dir/s/a.sh profile=pa\na3 = $dir/s/c.sh\n");
    $plan = Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk);
    is_deeply [ sort keys %{ $plan->{allowlist} } ], [qw(a a3 b b2 main)], 'replaced: a2 gone, a3 added';
    is join('|', map { "$_=" . $plan->{allowlist}{$_}{path} } grep { /^b/ } sort keys %{ $plan->{allowlist} }),
        $b_before, "app-b's entries are exactly as they were";

    # app-a is removed (file and profile file): only app-b's names remain.
    drop("$SD/app-a.conf", "$PD/app-a.conf");
    ($config, $al, $sk) = load_all();
    is_deeply [ sort keys %$al ], [qw(b b2 main)], 'removed: only app-b and the main file remain';
    is_deeply [ sort keys %{ $config->{profiles} } ], [qw(default pb)], 'and its profile';
};

subtest 'read order: byte order of the file name' => sub {
    reset_tree();
    mkdir $PD or die; mkdir $SD or die;
    for my $n (qw(b.conf B.conf a.conf 10-x.conf 2-x.conf _no.conf)) { write_file("$SD/$n", '') }
    is_deeply [ map { s{.*/}{}r } @{ Exec::Agent::Config::conf_dir_state($SD)->{files} } ],
        [qw(10-x.conf 2-x.conf B.conf a.conf b.conf)], 'digits, upper case, lower case: byte order';
    # The order shows in which file a duplicate is reported first.
    write_file("$SD/b.conf", "dup = $dir/s/a.sh\n");
    write_file("$SD/B.conf", "dup = $dir/s/b.sh\n");
    my $e = load_error();
    like $e, qr/Script 'dup' is defined twice: in '\Q$SD\E\/B\.conf' line 1 and in '\Q$SD\E\/b\.conf' line 1/,
        'B.conf is read before b.conf';
};

subtest 'a script name defined twice is refused, naming both files' => sub {
    # main file and a directory file
    reset_tree();
    mkdir $SD or die;
    write_file("$SD/app.conf", "# a comment\nmain = $dir/s/a.sh\n");
    my $e = load_error();
    ok Exec::Agent::Config::is_conf_error($@), 'a directory configuration error';
    like $e, qr/Script 'main' is defined twice: in '\Q$SCR\E' line 1 and in '\Q$SD\E\/app\.conf' line 2/,
        'main file and directory file, with the lines';

    # two directory files
    reset_tree(); mkdir $SD or die;
    write_file("$SD/one.conf", "x = $dir/s/a.sh\n");
    write_file("$SD/two.conf", "y = $dir/s/b.sh\nx = $dir/s/c.sh\n");
    $e = load_error();
    like $e, qr/Script 'x' is defined twice: in '\Q$SD\E\/one\.conf' line 1 and in '\Q$SD\E\/two\.conf' line 2/,
        'two directory files';

    # a skipped (invalid) definition still counts as a definition
    reset_tree(); mkdir $SD or die;
    write_file("$SD/one.conf", "main = relative/path.sh\n");
    like load_error(), qr/Script 'main' is defined twice/, 'a definition that is itself skipped counts';

    # a name repeated within one file keeps scripts.conf's rule
    reset_tree(); mkdir $SD or die;
    write_file("$SD/one.conf", "x = $dir/s/a.sh\nx = $dir/s/b.sh\n");
    my (undef, $al) = load_all();
    is $al->{x}{path}, "$dir/s/b.sh", 'within one file the last valid entry wins, as in scripts.conf';
};

subtest 'a profile name defined twice is refused, naming both files' => sub {
    reset_tree(); mkdir $PD or die;
    write_file("$PD/app.conf", "\n[profile default]\nrun_as = nobody\n");
    my $e = load_error();
    ok Exec::Agent::Config::is_conf_error($@), 'a directory configuration error';
    like $e, qr/Profile 'default' is defined twice: in '\Q$CONF\E' line 5 and in '\Q$PD\E\/app\.conf' line 2/,
        'agent.conf and a directory file';

    reset_tree(); mkdir $PD or die;
    write_file("$PD/one.conf", "[profile p]\n");
    write_file("$PD/two.conf", "[profile q]\n[profile p]\n");
    like load_error(), qr/Profile 'p' is defined twice: in '\Q$PD\E\/one\.conf' line 1 and in '\Q$PD\E\/two\.conf' line 2/,
        'two directory files';

    reset_tree(); mkdir $PD or die;
    write_file("$PD/one.conf", "[profile p]\ncaps = CAP_KILL\n[profile p]\nrun_as = nobody\n");
    my ($config) = load_all();
    is $config->{profiles}{p}{run_as}, 'nobody', 'repeated within one file: merged, as in agent.conf';
};

subtest 'a profiles.d file holds profiles only' => sub {
    for my $c (
        [ "port = 9\n",                           qr/'\Q$PD\E\/x\.conf' line 1: 'port' is not allowed outside a \[profile NAME\] section/, 'top-level key' ],
        [ "[tags]\nrole = web\n",                 qr/'\Q$PD\E\/x\.conf' line 1: only \[profile NAME\] sections are allowed in profiles.d \(found \[tags\]\)/, 'another section' ],
        [ "[profile p]\nscript_ownership = x\n",  qr/'\Q$PD\E\/x\.conf' line 2: 'script_ownership' is not a profile setting/, 'an agent.conf key in a profile' ],
        [ "[profile p]\ncaps = CAP_KILL\nbogus\n", qr/Malformed config line in '\Q$PD\E\/x\.conf' line 3/, 'a malformed line' ],
        [ "[profile]\n",                          qr/Profile section needs a name .* '\Q$PD\E\/x\.conf' line 1/, 'no name' ],
        [ "[profile p]\ncaps = NOTACAP\n",        qr/invalid capability 'NOTACAP'/, 'a bad value is a config error too' ],
    ) {
        my ($body, $re, $what) = @$c;
        reset_tree(); mkdir $PD or die;
        write_file("$PD/x.conf", $body);
        my $e = load_error();
        like $e, $re, "$what: an error naming the file and line";
        ok Exec::Agent::Config::is_conf_error($@) || $what eq 'a bad value is a config error too', 'a configuration error';
    }
    # Comments and blank lines are fine.
    reset_tree(); mkdir $PD or die;
    write_file("$PD/x.conf", "# note\n\n[profile p]\n# more\nrun_as = nobody\n");
    my ($config) = load_all();
    is $config->{profiles}{p}{run_as}, 'nobody', 'comments and blank lines are fine';
};

subtest 'names that do not match NAME.conf are ignored and listed' => sub {
    reset_tree(); mkdir $PD or die; mkdir $SD or die;
    write_file("$SD/good.conf", "g = $dir/s/a.sh\n");
    for my $n ('good.conf~', 'good.conf.bak', 'good.conf.dpkg-old', 'good.conf.apk-new', '.hidden.conf',
               '#good.conf#', 'noext', 'a b.conf', '-lead.conf') {
        write_file("$SD/$n", "ignored = $dir/s/b.sh\n");
    }
    mkdir "$SD/sub.conf"; write_file("$SD/sub.conf/in.conf", "ignored = $dir/s/b.sh\n");
    symlink "$SD/good.conf", "$SD/link.conf";
    write_file("$PD/p.conf.dpkg-dist", "[tags]\nbad\n");   # would be an error if it were read
    my $st = Exec::Agent::Config::conf_dir_state($SD);
    is_deeply [ map { s{.*/}{}r } @{ $st->{files} } ], ['good.conf'], 'only NAME.conf files are read';
    my %ign = map { $_->{name} => $_->{why} } @{ $st->{ignored} };
    is_deeply [ sort keys %ign ],
        [ sort('good.conf~', 'good.conf.bak', 'good.conf.dpkg-old', 'good.conf.apk-new', '.hidden.conf',
               '#good.conf#', 'noext', 'a b.conf', '-lead.conf', 'sub.conf', 'link.conf') ],
        'every other entry is listed as ignored';
    like $ign{'sub.conf'}, qr/subdirectory/, 'a subdirectory says so';
    like $ign{'link.conf'}, qr/symbolic link/, 'a symbolic link says so';
    my ($config, $al) = load_all();
    is_deeply [ sort keys %$al ], [qw(g main)], 'nothing from an ignored entry is loaded';
    ok exists $config->{profiles}{default}, 'and the ignored profiles.d entry did not break the load';
};

subtest 'ownership policy: warn reads and logs, strict refuses' => sub {
    reset_tree(); mkdir $PD or die; mkdir $SD or die;
    write_file("$SD/loose.conf", "l = $dir/s/a.sh\n");
    write_file("$PD/loose.conf", "[profile lp]\n");
    chmod 0666, "$SD/loose.conf", "$PD/loose.conf";
    chmod 0775, $SD;
    @logs = ();
    my ($config, $al) = load_all();
    ok exists $al->{l} && exists $config->{profiles}{lp}, 'warn (the default): read as they are';
    my @w = grep { ($_->{ACTION} // '') eq 'config-dir-ownership' } @logs;
    ok scalar(@w) >= 3, 'logged: the directory and each file' or diag explain \@logs;
    like join("\n", map { $_->{REASON} } @w), qr/'\Q$SD\E\/loose\.conf' is world-writable/, 'names the file and the rule';
    like join("\n", map { $_->{REASON} } @w), qr/'\Q$SD\E' is group-writable/, 'and the directory';

    # strict: the same file refuses the load
    write_file($CONF, $REQUIRED . "script_ownership = strict\n[profile default]\n");
    my $e = load_error();
    like $e, qr/is world-writable \(script_ownership = strict\)/, 'strict: refused, with the rule';
    ok Exec::Agent::Config::is_conf_error($@), 'a directory configuration error';
    chmod 0644, "$SD/loose.conf", "$PD/loose.conf"; chmod 0755, $SD;
    $e = load_error();
    ok !defined $e, 'strict: files and directories that pass load';

    # a file owned by someone else (the test seam's trusted owners exclude it)
    @Exec::Agent::Config::TRUSTED_OWNERS = (0);
    $e = load_error();
    like $e, qr/is owned by uid \d+, not root \(script_ownership = strict\)/, 'strict: not owned by root';
    @Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
    write_file($CONF, $REQUIRED . "[profile default]\n");
};

subtest 'a reload with a duplicate is refused and the old configuration is kept' => sub {
    reset_tree(); mkdir $PD or die; mkdir $SD or die;
    write_file("$SD/app.conf", "a = $dir/s/a.sh\n");
    my ($config, $al, $sk) = load_all();

    write_file("$SD/other.conf", "a = $dir/s/b.sh\n");
    my $plan = eval { Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk) };
    ok !$plan, 'no plan: the reload is refused (a script name defined twice)';
    like "$@", qr/Script 'a' is defined twice: in '\Q$SD\E\/app\.conf' line 1 and in '\Q$SD\E\/other\.conf' line 1/,
        'both files named';
    is $al->{a}{path}, "$dir/s/a.sh", 'the running allowlist is untouched';

    drop("$SD/other.conf");
    write_file("$PD/one.conf", "[profile p]\n");
    write_file("$PD/two.conf", "[profile p]\n");
    $plan = eval { Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk) };
    ok !$plan, 'no plan: the reload is refused (a profile name defined twice)';
    like "$@", qr/Profile 'p' is defined twice: in '\Q$PD\E\/one\.conf'.*and in '\Q$PD\E\/two\.conf'/, 'both files named';

    drop("$PD/two.conf");
    $plan = eval { Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk) };
    ok $plan, 'the conflict gone: the reload succeeds' or diag $@;

    # An unreadable scripts.conf still does not block a reload (as before): the
    # previous allowlist stays, with a note.
    my $keep = "$SCR.away";
    rename $SCR, $keep or die;
    $plan = eval { Exec::Agent::Config::reload_plan($CONF, $SCR, $config, $al, $sk) };
    ok $plan, 'a scripts.conf that cannot be read does not block the reload';
    like join(' ', @{ $plan->{notes} }), qr/keeping the previous allowlist/, 'and says so';
    rename $keep, $SCR or die;
};

subtest 'the auto-reload signature sees a file added, changed or removed' => sub {
    reset_tree(); mkdir $PD or die; mkdir $SD or die;
    my @w = ($CONF, $SCR, $PD, $SD);
    my $s0 = Exec::Agent::Server::config_files_signature(@w);
    is Exec::Agent::Server::config_files_signature(@w), $s0, 'stable when nothing changes';
    write_file("$SD/new.conf", "n = $dir/s/a.sh\n");
    my $s1 = Exec::Agent::Server::config_files_signature(@w);
    isnt $s1, $s0, 'a file added to scripts.d';
    write_file("$SD/new.conf", "n = $dir/s/b.sh and more text\n");
    my $s2 = Exec::Agent::Server::config_files_signature(@w);
    isnt $s2, $s1, 'a file in scripts.d changed';
    write_file("$PD/p.conf", "[profile p]\n");
    my $s3 = Exec::Agent::Server::config_files_signature(@w);
    isnt $s3, $s2, 'a file added to profiles.d';
    drop("$SD/new.conf");
    my $s4 = Exec::Agent::Server::config_files_signature(@w);
    isnt $s4, $s3, 'a file removed from scripts.d';
    drop("$PD/p.conf");
    isnt Exec::Agent::Server::config_files_signature(@w), $s4, 'a file removed from profiles.d';
    system('rm', '-rf', $SD);
    isnt Exec::Agent::Server::config_files_signature(@w), $s0, 'a directory removed';
};

subtest 'doctor lists each file, what it adds, and the ignored entries' => sub {
    reset_tree(); mkdir $PD or die; mkdir $SD or die;
    write_file("$PD/app-a.conf", "[profile pa]\n[profile pa2]\n");
    write_file("$SD/app-a.conf", "a = $dir/s/a.sh profile=pa\na2 = $dir/s/b.sh\n");
    write_file("$SD/app-b.conf", "# nothing yet\n");
    write_file("$SD/app-a.conf.dpkg-old", "x = $dir/s/c.sh\n");
    my $f = Exec::Agent::Doctor::checks(config => $CONF, allowlist => $SCR, listening => sub { 1 });
    my @what = map { "$_->{check}: $_->{what}" } grep { $_->{check} =~ /^(?:scripts|profiles)\.d-/ } @$f;
    like join("\n", @what), qr/profiles\.d-file: \Q$PD\E\/app-a\.conf adds 2 profile\(s\): pa, pa2/, 'a profile file and its profiles';
    like join("\n", @what), qr/scripts\.d-file: \Q$SD\E\/app-a\.conf adds 2 script\(s\): a, a2/, 'a script file and its scripts';
    like join("\n", @what), qr/scripts\.d-file: \Q$SD\E\/app-b\.conf adds no script/, 'a file with no entries';
    like join("\n", @what), qr/scripts\.d-ignored: \Q$SD\E\/app-a\.conf\.dpkg-old is ignored/, 'the ignored entry';

    # A duplicate is a problem, with both files.
    write_file("$SD/app-b.conf", "a = $dir/s/c.sh\n");
    $f = Exec::Agent::Doctor::checks(config => $CONF, allowlist => $SCR, listening => sub { 1 });
    my ($p) = grep { $_->{check} eq 'scripts-d' } @$f;
    ok $p && $p->{severity} eq 'problem', 'a duplicate script name is a problem' or diag explain $f;
    like $p->{what}, qr/Script 'a' is defined twice: in '\Q$SD\E\/app-a\.conf' line 1 and in '\Q$SD\E\/app-b\.conf' line 1/,
        'naming both files';
    # A duplicate profile makes agent.conf not load.
    drop("$SD/app-b.conf");
    write_file("$PD/app-b.conf", "[profile pa]\n");
    $f = Exec::Agent::Doctor::checks(config => $CONF, allowlist => $SCR, listening => sub { 1 });
    ($p) = grep { $_->{check} eq 'agent-conf' } @$f;
    like $p->{what} // '', qr/Profile 'pa' is defined twice/, 'a duplicate profile name is reported';
};

# ---- the real agent: start, refuse, auto-reload, /audit ------------------------

require AgentRig;
SKIP: {
    skip 'openssl not available', 3 unless AgentRig::available();
    require ChildGuard;
    umask 022;

    subtest 'serve refuses to start on a duplicate, exit 78, both files named' => sub {
        my $rig = AgentRig->new;
        my $d = $rig->{dir};
        mkdir "$d/scripts.d" or die;
        write_file($rig->{allow}, "dup = /bin/true\n");
        write_file("$d/scripts.d/app.conf", "dup = /bin/false\n");
        my $out = `$^X -I$Bin/../lib -I$Bin/lib -MNoSyslog $Bin/../bin/ctrl-exec-agent --config $rig->{conf} --allowlist $rig->{allow} serve 2>&1`;
        is $? >> 8, 78, 'exits EX_CONFIG (78)';
        like $out, qr/configuration error/i, 'framed as a configuration error';
        like $out, qr/Script 'dup' is defined twice: in '\Q$rig->{allow}\E' line 1 and in '\Q$d\E\/scripts\.d\/app\.conf' line 1/,
            'both files named';

        drop("$d/scripts.d/app.conf");
        mkdir "$d/profiles.d" or die;
        write_file("$d/profiles.d/app.conf", "[profile default]\n");
        $out = `$^X -I$Bin/../lib -I$Bin/lib -MNoSyslog $Bin/../bin/ctrl-exec-agent --config $rig->{conf} --allowlist $rig->{allow} serve 2>&1`;
        is $? >> 8, 78, 'a duplicate profile: exit 78';
        like $out, qr/Profile 'default' is defined twice: in '\Q$rig->{conf}\E' line \d+ and in '\Q$d\E\/profiles\.d\/app\.conf' line 1/,
            'both files named';
    };

    my $rig = AgentRig->new;
    my $d   = $rig->{dir};
    @Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
    mkdir "$d/s" or die;
    write_file("$d/s/$_.sh", "#!/bin/sh\necho $_\n", 0755) for qw(m x y);
    write_file($rig->{allow}, "m = $d/s/m.sh\n");
    mkdir "$d/scripts.d" or die; mkdir "$d/profiles.d" or die;
    ok $rig->start, 'the agent starts with empty directories' or BAIL_OUT($rig->log_text);
    my $JSON = JSON::PP->new;
    my $names = sub {
        my ($st, $body) = $rig->call(GET => '/capabilities');
        my $data = eval { $JSON->decode($body // '') } // {};
        return join ',', sort map { ref $_ ? $_->{name} : $_ } @{ $data->{scripts} // [] };
    };
    is $names->(), 'm', 'one script';

    subtest 'a file added to scripts.d is picked up at the next connection, no SIGHUP' => sub {
        my $from = $rig->log_len;
        write_file("$d/scripts.d/app.conf", "x = $d/s/x.sh\n");
        is $names->(), 'm,x', 'the script is listed';
        ok $rig->wait_log(qr/ACTION=allowlist-reload REASON=changed/, 5, $from), 'a reload was logged';
        write_file("$d/scripts.d/app.conf", "y = $d/s/y.sh\n");
        is $names->(), 'm,y', 'a changed file: replaced';
        drop("$d/scripts.d/app.conf");
        is $names->(), 'm', 'a removed file: gone';
    };

    subtest 'a duplicate on reload: refused, the running configuration kept, logged' => sub {
        write_file("$d/scripts.d/app.conf", "x = $d/s/x.sh\n");
        is $names->(), 'm,x', 'x is in';
        my $from = $rig->log_len;
        write_file("$d/scripts.d/zz.conf", "x = $d/s/y.sh\n");
        is $names->(), 'm,x', 'the old allowlist is still served';
        my $log = $rig->wait_log(qr/ACTION=reload-fail/, 5, $from) // '';
        like $log, qr/Script 'x' is defined twice/, 'the reason is logged';
        like $log, qr/app\.conf/, 'naming the files';
        like $log, qr/zz\.conf/, 'both of them';
        drop("$d/scripts.d/zz.conf");
        is $names->(), 'm,x', 'conflict gone: serving';
    };

    subtest 'a profile file added is picked up, and the scripts naming it' => sub {
        write_file("$d/scripts.d/app.conf", "x = $d/s/x.sh profile=late\n");
        my $r = $rig->call(GET => '/capabilities');   # reload; 'late' is not defined yet
        is $names->(), 'm', 'an entry naming an undefined profile is skipped';
        write_file("$d/profiles.d/late.conf", "[profile late]\nrun_as = nobody\n");
        is $names->(), 'm,x', 'the profile file arrives: the entry is in';
    };

    subtest '/audit says which file each script came from' => sub {
        my ($st, $body) = $rig->call(GET => '/audit');
        is $st, 200, '/audit answers' or diag $body;
        my $data = eval { $JSON->decode($body // '') } // {};
        my %by = map { $_->{name} => $_ } @{ $data->{scripts} // [] };
        is $by{m}{defined_in}, $rig->{allow}, 'a scripts.conf entry names scripts.conf';
        is $by{x}{defined_in}, "$d/scripts.d/app.conf", 'a scripts.d entry names its file';
        is $by{x}{source}, 'agent', "'source' is still who decides (unchanged)";
    };

    $rig->stop;
}

done_testing;
