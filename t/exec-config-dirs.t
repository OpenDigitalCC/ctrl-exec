#!/usr/bin/perl
# t/exec-config-dirs.t  (T-137)
#
# The C executor reads profiles.d and scripts.d as the Perl front end does
# (Exec::Agent::Config), or it would apply a different decision than the front
# end authorised: the same scripts and profiles found, the same name rules, the
# same errors. Where the front end refuses the configuration (a name defined
# twice), the executor fails closed: a script defined twice is not allowlisted,
# a profile defined twice is a config error (exit 2).
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::Agent::Config qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;

my $TMP = tempdir(CLEANUP => 1);
my $BIN = "$TMP/ctrl-exec-executor";
system($cc, '-O2', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

umask 022;
@Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
$Exec::Agent::Config::TRUSTED_TOP    = $TMP;
$ENV{CE_TEST_TRUSTED_UID} = $>;
$ENV{CE_TEST_TRUSTED_TOP} = $TMP;

my $REQUIRED = "port = 7443\ncert = /x\nkey = /y\nca = /z\n";
my $n = 0;

sub wf { my ($p, $body) = @_; open my $f, '>', $p or die "$p: $!"; print $f $body; close $f }

# A fresh tree: agent.conf, scripts.conf and whatever directory files are given
# ({ 'profiles.d/a.conf' => body, ... }).
sub tree {
    my ($agent, $scripts, $files) = @_;
    my $d = "$TMP/t" . ++$n;
    mkdir $d or die;
    wf("$d/agent.conf", $REQUIRED . $agent);
    wf("$d/scripts.conf", $scripts);
    for my $f (sort keys %{ $files // {} }) {
        my ($sub) = $f =~ m{^([^/]+)/};
        mkdir "$d/$sub" unless -d "$d/$sub";
        wf("$d/$f", $files->{$f});
    }
    return $d;
}

sub c_resolve {
    my ($d, $name) = @_;
    my $out = `\Q$BIN\E resolve \Q$d/agent.conf\E \Q$d/scripts.conf\E \Q$name\E 2>/dev/null`;
    return 'CONFIG-ERROR' if ($? >> 8) == 2;
    chomp $out;
    return $out;
}

sub c_error {
    my ($d, $name) = @_;
    return scalar `\Q$BIN\E resolve \Q$d/agent.conf\E \Q$d/scripts.conf\E \Q$name\E 2>&1 >/dev/null`;
}

# The Perl decision in the same canonical form (as t/exec-conformance.t).
sub perl_resolve {
    my ($d, $name) = @_;
    local $SIG{__WARN__} = sub {};
    no warnings 'redefine';
    local *Exec::Agent::Config::script_owner_problem = sub { undef };
    local *Exec::Log::log_action = sub { 1 };
    my $config = eval { Exec::Agent::Config::load_config("$d/agent.conf") };
    return 'CONFIG-ERROR' if $@;
    my ($al) = eval { Exec::Agent::Config::load_scripts("$d/scripts.conf", $config) };
    return 'CONFIG-ERROR' unless $al;     # the front end refuses the load
    return 'DENY not-allowlisted' unless exists $al->{$name};
    my $prof = Exec::Agent::Config::script_profile($name, $al);
    my $p = $config->{profiles}{$prof};
    return "OK path=$al->{$name}{path}|profile=$prof|run_as=" . ($p->{run_as} // '')
         . "|nnp=" . ($p->{no_new_privileges} // 1)
         . "|caps=" . join(',', @{ $p->{caps} // [] })
         . "|writable=" . join(':', @{ $p->{writable} // [] })
         . "|input=$al->{$name}{input}|output=$al->{$name}{output}|ownership=$config->{script_ownership}"
         . "|dispatchers=*|script_path=" . Exec::Agent::Config::script_path($config)
         . "|input_source=" . Exec::Agent::Config::script_input_source($name, $al)
         . "|output_source=" . Exec::Agent::Config::script_output_source($name, $al)
         . "|sidecar=" . join('; ', @{ Exec::Agent::Config::script_sidecar_warnings($name, $al) });
}

subtest 'files in both directories: the same decision as the front end' => sub {
    my $d = tree("[profile default]\n",
        "main = /opt/m.sh\n",
        {
            'profiles.d/app-a.conf' => "[profile pa]\nrun_as = nobody\ncaps = CAP_KILL\nwritable = /srv/a\n",
            'profiles.d/app-b.conf' => "[profile pb]\nrun_as = www-data\nno_new_privileges = no\n",
            'scripts.d/app-a.conf'  => "a = /opt/a.sh profile=pa\nacross = /opt/x.sh profile=pb\n",
            'scripts.d/app-b.conf'  => "b = /opt/b.sh input=fields\n",
        });
    for my $name (qw(main a across b nothere)) {
        my $c = c_resolve($d, $name);
        is $c, perl_resolve($d, $name), "$name: the two parsers agree";
    }
    like c_resolve($d, 'a'),      qr/\AOK path=\/opt\/a\.sh\|profile=pa\|run_as=nobody\|nnp=1\|caps=CAP_KILL\|writable=\/srv\/a\|/, 'a: its own profile';
    like c_resolve($d, 'across'), qr/\|profile=pb\|run_as=www-data\|nnp=0\|/, 'a profile from another file';
    like c_resolve($d, 'b'),      qr/\|input=fields\|/, 'the second file';
};

subtest 'names that do not match NAME.conf are not read' => sub {
    my $d = tree("[profile default]\n", "main = /opt/m.sh\n", {
        'scripts.d/ok.conf'            => "ok = /opt/ok.sh\n",
        'scripts.d/ok.conf.bak'        => "bak = /opt/bak.sh\n",
        'scripts.d/.hidden.conf'       => "hid = /opt/hid.sh\n",
        'scripts.d/ok.conf.dpkg-old'   => "dpkg = /opt/dpkg.sh\n",
        'profiles.d/p.conf'            => "[profile p]\n",
        'profiles.d/p.conf.apk-new'    => "port = 1\n",       # an error if it were read
    });
    like c_resolve($d, 'ok'), qr/\AOK /, 'a NAME.conf file is read';
    for my $n (qw(bak hid dpkg)) { is c_resolve($d, $n), 'DENY not-allowlisted', "$n: ignored" }
    isnt c_resolve($d, 'main'), 'CONFIG-ERROR', 'an ignored profiles.d entry is not parsed';
};

subtest 'a script defined twice: refused (not allowlisted), as the front end refuses the load' => sub {
    my $d = tree("[profile default]\n", "main = /opt/m.sh\n", {
        'scripts.d/one.conf' => "dup = /opt/1.sh\nmain = /opt/other.sh\nsolo = /opt/solo.sh\n",
        'scripts.d/two.conf' => "dup = /opt/2.sh\n",
    });
    is c_resolve($d, 'dup'),  'DENY not-allowlisted', 'two directory files';
    is c_resolve($d, 'main'), 'DENY not-allowlisted', 'the main file and a directory file';
    like c_resolve($d, 'solo'), qr/\AOK /, 'a name defined once is unaffected';
    is perl_resolve($d, 'dup'), 'CONFIG-ERROR', 'the front end refuses the whole configuration';
};

subtest 'a profile defined twice is a config error; a bad profiles.d file too' => sub {
    my $d = tree("[profile default]\n", "main = /opt/m.sh\n", {
        'profiles.d/a.conf' => "[profile default]\nrun_as = nobody\n",
    });
    is c_resolve($d, 'main'), 'CONFIG-ERROR', 'agent.conf and a directory file';
    like c_error($d, 'main'), qr/Profile 'default' is defined twice/, 'says so';
    is perl_resolve($d, 'main'), 'CONFIG-ERROR', 'the front end agrees';

    $d = tree("[profile default]\n", "main = /opt/m.sh\n", {
        'profiles.d/a.conf' => "[profile p]\n",
        'profiles.d/b.conf' => "[profile p]\n",
    });
    is c_resolve($d, 'main'), 'CONFIG-ERROR', 'two directory files';

    $d = tree("[profile default]\n", "main = /opt/m.sh\n", {
        'profiles.d/a.conf' => "[profile p]\ncaps = CAP_KILL\n[profile p]\nrun_as = nobody\n",
    });
    like c_resolve($d, 'main'), qr/\AOK /, 'repeated in one file: merged';

    for my $body ("port = 9\n", "[tags]\nx = y\n", "[profile p]\nscript_ownership = strict\n",
                  "[profile p]\ncaps = NOTCAP\n", "[profile]\n") {
        $d = tree("[profile default]\n", "main = /opt/m.sh\n", { 'profiles.d/x.conf' => $body });
        is c_resolve($d, 'main'), 'CONFIG-ERROR', 'profiles.d refuses: ' . ($body =~ s/\n/ /gr);
        is perl_resolve($d, 'main'), 'CONFIG-ERROR', '... and so does the front end';
    }
};

subtest 'script_ownership = strict: a directory file that breaks the rule is not read' => sub {
    my $d = tree("script_ownership = strict\n[profile default]\n", "main = /opt/m.sh\n", {
        'profiles.d/p.conf' => "[profile p]\n",
        'scripts.d/s.conf'  => "s = /opt/s.sh\n",
    });
    like c_resolve($d, 's'), qr/\AOK /, 'rule passes (owner trusted by the test seam): read';
    chmod 0666, "$d/scripts.d/s.conf";
    is c_resolve($d, 's'), 'DENY not-allowlisted', 'a world-writable scripts.d file: not read';
    chmod 0644, "$d/scripts.d/s.conf";
    chmod 0666, "$d/profiles.d/p.conf";
    is c_resolve($d, 'main'), 'CONFIG-ERROR', 'a world-writable profiles.d file: config error';
    like c_error($d, 'main'), qr/is world-writable \(script_ownership = strict\)/, 'with the reason';
    chmod 0644, "$d/profiles.d/p.conf";
    chmod 0775, "$d/scripts.d";
    is c_resolve($d, 's'), 'DENY not-allowlisted', 'a group-writable scripts.d: not read';
    chmod 0755, "$d/scripts.d";

    # Under warn the same files are read.
    wf("$d/agent.conf", $REQUIRED . "[profile default]\n");
    chmod 0666, "$d/scripts.d/s.conf", "$d/profiles.d/p.conf";
    like c_resolve($d, 's'), qr/\AOK /, 'warn: read as they are';
};

done_testing;
