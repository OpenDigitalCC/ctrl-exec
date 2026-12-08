#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempfile tempdir);
use FindBin qw($Bin);
use lib "$Bin/../lib";

use Exec::Agent::Config qw();

# --- load_config ---

sub write_temp {
    my ($content) = @_;
    my ($fh, $path) = tempfile(UNLINK => 1, SUFFIX => '.conf');
    print $fh $content;
    close $fh;
    return $path;
}

subtest 'load_config: valid config' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
END
    my $c = Exec::Agent::Config::load_config($path);
    is $c->{port}, '7443',                          'port parsed';
    is $c->{cert}, '/etc/ctrl-exec-agent/agent.crt', 'cert parsed';
    is $c->{key},  '/etc/ctrl-exec-agent/agent.key', 'key parsed';
    is $c->{ca},   '/etc/ctrl-exec-agent/ca.crt',    'ca parsed';
};

subtest 'load_config: comments and blanks ignored' => sub {
    my $path = write_temp(<<'END');
# This is a comment
port = 7443

cert = /tmp/a.crt
key  = /tmp/a.key
ca   = /tmp/ca.crt
END
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok !$@, 'no error';
    is $c->{port}, '7443', 'port correct';
};

subtest 'load_config: missing required key dies' => sub {
    my $path = write_temp("port = 7443\ncert = /a.crt\nkey = /a.key\n");
    eval { Exec::Agent::Config::load_config($path) };
    like $@, qr/Missing required config key 'ca'/, 'dies on missing ca';
};

subtest 'load_config: non-numeric port dies' => sub {
    my $path = write_temp("port = abc\ncert=/a\nkey=/b\nca=/c\n");
    eval { Exec::Agent::Config::load_config($path) };
    like $@, qr/port must be numeric/, 'dies on bad port';
};

subtest 'load_config: malformed line dies' => sub {
    my $path = write_temp("port = 7443\ncert=/a\nkey=/b\nca=/c\nthis is bad\n");
    eval { Exec::Agent::Config::load_config($path) };
    like $@, qr/Malformed config line/, 'dies on bad line';
};

subtest 'load_config: missing file dies' => sub {
    eval { Exec::Agent::Config::load_config('/nonexistent/path.conf') };
    like $@, qr/Cannot open config/, 'dies on missing file';
};

# --- load_allowlist ---

subtest 'load_allowlist: valid entries' => sub {
    my $path = write_temp(<<'END');
# comment
backup-mysql = /opt/scripts/backup.sh
rotate-logs  = /opt/scripts/rotate.sh
END
    my $al = Exec::Agent::Config::load_allowlist($path);
    # Entries are now { path, profile } records; profile defaults to 'default'.
    is $al->{'backup-mysql'}{path}, '/opt/scripts/backup.sh', 'backup-mysql path';
    is $al->{'rotate-logs'}{path},  '/opt/scripts/rotate.sh', 'rotate-logs path';
    is $al->{'backup-mysql'}{profile}, 'default', 'unannotated -> default profile';
    # validate_script still returns the bare path.
    is Exec::Agent::Config::validate_script('backup-mysql', $al),
       '/opt/scripts/backup.sh', 'validate_script returns the path';
};

subtest 'load_allowlist: relative path skipped with warning' => sub {
    my $path = write_temp("bad-script = relative/path.sh\ngood = /abs/path.sh\n");
    my $warn = '';
    local $SIG{__WARN__} = sub { $warn .= $_[0] };
    my $al = Exec::Agent::Config::load_allowlist($path);
    ok !exists $al->{'bad-script'}, 'relative path not in allowlist';
    ok  exists $al->{'good'},       'absolute path accepted';
    like $warn, qr/must be absolute/, 'warning issued';
};

subtest 'load_allowlist: malformed line skipped with warning' => sub {
    my $path = write_temp("good = /abs/path.sh\nthis line is junk!!\n");
    my $warn = '';
    local $SIG{__WARN__} = sub { $warn .= $_[0] };
    my $al = Exec::Agent::Config::load_allowlist($path);
    is scalar keys %$al, 1, 'only valid entry kept';
    like $warn, qr/malformed/, 'warning issued';
};

subtest 'load_allowlist: empty file returns empty hashref' => sub {
    my $path = write_temp("# only comments\n\n");
    my $al = Exec::Agent::Config::load_allowlist($path);
    is ref $al, 'HASH',       'returns hashref';
    is scalar keys %$al, 0,   'empty';
};

# --- validate_script ---

subtest 'validate_script: permitted script returns path' => sub {
    my $al = { 'check-disk' => '/opt/check-disk.sh' };
    my $path = Exec::Agent::Config::validate_script('check-disk', $al);
    is $path, '/opt/check-disk.sh', 'correct path returned';
};

subtest 'validate_script: unknown script returns undef' => sub {
    my $al = { 'check-disk' => '/opt/check-disk.sh' };
    my $r = Exec::Agent::Config::validate_script('rm-rf', $al);
    ok !defined $r, 'undef for unknown script';
};

subtest 'validate_script: invalid characters returns undef' => sub {
    my $al = { 'check-disk' => '/opt/check-disk.sh' };
    for my $bad ('', '../etc/passwd', 'foo;bar', 'a b', 'foo/bar') {
        my $r = Exec::Agent::Config::validate_script($bad, $al);
        ok !defined $r, "undef for bad name '$bad'";
    }
};

subtest 'validate_script: undef name returns undef' => sub {
    my $al = { 'check-disk' => '/opt/check-disk.sh' };
    my $r = Exec::Agent::Config::validate_script(undef, $al);
    ok !defined $r, 'undef for undef name';
};

# --- [tags] section ---

subtest 'load_config: [tags] section parsed into tags hashref' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

[tags]
env  = prod
role = db
site = london
END
    my $c = Exec::Agent::Config::load_config($path);
    is ref($c->{tags}), 'HASH',   'tags is a hashref';
    is $c->{tags}{env},  'prod',   'env tag parsed';
    is $c->{tags}{role}, 'db',     'role tag parsed';
    is $c->{tags}{site}, 'london', 'site tag parsed';
};

subtest 'load_config: [tags] section is optional' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
END
    my $c = Exec::Agent::Config::load_config($path);
    ok !defined $c->{tags} || ref($c->{tags}) eq 'HASH',
        'tags absent or empty hashref when section not present';
};

subtest 'load_config: tags do not interfere with top-level keys' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

[tags]
env = staging
END
    my $c = Exec::Agent::Config::load_config($path);
    is $c->{port}, '7443',     'port unaffected by tags section';
    is $c->{tags}{env}, 'staging', 'tag parsed correctly';
    ok !exists $c->{env}, 'tag key not promoted to top-level config';
};

subtest 'load_config: an unknown section is a config error (T-161)' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

[unknown]
foo = bar
END
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok !$c, 'refused';
    ok Exec::Agent::Config::is_conf_error($@), 'a ConfError, as every agent.conf refusal in a directory';
    like "$@", qr/\Q'$path' line 6: unknown section [unknown]; agent.conf may hold [tags], [profile NAME]/,
        'names file, line, section and what is allowed';
};

subtest 'load_config: empty [tags] section returns empty hashref' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt

[tags]
END
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok !$@, 'no error for empty tags section';
};

# --- script_dirs ---

subtest 'load_config: script_dirs parsed into arrayref' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
script_dirs = /opt/scripts:/usr/local/lib/ctrl-exec-scripts
END
    my $c = Exec::Agent::Config::load_config($path);
    is ref($c->{script_dirs}), 'ARRAY', 'script_dirs is arrayref';
    is scalar @{ $c->{script_dirs} }, 2, 'two dirs parsed';
    is $c->{script_dirs}[0], '/opt/scripts', 'first dir';
    is $c->{script_dirs}[1], '/usr/local/lib/ctrl-exec-scripts', 'second dir';
};

subtest 'load_config: absent script_dirs leaves key undefined' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
END
    my $c = Exec::Agent::Config::load_config($path);
    ok !exists $c->{script_dirs}, 'script_dirs absent when not configured';
};

subtest 'load_allowlist: rejects path outside script_dirs' => sub {
    my $path = write_temp(<<'END');
backup = /opt/scripts/backup.sh
bad    = /tmp/evil.sh
END
    my $warn = '';
    local $SIG{__WARN__} = sub { $warn .= $_[0] };
    my $al = Exec::Agent::Config::load_allowlist(
        $path, ['/opt/scripts']
    );
    ok  exists $al->{backup}, 'path in approved dir accepted';
    ok !exists $al->{bad},    'path outside approved dir rejected';
    like $warn, qr/not in approved script_dirs/, 'warning issued for rejected path';
};

subtest 'load_allowlist: accepts path in any approved dir' => sub {
    my $path = write_temp(<<'END');
script-a = /opt/scripts/a.sh
script-b = /usr/local/lib/ctrl-exec-scripts/b.sh
END
    my $al = Exec::Agent::Config::load_allowlist(
        $path, ['/opt/scripts', '/usr/local/lib/ctrl-exec-scripts']
    );
    ok exists $al->{'script-a'}, 'path in first approved dir accepted';
    ok exists $al->{'script-b'}, 'path in second approved dir accepted';
};

subtest 'load_allowlist: no script_dirs means no restriction' => sub {
    my $path = write_temp("anywhere = /anywhere/script.sh\n");
    my $al   = Exec::Agent::Config::load_allowlist($path, undef);
    ok exists $al->{anywhere}, 'path accepted when script_dirs not set';
};

subtest 'validate_script: rejects path outside script_dirs at execution time' => sub {
    my $al = { 'safe' => '/opt/scripts/safe.sh', 'unsafe' => '/tmp/evil.sh' };
    my $dirs = ['/opt/scripts'];

    my $warn = '';
    local $SIG{__WARN__} = sub { $warn .= $_[0] };

    my $good = Exec::Agent::Config::validate_script('safe',   $al, $dirs);
    my $bad  = Exec::Agent::Config::validate_script('unsafe', $al, $dirs);

    is   $good, '/opt/scripts/safe.sh', 'approved path returned';
    ok  !defined $bad,                  'unapproved path returns undef';
    like $warn, qr/not in script_dirs/, 'warning issued at execution time';
};

subtest '_path_in_dirs: resolves symlinks and .. for existing paths' => sub {
    my $base     = tempdir(CLEANUP => 1);
    my $approved = "$base/approved";
    my $outside  = "$base/outside";
    mkdir $approved or die $!;
    mkdir $outside  or die $!;

    open my $fh, '>', "$approved/ok.sh" or die $!;
    print $fh "#!/bin/sh\n"; close $fh;
    ok Exec::Agent::Config::_path_in_dirs("$approved/ok.sh", [$approved]),
        'real script under approved dir is accepted';

    open $fh, '>', "$outside/evil.sh" or die $!;
    print $fh "#!/bin/sh\n"; close $fh;

  SKIP: {
        symlink("$outside/evil.sh", "$approved/link.sh")
            or skip 'symlinks not supported here', 1;
        ok !Exec::Agent::Config::_path_in_dirs("$approved/link.sh", [$approved]),
            'symlink escaping the approved dir is rejected (resolved by abs_path)';
    }

    ok !Exec::Agent::Config::_path_in_dirs("$approved/../outside/evil.sh", [$approved]),
        '.. escaping the approved dir is rejected';
};

subtest 'validate_script: no script_dirs means no restriction at execution time' => sub {
    my $al = { 'any' => '/anywhere/script.sh' };
    my $r  = Exec::Agent::Config::validate_script('any', $al, undef);
    is $r, '/anywhere/script.sh', 'path returned when no script_dirs';
};

# --- auth_hook ---

subtest 'load_config: auth_hook accepted when executable' => sub {
    my ($fh, $hook_path) = tempfile(UNLINK => 1, SUFFIX => '.sh');
    print $fh "#!/bin/bash\nexit 0\n";
    close $fh;
    chmod 0755, $hook_path;

    my $path = write_temp(<<"END");
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
auth_hook = $hook_path
END
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok !$@,                              'no error for executable hook';
    is $c->{auth_hook}, $hook_path,      'auth_hook path stored';
};

subtest 'load_config: auth_hook absent leaves key undefined' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
END
    my $c = Exec::Agent::Config::load_config($path);
    ok !exists $c->{auth_hook}, 'auth_hook absent when not configured';
};

subtest 'load_config: non-executable auth_hook dies' => sub {
    my ($fh, $hook_path) = tempfile(UNLINK => 1, SUFFIX => '.sh');
    print $fh "#!/bin/bash\nexit 0\n";
    close $fh;
    chmod 0644, $hook_path;   # not executable

    my $path = write_temp(<<"END");
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
auth_hook = $hook_path
END
    eval { Exec::Agent::Config::load_config($path) };
    like $@, qr/not executable/, 'dies for non-executable hook';
};

subtest 'load_config: missing auth_hook path dies' => sub {
    my $path = write_temp(<<'END');
port = 7443
cert = /etc/ctrl-exec-agent/agent.crt
key  = /etc/ctrl-exec-agent/agent.key
ca   = /etc/ctrl-exec-agent/ca.crt
auth_hook = /nonexistent/hook.sh
END
    eval { Exec::Agent::Config::load_config($path) };
    like $@, qr/not executable/, 'dies for missing hook file';
};

# ---- T-161: nothing in agent.conf is dropped without a word ----------------

my $REQ = "port = 7443\ncert = /x\nkey = /y\nca = /z\n";

sub refused {
    my ($body) = @_;
    my $path = write_temp($body);
    my $c = eval { Exec::Agent::Config::load_config($path) };
    return ($path, $c, $@);
}

subtest 'T-161: a top-level key after a [profile] header is refused, naming where it goes' => sub {
    for my $key (qw(tls_require_pq bind script_dirs allowed_ips rate_limit_volume auth_hook port)) {
        my ($path, $c, $err) = refused($REQ . "\n[profile main]\nrun_as = nobody\n$key = yes\n");
        ok !$c, "$key: refused";
        ok Exec::Agent::Config::is_conf_error($err), "$key: a ConfError (exit 78 at start)";
        is "$err", "'$path' line 8: '$key' is a top-level setting, not a [profile main] key:"
            . " move it above the first [section]\n", "$key: file, line, key, section and the fix";
    }
};

subtest 'T-161: an unknown key in a [profile] is refused, naming the allowed keys' => sub {
    my ($path, $c, $err) = refused($REQ . "[profile web]\nfuture_key = 1\nrun_as = nobody\n");
    ok !$c, 'refused';
    ok Exec::Agent::Config::is_conf_error($err), 'a ConfError';
    is "$err", "'$path' line 6: 'future_key' is not a [profile web] key"
        . " (allowed: caps, no_new_privileges, run_as, writable)\n", 'file, line, key, section, allowed keys';
    # tls_min_version is not read by the agent: an unlisted name is "not a profile key", not "top-level".
    ($path, $c, $err) = refused($REQ . "[profile web]\ntls_min_version = 1.3\n");
    like "$err", qr/'tls_min_version' is not a \[profile web\] key \(allowed:/, 'a name the agent never reads';
    # The key name is read as the parser reads it: a hyphen, a different case.
    ($path, $c, $err) = refused($REQ . "[profile web]\nRun_As = nobody\n");
    like "$err", qr/line 6: 'Run_As' is not a \[profile web\] key/, 'keys are case-sensitive, as before';
};

subtest 'T-161: an unknown section is refused, whatever it holds' => sub {
    for my $hdr ('[unknown]', '[ Other ]', '[tag]', '[globals]') {
        my ($path, $c, $err) = refused($REQ . "[profile p]\nrun_as = nobody\n$hdr\n");
        ok !$c, "$hdr: refused";
        ok Exec::Agent::Config::is_conf_error($err), "$hdr: a ConfError";
        my ($name) = $hdr =~ /(\w+)/;
        is "$err", "'$path' line 7: unknown section [" . lc($name) . "]; agent.conf may hold [tags], [profile NAME]"
            . " (a top-level setting goes above the first [section])\n", "$hdr: file, line, section, what is allowed";
    }
};

subtest 'T-162: a [tags] name that is a top-level setting is refused, in any case' => sub {
    for my $key (qw(port allowed_ips tls_require_pq script_dirs auth_hook bind rate_limit_probe), 'Port', 'TLS_REQUIRE_PQ', 'Allowed_IPs') {
        my ($path, $c, $err) = refused($REQ . "[tags]\nenv = prod\n$key = x\n");
        ok !$c, "$key: refused";
        ok Exec::Agent::Config::is_conf_error($err), "$key: a ConfError (exit 78 at start)";
        is "$err", "'$path' line 7: '$key' is a top-level setting, not a [tags] name:"
            . " move it above the first [section]\n", "$key: file, line, key and the fix";
    }
    # Back in [tags] after a profile, and in a second [tags] section.
    my ($path, $c, $err) = refused($REQ . "[profile p]\nrun_as = nobody\n[tags]\nbind = 1.2.3.4\n");
    like "$err", qr/line 8: 'bind' is a top-level setting, not a \[tags\] name/, 'a [tags] after a profile';
    ($path, $c, $err) = refused($REQ . "[tags]\na = b\n[TAGS]\nca = c\n");
    like "$err", qr/line 8: 'ca' is a top-level setting, not a \[tags\] name/, 'a second, upper-case [TAGS]';
};

subtest 'T-162: tags that are not settings load as before' => sub {
    my $path = write_temp($REQ . "[tags]\nenv = prod\nportal = 1\nmy_bind = x\nrun_as = a\ncaps = b\nRole = web\n");
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok $c, 'loads' or diag $@;
    is_deeply $c->{tags}, { env => 'prod', portal => 1, my_bind => 'x', run_as => 'a', caps => 'b', Role => 'web' },
        'every tag kept';
};

subtest 'T-161: valid files still load' => sub {
    my $path = write_temp($REQ . "tls_require_pq = yes\ncolour = blue\n[tags]\nenv = prod\nsite = 1\n"
        . "[TAGS]\nrole = web\n[profile default]\nrun_as = nobody\ncaps = CAP_KILL\nwritable = /var/x\nno_new_privileges = no\n"
        . "[profile  second]\nrun_as = root\n");
    my $c = eval { Exec::Agent::Config::load_config($path) };
    ok $c, 'loads' or diag $@;
    is $c->{tls_require_pq}, 'yes', 'top-level key above the sections read';
    is_deeply $c->{tags}, { env => 'prod', site => 1, role => 'web' }, 'any name that is not a top-level setting is a tag';
    is $c->{profiles}{default}{run_as}, 'nobody', 'profile read';
    is_deeply $c->{profiles}{default}{caps}, ['CAP_KILL'], 'caps read';
    ok exists $c->{profiles}{second}, 'second profile read';
    # The refusals above do not touch an unrecognised top-level key (forward compatibility).
    is $c->{colour}, 'blue', 'an unknown top-level key is kept, as before';
};

subtest 'T-161: profiles.d beside a valid agent.conf still loads' => sub {
    my $d = File::Temp::tempdir(CLEANUP => 1);
    local @Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
    local $Exec::Agent::Config::TRUSTED_TOP    = $d;
    chmod 0755, $d;
    mkdir "$d/profiles.d"; chmod 0755, "$d/profiles.d";
    open my $a, '>', "$d/agent.conf" or die; print $a $REQ . "[tags]\nenv = x\n[profile main]\nrun_as = nobody\n"; close $a;
    open my $p, '>', "$d/profiles.d/extra.conf" or die; print $p "[profile extra]\nrun_as = nobody\ncaps = CAP_KILL\n"; close $p;
    chmod 0644, "$d/agent.conf", "$d/profiles.d/extra.conf";
    my $c = eval { Exec::Agent::Config::load_config("$d/agent.conf") };
    ok $c, 'loads' or diag $@;
    ok exists $c->{profiles}{main} && exists $c->{profiles}{extra}, 'both profiles present';
};

subtest 'T-161: AGENT_CONF_KEYS never lists a profile key, and every profile key is a PROFILE_KEYS key' => sub {
    my @both = grep { Exec::Agent::Config::PROFILE_KEYS->{$_} } keys %{ Exec::Agent::Config::AGENT_CONF_KEYS() };
    is_deeply \@both, [], 'no overlap';
    is join(',', sort keys %{ Exec::Agent::Config::PROFILE_KEYS() }), 'caps,no_new_privileges,run_as,writable', 'the four profile keys';
};


done_testing;
