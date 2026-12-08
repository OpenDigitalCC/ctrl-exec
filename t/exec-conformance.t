#!/usr/bin/perl
# Shared conformance test: the C executor (ctrl-exec-executor) and the Perl front-end
# (Exec::Agent::Config) must derive the IDENTICAL security decision for the same
# agent.conf/scripts.conf - same allow/deny, same resolved profile fields. If
# they ever diverge, the executor would apply a different privilege than the
# front-end authorised. Both parsers are exercised here against the same fixtures.
#
# Not compared, by design: front-end-only validation the executor has no use for
# (required keys port/cert/key/ca, numeric port, allowed_ips, rate_limit_*,
# auth_hook). The corpus below is the parity gate: a change to either parser that
# alters any listed case makes this test fail.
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
system($cc, '-O2', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

my $REQUIRED = "port = 7443\ncert = /x\nkey = /y\nca = /z\n";
my $n = 0;
sub wf { my ($body) = @_; my $p = "$TMP/f." . (++$n);
    open my $f, '>', $p or die $!; print $f $body; close $f; return $p }

# The C decision: stdout line, or CONFIG-ERROR on exit 2.
sub c_resolve {
    my ($a, $s, $name) = @_;
    my $out = `\Q$BIN\E resolve \Q$a\E \Q$s\E \Q$name\E 2>/dev/null`;
    return 'CONFIG-ERROR' if ($? >> 8) == 2;
    chomp $out;
    return $out;
}

# The Perl decision, formatted into the same canonical line as the C resolve.
sub perl_resolve {
    my ($a, $s, $name) = @_;
    local $SIG{__WARN__} = sub {};
    # resolve compares the path/profile decision only; the ownership rule (T-045)
    # is outside it (fixture paths such as /var/tmp/a.sh would fail it) and has
    # its own parity test, t/exec-ownership-parity.t.
    no warnings 'redefine';
    local *Exec::Agent::Config::script_owner_problem = sub { undef };
    my $config = eval { Exec::Agent::Config::load_config($a) };
    return 'CONFIG-ERROR' if $@;
    # No script_dirs here so out-of-dir entries are still present; validate_script
    # applies the dir check below, mirroring the C (find then dir-check).
    my $al = Exec::Agent::Config::load_allowlist($s);
    return "DENY not-allowlisted" unless exists $al->{$name};
    my $path = Exec::Agent::Config::validate_script($name, $al, $config->{script_dirs});
    return "DENY not-in-script-dirs" unless defined $path;
    my $prof = Exec::Agent::Config::script_profile($name, $al);
    # Every profile - including 'default' - must be defined; no built-in fallback.
    return "DENY undefined-profile" unless exists $config->{profiles}{$prof};
    my $p = $config->{profiles}{$prof};
    my $runas = $p->{run_as} // '';
    my $nnp   = $p->{no_new_privileges} // 1;
    my $caps  = join(',', @{ $p->{caps}     // [] });
    my $writ  = join(':', @{ $p->{writable} // [] });
    my $input = Exec::Agent::Config::script_input_mode($name, $al);
    my $output = Exec::Agent::Config::script_output_mode($name, $al);
    # script_ownership (T-054) is part of the line: the two parsers must read
    # the same mode, or the front end would report a script the executor
    # refuses (or the reverse).
    my $own = $config->{script_ownership};
    # dispatchers= (T-063): the executor holds the agent to the same limit; '*'
    # is no limit.
    my $d    = Exec::Agent::Config::script_dispatchers($name, $al);
    my $disp = $d ? join(',', @$d) : '*';
    # script_path (T-074): the PATH the action gets. The two parsers must reach
    # the same PATH, the default included, for every value valid or not.
    my $sp = Exec::Agent::Config::script_path($config);
    # input_source, output_source and sidecar (T-056): where the two modes came from
    # and why a sidecar was ignored; t/sidecar-parity.t covers the cases.
    my $isrc = Exec::Agent::Config::script_input_source($name, $al);
    my $osrc = Exec::Agent::Config::script_output_source($name, $al);
    my $sidecar = join '; ', @{ Exec::Agent::Config::script_sidecar_warnings($name, $al) };
    return "OK path=$path|profile=$prof|run_as=$runas|nnp=$nnp|caps=$caps|writable=$writ|input=$input|output=$output|ownership=$own|dispatchers=$disp|script_path=$sp|input_source=$isrc|output_source=$osrc|sidecar=$sidecar";
}

# --- fixtures: each names the scripts to resolve against one config pair -------

my @fixtures = (
    {
        label   => 'default + defined profile + order-independent profile=',
        agent   => $REQUIRED . "script_dirs = /opt/s\n"
                 . "[profile cert-deploy]\nrun_as = root\ncaps = CAP_CHOWN, CAP_KILL\n"
                 . "writable = /etc/ssl:/srv/certificates\n",
        scripts => "status      = /opt/s/status.sh\n"
                 . "deploy-cert = /opt/s/deploy.sh profile=cert-deploy\n"
                 . "before      = profile=cert-deploy /opt/s/b.sh\n"
                 . "outside     = /elsewhere/x.sh\n"
                 . "ghost       = /opt/s/g.sh profile=nope\n"
                 . "relative    = opt/s/rel.sh\n",
        names   => [qw(status deploy-cert before outside ghost relative missing)],
    },
    {
        label   => 'no script_dirs => no dir restriction',
        agent   => $REQUIRED . "[profile p]\nrun_as = www-data\n",
        scripts => "anywhere = /var/tmp/a.sh profile=p\n",
        names   => [qw(anywhere)],
    },
    {
        label   => 'explicit [profile default] override + nnp off',
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\nno_new_privileges = no\n",
        scripts => "x = /opt/x.sh\n",
        names   => [qw(x)],
    },
    {
        label   => 'two paths on a line => skipped (not-allowlisted)',
        agent   => $REQUIRED,
        scripts => "bad = /opt/a.sh /opt/b.sh\ngood = /opt/g.sh\n",
        names   => [qw(bad good)],
    },
    {
        label   => 'config error: invalid capability (both must reject)',
        agent   => $REQUIRED . "[profile x]\ncaps = NOTCAP\n",
        scripts => "s = /opt/s.sh profile=x\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: out-of-range numeric run_as (both must reject)',
        agent   => $REQUIRED . "[profile big]\nrun_as = 99999999999999999999\n",
        scripts => "s = /opt/s.sh profile=big\n",
        names   => [qw(s)],
    },
    {
        label   => 'whole-line comments + mixed comma/space cap separators agree',
        agent   => $REQUIRED . "script_dirs = /opt/s\n"
                 . "# a comment line in agent.conf\n"
                 . "[profile mixed]\n"
                 . "run_as = www-data\n"
                 . "caps = CAP_CHOWN,CAP_KILL CAP_SETUID\n"
                 . "no_new_privileges = yes\n",
        scripts => "# a comment line in scripts.conf\n"
                 . "s = /opt/s/s.sh profile=mixed\n",
        names   => [qw(s)],
    },
);

# --- T-031 corpus: every edge the two parsers must agree on -------------------
# Grouped by the surface they exercise. Each fixture compares the C `resolve`
# line with the Perl one for every listed script name.
my $LONG = '/opt/' . ('d' x 5000) . '/x.sh';

push @fixtures, (
    # -- scripts.conf: comments, blanks, whitespace -----------------------------
    {
        label   => 'scripts: inline # after a path makes extra tokens => skipped',
        expect  => { a => 'DENY not-allowlisted', c => 'OK', d => 'DENY not-allowlisted' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "a = /opt/a.sh # note\nb = /opt/b.sh profile=default # note\n"
                 . "c = /opt/c.sh#note\nd = /opt/d.sh #\n",
        names   => [qw(a b c d)],
    },
    {
        label   => 'scripts: blank lines, indented comment, tabs, no space round =',
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "\n   \n\t# indented comment\n  t1\t=\t/opt/t1.sh\t\n"
                 . "t2=/opt/t2.sh\n   t3   =   /opt/t3.sh   profile=default   \n",
        names   => [qw(t1 t2 t3)],
    },
    {
        label   => 'scripts: CRLF line endings',
        expect  => { w => 'OK path=/opt/w.sh', v => 'OK path=/opt/v.sh|profile=default' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "w = /opt/w.sh\r\nv = /opt/v.sh profile=default\r\n",
        names   => [qw(w v)],
    },
    {
        label   => 'scripts: no path, empty value, no = , annotation-only',
        agent   => $REQUIRED,
        scripts => "nopath = profile=default\nempty =\nnoeq /opt/n.sh\n"
                 . "ok = /opt/ok.sh\n",
        names   => [qw(nopath empty noeq ok)],
    },
    # -- scripts.conf: path rules ----------------------------------------------
    {
        label   => 'scripts: relative paths skipped (bare, ./, ../, after annotation)',
        agent   => $REQUIRED,
        scripts => "r1 = rel.sh\nr2 = ./rel.sh\nr3 = ../rel.sh\n"
                 . "r4 = profile=default rel.sh\nr5 = ~/x.sh\n",
        names   => [qw(r1 r2 r3 r4 r5)],
    },
    {
        label   => 'scripts: two paths skipped wherever the annotation sits',
        agent   => $REQUIRED,
        scripts => "p1 = /a.sh /b.sh profile=default\np2 = profile=default /a.sh /b.sh\n"
                 . "p3 = /a.sh profile=default /b.sh\np4 = /a.sh rel.sh\np5 = rel.sh /a.sh\n",
        names   => [qw(p1 p2 p3 p4 p5)],
    },
    {
        label   => 'scripts: profile= placement, repeats, empty, odd annotations',
        expect  => { l => 'OK path=/opt/l.sh|profile=a', r => 'OK path=/opt/r.sh|profile=a', rep => 'OK path=/opt/rep.sh|profile=b', emp => 'DENY undefined-profile', unk => 'OK path=/opt/unk.sh|profile=a', upper => 'DENY not-allowlisted' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n[profile b]\nrun_as = root\n",
        scripts => "l = profile=a /opt/l.sh\nr = /opt/r.sh profile=a\n"
                 . "rep = /opt/rep.sh profile=a profile=b\nrep2 = profile=b /opt/rep2.sh profile=a\n"
                 . "emp = /opt/emp.sh profile=\nunk = /opt/unk.sh timeout=5 schema=x profile=a\n"
                 . "upper = /opt/up.sh Profile=a\nnum = /opt/num.sh profile1=a\n"
                 . "eqpath = /opt/a=b.sh profile=a\neqlead = =x /opt/q.sh\n"
                 . "keyonly = /opt/k.sh profile\n",
        names   => [qw(l r rep rep2 emp unk upper num eqpath eqlead keyonly)],
    },
    {
        # input= (T-013): both parsers accept the four forms and the executor
        # re-derives the mode from its own scripts.conf.
        label   => 'scripts: input= valid values leave the decision unchanged',
        expect  => { c => 'OK path=/opt/c.sh|profile=a', r => 'OK path=/opt/r.sh|profile=a', rn => 'OK path=/opt/rn.sh|profile=a', f => 'OK path=/opt/f.sh|profile=a', first => 'OK path=/opt/first.sh|profile=a' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n",
        scripts => "c = /opt/c.sh profile=a input=context\nr = input=raw /opt/r.sh profile=a\n"
                 . "rn = /opt/rn.sh input=raw:key profile=a\nf = /opt/f.sh profile=a input=fields\n"
                 . "first = input=fields profile=a /opt/first.sh\n",
        names   => [qw(c r rn f first)],
    },
    {
        # A bad input= value skips the script in BOTH parsers: the executor must
        # never run a script the front end refused, or deliver input in a form
        # the operator did not write.
        label   => 'scripts: input= bad values skip the script in both parsers',
        expect  => { map({ $_ => 'DENY not-allowlisted' }
                         qw(bogus empty upper rawempty rawslash rawdot rawdotdot raw65 rawsp ctxcolon fieldsx rawutf8 lastbad)),
                     raw64 => 'OK path=/opt/r64.sh|profile=a', rawchars => 'OK path=/opt/rc.sh|profile=a',
                     lastgood => 'OK path=/opt/lg.sh|profile=a', rawdots3 => 'OK path=/opt/d3.sh|profile=a' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n",
        scripts => "bogus = /opt/b.sh profile=a input=bogus\n"
                 . "empty = /opt/e.sh profile=a input=\n"
                 . "upper = /opt/u.sh profile=a input=Raw\n"
                 . "rawempty = /opt/re.sh profile=a input=raw:\n"
                 . "rawslash = /opt/rs.sh profile=a input=raw:a/b\n"
                 . "rawdot = /opt/rd.sh profile=a input=raw:.\n"
                 . "rawdotdot = /opt/rdd.sh profile=a input=raw:..\n"
                 . "rawdots3 = /opt/d3.sh profile=a input=raw:...\n"
                 . "raw65 = /opt/r65.sh profile=a input=raw:" . ('k' x 65) . "\n"
                 . "raw64 = /opt/r64.sh profile=a input=raw:" . ('k' x 64) . "\n"
                 . "rawchars = /opt/rc.sh profile=a input=raw:A-z_0.9\n"
                 . "rawsp = /opt/rsp.sh profile=a input=raw:a\x0bb\n"
                 . "ctxcolon = /opt/cc.sh profile=a input=context:\n"
                 . "fieldsx = /opt/fx.sh profile=a input=fieldsx\n"
                 . "rawutf8 = /opt/ru.sh profile=a input=raw:caf\xc3\xa9\n"
                 . "lastbad = /opt/lb.sh profile=a input=raw input=nope\n"
                 . "lastgood = /opt/lg.sh profile=a input=nope input=fields\n",
        names   => [qw(bogus empty upper rawempty rawslash rawdot rawdotdot rawdots3 raw65 raw64
                       rawchars rawsp ctxcolon fieldsx rawutf8 lastbad lastgood)],
    },
    {
        # output= (T-053): both parsers accept stored and confidential, in any
        # position on the line and beside input=; absent means stored.
        label   => 'scripts: output= valid values leave the decision unchanged',
        expect  => { plain => 'OK path=/opt/p.sh|profile=a|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored',
                     st    => 'OK path=/opt/st.sh|profile=a|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored',
                     conf  => 'OK path=/opt/c.sh|profile=a|run_as=nobody|nnp=1|caps=|writable=|input=context|output=confidential',
                     first => 'OK path=/opt/f.sh|profile=a|run_as=nobody|nnp=1|caps=|writable=|input=fields|output=confidential',
                     last  => 'OK path=/opt/l.sh|profile=a|run_as=nobody|nnp=1|caps=|writable=|input=context|output=confidential' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n",
        scripts => "plain = /opt/p.sh profile=a\nst = /opt/st.sh profile=a output=stored\n"
                 . "conf = /opt/c.sh profile=a output=confidential\n"
                 . "first = output=confidential input=fields profile=a /opt/f.sh\n"
                 . "last = /opt/l.sh profile=a output=stored output=confidential\n",
        names   => [qw(plain st conf first last)],
    },
    {
        # A bad output= value skips the script in BOTH parsers: the executor must
        # never run a script whose output the front end could not classify.
        label   => 'scripts: output= bad values skip the script in both parsers',
        expect  => { map({ $_ => 'DENY not-allowlisted' } qw(bogus empty upper colon spaced lastbad)),
                     lastgood => 'OK path=/opt/lg.sh|profile=a' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n",
        scripts => "bogus = /opt/b.sh profile=a output=secret\n"
                 . "empty = /opt/e.sh profile=a output=\n"
                 . "upper = /opt/u.sh profile=a output=Confidential\n"
                 . "colon = /opt/c.sh profile=a output=confidential:\n"
                 . "spaced = /opt/s.sh profile=a output=confidential\x0bx\n"
                 . "lastbad = /opt/lb.sh profile=a output=confidential output=nope\n"
                 . "lastgood = /opt/lg.sh profile=a output=nope output=confidential\n",
        names   => [qw(bogus empty upper colon spaced lastbad lastgood)],
    },
    {
        # The last profile= on a line wins in both parsers, including when an
        # earlier one was too long to hold (the C used to skip the line).
        label   => 'scripts: last profile= wins even after an over-long one',
        expect  => { s => 'OK path=/opt/s.sh|profile=a', t => 'DENY not-allowlisted' },
        agent   => $REQUIRED . "[profile a]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=" . ('p' x 200) . " profile=a\n"
                 . "t = /opt/t.sh profile=a profile=" . ('p' x 200) . "\n",
        names   => [qw(s t)],
    },
    {
        label   => 'scripts: script_dirs boundary (prefix, trailing slash, dots)',
        expect  => { in => 'OK', sib => 'DENY not-in-script-dirs', second => 'OK', out => 'DENY not-in-script-dirs' },
        agent   => $REQUIRED . "script_dirs = /opt/s/:/srv/x\n[profile default]\nrun_as = nobody\n",
        scripts => "in = /opt/s/a.sh\nsib = /opt/sx/a.sh\nexact = /opt/s\n"
                 . "second = /srv/x/y/z.sh\ndots = /opt/s/../evil.sh\nout = /etc/passwd\n",
        names   => [qw(in sib exact second dots out)],
    },
    {
        label   => 'script_dirs: only separators => no restriction',
        expect  => { a => 'DENY not-in-script-dirs' },
        agent   => $REQUIRED . "script_dirs = :::\n[profile default]\nrun_as = nobody\n",
        scripts => "a = /anywhere/a.sh\n",
        names   => [qw(a)],
    },
    {
        label   => 'script_dirs: empty fields between real dirs',
        agent   => $REQUIRED . "script_dirs = :/opt/s::/srv/x:\n[profile default]\nrun_as = nobody\n",
        scripts => "a = /opt/s/a.sh\nb = /srv/x/b.sh\nc = /tmp/c.sh\n",
        names   => [qw(a b c)],
    },
    {
        label   => 'scripts: very long path line (5000 chars)',
        expect  => { long => 'DENY not-allowlisted', after => 'OK' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "long = $LONG\nafter = /opt/after.sh\n",
        names   => [qw(long after)],
    },
    {
        label   => 'scripts: name lookups case, hyphen, underscore, dot',
        expect  => { 'My-Script_2' => 'OK', 'my-script_2' => 'DENY not-allowlisted', 'my.dot' => 'DENY not-allowlisted' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "My-Script_2 = /opt/m.sh\nmy.dot = /opt/dot.sh\n",
        names   => ['My-Script_2', 'my-script_2', 'my.dot'],
    },
    # -- scripts.conf: duplicate names -----------------------------------------
    {
        label   => 'scripts: duplicate names, both valid',
        expect  => { dup => 'OK path=/opt/second.sh|profile=b' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n[profile b]\nrun_as = root\n",
        scripts => "dup = /opt/first.sh\ndup = /opt/second.sh profile=b\n",
        names   => [qw(dup)],
    },
    {
        label   => 'scripts: duplicate names, first skipped (two paths), second valid',
        expect  => { dup => 'OK path=/opt/second.sh' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "dup = /opt/a.sh /opt/b.sh\ndup = /opt/second.sh\n",
        names   => [qw(dup)],
    },
    {
        label   => 'scripts: duplicate names, first valid, second skipped (relative)',
        expect  => { dup => 'OK path=/opt/first.sh' },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "dup = /opt/first.sh\ndup = rel.sh\n",
        names   => [qw(dup)],
    },
    # -- scripts.conf: dispatchers= (T-063) ------------------------------------
    {
        label   => 'scripts: dispatchers= placement, lists, repeats',
        expect  => {
            none   => 'OK path=/opt/n.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=*',
            one    => 'OK path=/opt/o.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1',
            before => 'OK path=/opt/b.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1,d2',
            rep    => 'OK path=/opt/r.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d2',
            odd    => 'OK path=/opt/x.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=A.b_c-9,d1,d1',
            max    => 'OK path=/opt/m.sh',
        },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "none = /opt/n.sh\none = /opt/o.sh dispatchers=d1\n"
                 . "before = dispatchers=d1,d2 /opt/b.sh\n"
                 . "rep = /opt/r.sh dispatchers=d1 dispatchers=d2\n"
                 . "odd = /opt/x.sh dispatchers=A.b_c-9,d1,d1\n"
                 . "max = /opt/m.sh dispatchers=" . ('m' x 64) . "\n",
        names   => [qw(none one before rep odd max)],
    },
    {
        label   => 'scripts: bad dispatchers= values skip the entry',
        expect  => { map { $_ => 'DENY not-allowlisted' }
                     qw(empty trail lead dbl dash dot long space sep upperkey utf8 star toolong) },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "empty = /opt/s.sh dispatchers=\ntrail = /opt/s.sh dispatchers=d1,\n"
                 . "lead = /opt/s.sh dispatchers=,d1\ndbl = /opt/s.sh dispatchers=d1,,d2\n"
                 . "dash = /opt/s.sh dispatchers=-d1\ndot = /opt/s.sh dispatchers=.d1\n"
                 . "long = /opt/s.sh dispatchers=" . ('a' x 65) . "\n"
                 . "space = /opt/s.sh dispatchers=d1, d2\nsep = /opt/s.sh dispatchers=d1;d2\n"
                 . "upperkey = /opt/s.sh Dispatchers=d1\n"
                 . "utf8 = /opt/s.sh dispatchers=caf\xc3\xa9\nstar = /opt/s.sh dispatchers=*\n"
                 . "toolong = /opt/s.sh dispatchers=" . join(',', ('abcdefgh') x 460) . "\n",
        names   => [qw(empty trail lead dbl dash dot long space sep upperkey utf8 star toolong)],
    },
    {
        label   => 'scripts: dispatcher= (singular) is dispatchers=; last spelling wins',
        expect  => {
            sing  => 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1',
            pl2sg => 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d2',
            sg2pl => 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1,d3',
            badsg => 'DENY not-allowlisted',
            fixed => 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1',
            other => 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=*',
        },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "sing = dispatcher=d1 /opt/s.sh\n"
                 . "pl2sg = /opt/s.sh dispatchers=d1 dispatcher=d2\n"
                 . "sg2pl = /opt/s.sh dispatcher=d2 dispatchers=d1,d3\n"
                 . "badsg = /opt/s.sh dispatcher=d1,\n"
                 . "fixed = /opt/s.sh dispatcher=d1, dispatchers=d1\n"
                 . "other = /opt/s.sh dispatch=d1 dispatchrs=d1\n",
        names   => [qw(sing pl2sg sg2pl badsg fixed other)],
    },
    {
        label   => 'scripts: dispatchers= with pasted NBSPs and a later skipped line',
        expect  => {
            nb  => 'OK path=/opt/nb.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1,d2',
            nnb => 'OK path=/opt/nnb.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1',
            in  => 'DENY not-allowlisted',
            dup => 'OK path=/opt/first.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=d1',
        },
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n",
        scripts => "nb = /opt/nb.sh\xc2\xa0dispatchers=d1,d2\n"
                 . "nnb = /opt/nnb.sh\xe2\x80\xafdispatchers=d1\xc2\xa0\n"
                 . "in = /opt/in.sh dispatchers=d1,\xc2\xa0d2\n"
                 . "dup = /opt/first.sh dispatchers=d1\ndup = /opt/second.sh dispatchers=d1,\n",
        names   => [qw(nb nnb in dup)],
    },
    # -- agent.conf: comments, whitespace, sections ----------------------------
    {
        label   => 'agent: inline # becomes part of the value (run_as invalid)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nrun_as = root # because\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: inline # in caps is an invalid capability',
        agent   => $REQUIRED . "[profile p]\ncaps = CAP_CHOWN # why\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: inline # in writable stays in the path',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=|nnp=1|caps=|writable=/var/lib/x # data' },
        agent   => $REQUIRED . "[profile p]\nwritable = /var/lib/x # data\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: inline # in no_new_privileges is not a true value',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=|nnp=0' },
        agent   => $REQUIRED . "[profile p]\nno_new_privileges = yes # ok\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: inline # in script_dirs is part of the dir',
        expect  => { a => 'DENY not-in-script-dirs' },
        agent   => $REQUIRED . "script_dirs = /opt/s # dirs\n[profile default]\nrun_as = nobody\n",
        scripts => "a = /opt/s/a.sh\n",
        names   => [qw(a)],
    },
    {
        label   => 'agent: blank lines, tabs and spacing round = and in headers',
        expect  => { s => 'OK path=/opt/s.sh|profile=sp|run_as=www-data|nnp=1|caps=CAP_KILL|writable=/a:/b' },
        agent   => $REQUIRED . "\n\n   \n\t[ profile   sp ]\t\n\trun_as\t=\t  www-data  \n"
                 . "  caps=CAP_KILL\n   writable   =   /a:/b   \n",
        scripts => "s = /opt/s.sh profile=sp\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: CRLF line endings',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=www-data|nnp=0|caps=CAP_KILL' },
        agent   => "port = 7443\r\ncert = /x\r\nkey = /y\r\nca = /z\r\n"
                 . "[profile p]\r\nrun_as = www-data\r\ncaps = CAP_KILL\r\n"
                 . "no_new_privileges = no\r\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: an unknown top-level key, and keys in [tags], are accepted',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=nobody' },
        agent   => $REQUIRED . "colour = blue\n[tags]\nrole = web\nscripts = /nowhere\n"
                 . "[profile p]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    # T-161: a key that is not a profile key, after a [profile] header, and a
    # section other than [tags] and [profile NAME], are refused by both parsers.
    {
        label   => 'config error: a top-level key after a [profile] header (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\ntls_require_pq = yes\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: an unknown key in a [profile] (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nfuture_key = 1\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: an unknown section (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\n[other]\nrun_as = root\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: an unknown section with no keys (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\n[Globals]\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    # T-162: a [tags] name that is a top-level setting is refused by both
    # parsers, in any case; other tag names are accepted as before.
    {
        label   => 'config error: a tag named like a top-level setting (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[tags]\nrole = web\nport = 1\n[profile p]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: a tag named like a setting in another case (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[TAGS]\nTLS_Require_PQ = yes\n[profile p]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'config error: allowed_ips as a tag, after a profile and back (both must reject)',
        expect  => { s => 'CONFIG-ERROR' },
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\n[tags]\nallowed_ips = 10.0.0.1\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: tags that only look like settings (prefix, suffix, profile keys) are accepted',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=nobody' },
        agent   => $REQUIRED . "[tags]\nportal = 1\nmy_bind = x\ncaps = a\nrun_as = b\nkeys = c\n"
                 . "[profile p]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: [Tags] in any case, and a key in a profile of any listed name, still accepted',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=nobody' },
        agent   => $REQUIRED . "[TAGS]\nrole = web\n[profile p]\nrun_as = nobody\nno_new_privileges = yes\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: profile keys after a switch to [tags] go to tags only',
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\n[tags]\ncaps = CAP_KILL\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: profile blocks repeated merge, later keys win',
        expect  => { s => 'OK path=/opt/s.sh|profile=p|run_as=www-data|nnp=1|caps=CAP_KILL|writable=/b' },
        agent   => $REQUIRED . "[profile p]\nrun_as = root\ncaps = CAP_KILL\nwritable = /a\n"
                 . "[profile q]\nrun_as = nobody\n"
                 . "[profile p]\nrun_as = www-data\nwritable = /b\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: repeated key inside a profile, last wins',
        agent   => $REQUIRED . "[profile p]\nrun_as = root\nrun_as = nobody\ncaps = CAP_KILL\ncaps = CAP_CHOWN\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: profile names (hyphen, dot, underscore, case-sensitive)',
        agent   => $REQUIRED . "[profile a-b]\nrun_as = nobody\n[profile a.b]\nrun_as = root\n"
                 . "[profile A_B]\nrun_as = www-data\n",
        scripts => "h = /opt/h.sh profile=a-b\nd = /opt/d.sh profile=a.b\n"
                 . "u = /opt/u.sh profile=A_B\nl = /opt/l.sh profile=a_b\n",
        names   => [qw(h d u l)],
    },
    {
        label   => 'agent: section keyword case ([PROFILE x])',
        expect  => { s => 'OK path=/opt/s.sh|profile=x|run_as=nobody' },
        agent   => $REQUIRED . "[PROFILE x]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=x\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: empty profile block gets all defaults',
        agent   => $REQUIRED . "[profile empty]\n",
        scripts => "s = /opt/s.sh profile=empty\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: profile header without a name (both must reject)',
        agent   => $REQUIRED . "[profile]\nrun_as = root\n",
        scripts => "s = /opt/s.sh\n",
        names   => [qw(s)],
    },
    {
        label   => 'agent: undefined profile and default profile',
        agent   => $REQUIRED . "[profile only]\nrun_as = nobody\n",
        scripts => "d = /opt/d.sh\nu = /opt/u.sh profile=default\nx = /opt/x.sh profile=only\n"
                 . "n = /opt/n.sh profile=Only\n",
        names   => [qw(d u x n)],
    },
    {
        label   => 'agent: default profile defined => unannotated scripts use it',
        agent   => $REQUIRED . "[profile default]\nrun_as = 65534\ncaps = CAP_NET_BIND_SERVICE\nwritable = /var/lib/d/\n",
        scripts => "d = /opt/d.sh\n",
        names   => [qw(d)],
    },
    # -- run_as -----------------------------------------------------------------
    (map { my ($lbl, $v) = @$_; +{
        label   => "run_as: $lbl",
        agent   => $REQUIRED . "[profile p]\nrun_as = $v\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    } } (
        ['name', 'www-data'], ['leading underscore name', '_apt'], ['digits-in-name', 'user1'],
        ['numeric 0', '0'], ['numeric 1000', '1000'], ['leading zeros', '0000000000000000000000042'],
        ['uid_t max 4294967295', '4294967295'], ['uid_t max + 1 4294967296', '4294967296'],
        ['2^63', '9223372036854775808'], ['2^64', '18446744073709551616'],
        ['2^64 - 1', '18446744073709551615'], ['65 digits', '9' x 65],
        ['name starting with digit', '1abc'], ['name with dot', 'a.b'], ['negative', '-1'],
        ['plus sign', '+5'], ['hex', '0x10'], ['name with space', 'a b'],
        ['name with colon', 'a:b'], ['hyphen first', '-abc'], ['trailing hyphen', 'abc-'],
        ['uppercase name', 'Root'], ['dollar', 'a$'], ['very long name (200)', 'a' x 200],
    )),
    {
        label   => 'run_as: second profile with empty value',
        agent   => $REQUIRED . "[profile p]\nrun_as = root\n[profile q]\nrun_as =\n",
        scripts => "s = /opt/s.sh profile=q\n",
        names   => [qw(s)],
    },
    # -- caps -------------------------------------------------------------------
    (map { my ($lbl, $v) = @$_; +{
        label   => "caps: $lbl",
        agent   => $REQUIRED . "[profile p]\ncaps = $v\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    } } (
        ['single', 'CAP_CHOWN'], ['commas no space', 'CAP_CHOWN,CAP_KILL'],
        ['spaces only', 'CAP_CHOWN CAP_KILL'], ['tabs', "CAP_CHOWN\tCAP_KILL"],
        ['comma+space', 'CAP_CHOWN, CAP_KILL'], ['leading/trailing commas', ',CAP_CHOWN,'],
        ['double commas', 'CAP_CHOWN,,CAP_KILL'], ['only separators', ', ,'],
        ['unknown but well-formed CAP_NOPE', 'CAP_NOPE'], ['digits CAP_X86', 'CAP_X86_64'],
        ['lowercase', 'cap_chown'], ['mixed case', 'CAP_Chown'], ['bare CAP_', 'CAP_'],
        ['no prefix', 'CHOWN'], ['semicolon separator', 'CAP_CHOWN;CAP_KILL'],
        ['colon separator', 'CAP_CHOWN:CAP_KILL'], ['duplicates', 'CAP_KILL CAP_KILL'],
        ['hyphen in name', 'CAP_A-B'], ['31 caps', join(' ', map {"CAP_C$_"} 1..31)],
        ['32 caps', join(' ', map {"CAP_C$_"} 1..32)], ['33 caps', join(' ', map {"CAP_C$_"} 1..33)],
        ['long cap name (200)', 'CAP_' . ('A' x 196)],
    )),
    # -- writable ---------------------------------------------------------------
    (map { my ($lbl, $v) = @$_; +{
        label   => "writable: $lbl",
        agent   => $REQUIRED . "[profile p]\nwritable = $v\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    } } (
        ['single', '/var/lib/x'], ['trailing slash', '/var/lib/x/'], ['root', '/'],
        ['several', '/a:/b/:/c'], ['empty fields', '/a::/b:'], ['leading colon', ':/a'],
        ['only colons', ':::'], ['relative', 'var/lib/x'], ['relative second', '/a:b'],
        ['dot-relative', './x'], ['dotdot', '/a/../b'], ['comma is not a separator', '/a,/b'],
        ['space inside', '/a b'], ['32 paths', join(':', map {"/p$_"} 1..32)],
        ['33 paths', join(':', map {"/p$_"} 1..33)], ['long path (5000)', '/' . ('w' x 5000)],
    )),
    # -- no_new_privileges ------------------------------------------------------
    (map { my ($lbl, $v) = @$_; +{
        label   => "no_new_privileges: $lbl",
        agent   => $REQUIRED . "[profile p]\nno_new_privileges = $v\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    } } (
        (map { [$_, $_] } qw(1 0 y n yes no true false on off YES Yes TRUE On Y maybe 2 enabled 10)),
    )),
    {
        label   => 'no_new_privileges: absent => on',
        agent   => $REQUIRED . "[profile p]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    },
);

# --- script_ownership (T-054): warn (default) or strict; anything else is a
# config error in both parsers. The last value wins in both.
push @fixtures, (
    (map { my ($lbl, $body, $want) = @$_; +{
        label   => "script_ownership: $lbl",
        agent   => $REQUIRED . $body . "[profile default]\nrun_as = nobody\n",
        scripts => "s = /opt/s.sh\n",
        names   => [qw(s)],
        ($want ? (expect => { s => $want }) : ()),
    } } (
        ['absent => warn',              "",                                    'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn'],
        ['warn',                        "script_ownership = warn\n",           'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn'],
        ['strict',                      "script_ownership = strict\n",         'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=strict'],
        ['strict, padded',              "  script_ownership   =   strict  \n", 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=strict'],
        ['last value wins (bad, strict)', "script_ownership = bogus\nscript_ownership = strict\n", 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=strict'],
        ['last value wins (strict, warn)', "script_ownership = strict\nscript_ownership = warn\n", 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn'],
        ['in [tags] is refused (T-162)', "[tags]\nscript_ownership = strict\n", 'CONFIG-ERROR'],
        ['bad value',                   "script_ownership = off\n",            'CONFIG-ERROR'],
        ['upper case',                  "script_ownership = STRICT\n",         'CONFIG-ERROR'],
        ['inline comment',              "script_ownership = strict # later\n", 'CONFIG-ERROR'],
        ['whitespace-only value',       "script_ownership =  \n",              'CONFIG-ERROR'],
        ['last value bad',              "script_ownership = strict\nscript_ownership = no\n", 'CONFIG-ERROR'],
        ['very long value',             "script_ownership = " . ('s' x 5000) . "\n", 'CONFIG-ERROR'],
        ['127-char value',              "script_ownership = " . ('s' x 127) . "\n", 'CONFIG-ERROR'],
    )),
);

# --- malformed lines and unusual bytes ----------------------------------------
# Perl croaks on a line that is neither a header, a comment nor key = value; the
# C parser must reject the same lines (else the executor would load a file the
# front end refused).
push @fixtures, (
    (map { my ($lbl, $body) = @$_; +{
        label   => "agent malformed: $lbl",
        agent   => $REQUIRED . $body,
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
    } } (
        ['line without =',                    "[profile p]\nrun_as nobody\n"],
        ['top-level line without =',          "orphan\n[profile p]\nrun_as = nobody\n"],
        ['key with a dot',                    "[profile p]\nrun.as = nobody\n"],
        ['key starting with hyphen',          "[profile p]\n-x = 1\n"],
        ['key with hyphen inside',            "[profile p]\nfuture-key = 1\nrun_as = nobody\n"],
        ['empty value, no trailing space',    "[profile p]\ncaps =\n"],
        ['empty value, trailing space',       "[profile p]\ncaps = \n"],
        ['blank-valued no_new_privileges',    "[profile p]\nno_new_privileges = \n"],
        ['empty script_dirs value',           "script_dirs =\n[profile p]\nrun_as = nobody\n"],
        ['unterminated header',               "[profile p\nrun_as = nobody\n"],
        ['header with extra word',            "[profile a b]\nrun_as = nobody\n"],
        ['header with junk after ]',          "[profile p] junk\nrun_as = nobody\n"],
        ['header with double ]',              "[profile p]]\nrun_as = nobody\n"],
        ['empty header',                      "[]\n[profile p]\nrun_as = nobody\n"],
        ['blank header',                      "[ ]\n[profile p]\nrun_as = nobody\n"],
        ['header name with hyphen',           "[a-b]\n[profile p]\nrun_as = nobody\n"],
        ['header three words',                "[a b c]\n[profile p]\nrun_as = nobody\n"],
        ['profile name with odd char',        "[profile p\@q]\nrun_as = nobody\n"],
        ['profile name with slash',           "[profile a/b]\nrun_as = nobody\n"],
        ['padded header',                     "  [ profile\tp ]  \nrun_as = nobody\n"],
        ['section named tags with sub name',  "[tags x]\nrole = web\n[profile p]\nrun_as = nobody\n"],
        ['= inside a value',                  "[profile p]\nwritable = /a=b\nrun_as = nobody\n"],
        ['leading = (no key)',                "[profile p]\n= nobody\n"],
        ['NUL byte inside a value',           "[profile p]\nrun_as = no\0body\n"],
        ['vertical tab between caps',         "[profile p]\ncaps = CAP_CHOWN\x0bCAP_KILL\n"],
        ['form feed between caps',            "[profile p]\ncaps = CAP_CHOWN\x0cCAP_KILL\n"],
        ['carriage return between caps',      "[profile p]\ncaps = CAP_CHOWN\rCAP_KILL\n"],
        ['UTF-8 in run_as',                   "[profile p]\nrun_as = caf\xc3\xa9\n"],
        ['UTF-8 in profile name',             "[profile caf\xc3\xa9]\nrun_as = nobody\n"],
        ['UTF-8 in writable path',            "[profile p]\nwritable = /srv/caf\xc3\xa9\n"],
        ['UTF-8 in key',                      "[profile p]\ncaf\xc3\xa9 = 1\nrun_as = nobody\n"],
        ['256-char profile name',             "[profile " . ('p' x 256) . "]\nrun_as = nobody\n"],
        ['128-char profile name',             "[profile " . ('p' x 128) . "]\nrun_as = nobody\n"],
        ['127-char profile name',             "[profile " . ('p' x 127) . "]\nrun_as = nobody\n"],
        ['65 profiles',                       join('', map {"[profile q$_]\nrun_as = nobody\n"} 1..65) . "[profile p]\nrun_as = nobody\n"],
        ['64 profiles',                       join('', map {"[profile q$_]\nrun_as = nobody\n"} 1..63) . "[profile p]\nrun_as = nobody\n"],
        ['33 script_dirs',                    "script_dirs = " . join(':', map {"/d$_"} 1..33) . "\n[profile p]\nrun_as = nobody\n"],
        ['32 script_dirs',                    "script_dirs = " . join(':', map {"/d$_"} 1..32) . "\n[profile p]\nrun_as = nobody\n"],
        ['script_dirs entry 5000 chars',      "script_dirs = /" . ('x' x 5000) . "\n[profile p]\nrun_as = nobody\n"],
        ['very long ignored value line',      "colour = " . ('z' x 100000) . "\n[profile p]\nrun_as = nobody\n"],
        ['top-level key named profiles',      "profiles = x\n[profile p]\nrun_as = nobody\n"],
        ['top-level key named tags',          "tags = x\n[tags]\nrole = web\n[profile p]\nrun_as = nobody\n"],
        ['very long unknown profile value',   "[profile p]\nrun_as = nobody\nfuture = " . ('z' x 100000) . "\n"],
    )),
    (map { my ($lbl, $body) = @$_; +{
        label   => "scripts malformed: $lbl",
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n[profile p]\nrun_as = root\n",
        scripts => $body,
        names   => [qw(s)],
    } } (
        ['vertical tab between path and annotation', "s = /opt/s.sh\x0bprofile=p\n"],
        ['form feed between two paths',              "s = /opt/a.sh\x0c/opt/b.sh\n"],
        ['NUL inside path',                          "s = /opt/a\0b.sh\n"],
        ['UTF-8 in path',                            "s = /opt/caf\xc3\xa9.sh\n"],
        ['UTF-8 in profile annotation',              "s = /opt/s.sh profile=caf\xc3\xa9\n"],
        ['path 4095 chars',                          "s = /" . ('a' x 4094) . "\n"],
        ['path 4096 chars',                          "s = /" . ('a' x 4095) . "\n"],
        ['path 4097 chars',                          "s = /" . ('a' x 4096) . "\n"],
        ['profile annotation 127 chars',             "s = /opt/s.sh profile=" . ('p' x 127) . "\n"],
        ['profile annotation 128 chars',             "s = /opt/s.sh profile=" . ('p' x 128) . "\n"],
        ['profile annotation 5000 chars',            "s = /opt/s.sh profile=" . ('p' x 5000) . "\n"],
        ['name 5000 chars',                          ('n' x 5000) . " = /opt/s.sh\n"],
        ['line 100000 chars of trailing space',      "s = /opt/s.sh" . (' ' x 100000) . "\n"],
        ['last line without newline',                "s = /opt/s.sh"],
        ['comment last line without newline',        "s = /opt/s.sh\n# trailing"],
        ['equals only',                              "=\ns = /opt/s.sh\n"],
        ['value is only =',                          "s = =\n"],
        ['annotation key with digit',                "s = /opt/s.sh profile2=p\n"],
        ['two = in one token path',                  "s = /opt/x=y=z.sh profile=p\n"],
        ['dir path with spaces split => two paths',  "s = /opt/my dir/s.sh\n"],
    )),
);

# --- lines pasted from a terminal or chat UI (T-059) ---------------------------
# Both parsers read U+00A0, U+2000-U+200A and U+202F (UTF-8) as an ordinary
# space, so a pasted line reads as typed. Other bytes (a bare Latin-1 0xA0, a
# zero-width space) are not spaces: both parsers keep them in the token. The
# lines around the pasted one stay as they are.
my $DEPLOY_OK = 'OK path=/opt/deploy.sh|profile=cd|run_as=root|nnp=1|caps=|writable=|input=fields|';
push @fixtures, (
    map { my ($lbl, $line, $eol, $want) = @$_; $eol //= "\n"; +{
        label   => "scripts paste: $lbl",
        agent   => $REQUIRED . "[profile default]\nrun_as = nobody\n[profile cd]\nrun_as = root\n"
                 . "[profile sr]\nrun_as = nobody\n",
        scripts => "# allowlist$eol$line$eol"
                 . "restart = /opt/restart.sh  profile=sr$eol"
                 . "check   = /opt/check.sh$eol",
        names   => [qw(deploy restart check)],
        expect  => ($eol eq "\r"
                     # the file is one line (CR-only ends): skipped by both
                     ? { restart => 'DENY not-allowlisted', check => 'DENY not-allowlisted' }
                     : { restart => 'OK path=/opt/restart.sh|profile=sr|run_as=nobody|nnp=1|caps=|writable=|input=context|',
                         check   => 'OK path=/opt/check.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|',
                         ($want ? (deploy => $want) : ()) }),
    } } (
        ['plain',                          "deploy = /opt/deploy.sh profile=cd input=fields", undef, $DEPLOY_OK],
        ['NBSP before input=',             "deploy = /opt/deploy.sh profile=cd\xc2\xa0input=fields", undef, $DEPLOY_OK],
        ['NBSP before profile=',           "deploy = /opt/deploy.sh\xc2\xa0profile=cd input=fields", undef, $DEPLOY_OK],
        ['NBSP around =',                  "deploy\xc2\xa0=\xc2\xa0/opt/deploy.sh profile=cd input=fields", undef, $DEPLOY_OK],
        ['NBSP leading the line',          "\xc2\xa0deploy = /opt/deploy.sh profile=cd input=fields", undef, $DEPLOY_OK],
        ['NBSP ending the line',           "deploy = /opt/deploy.sh profile=cd input=fields\xc2\xa0", undef, $DEPLOY_OK],
        ['only NBSPs as separators',       "deploy\xc2\xa0=\xc2\xa0/opt/deploy.sh\xc2\xa0profile=cd\xc2\xa0input=fields", undef, $DEPLOY_OK],
        ['narrow NBSP U+202F',             "deploy = /opt/deploy.sh profile=cd\xe2\x80\xafinput=fields", undef, $DEPLOY_OK],
        ['figure space U+2007',            "deploy = /opt/deploy.sh profile=cd\xe2\x80\x87input=fields", undef, $DEPLOY_OK],
        ['en quad U+2000',                 "deploy = /opt/deploy.sh profile=cd\xe2\x80\x80input=fields", undef, $DEPLOY_OK],
        ['hair space U+200A',              "deploy = /opt/deploy.sh profile=cd\xe2\x80\x8ainput=fields", undef, $DEPLOY_OK],
        ['NBSP then a space',              "deploy = /opt/deploy.sh profile=cd\xc2\xa0 input=fields", undef, $DEPLOY_OK],
        ['Latin-1 0xA0 is not a space',    "deploy = /opt/deploy.sh profile=cd\xa0input=fields", undef, 'DENY undefined-profile'],
        ['zero-width space is not a space', "deploy = /opt/deploy.sh profile=cd\xe2\x80\x8binput=fields", undef, 'DENY undefined-profile'],
        ['U+200B next to U+2000-200A',     "deploy = /opt/deploy.sh\xe2\x80\x8bprofile=cd", undef, undef],
        ['NBSP inside the path splits it', "deploy = /opt/my\xc2\xa0dir/deploy.sh", undef, 'DENY not-allowlisted'],
        ['tabs throughout',                "deploy\t=\t/opt/deploy.sh\tprofile=cd\tinput=fields", undef, $DEPLOY_OK],
        ['CRLF line ends',                 "deploy = /opt/deploy.sh profile=cd input=fields", "\r\n", $DEPLOY_OK],
        ['CRLF and NBSP',                  "deploy = /opt/deploy.sh profile=cd\xc2\xa0input=fields\xc2\xa0", "\r\n", $DEPLOY_OK],
        ['CR-only line ends',              "deploy = /opt/deploy.sh profile=cd input=fields", "\r", undef],
        ['LF CR line ends',                "deploy = /opt/deploy.sh profile=cd input=fields", "\n\r", $DEPLOY_OK],
        ['input= on a line of its own',    "deploy = /opt/deploy.sh profile=cd\ninput=fields", undef,
                                           'OK path=/opt/deploy.sh|profile=cd|run_as=root|nnp=1|caps=|writable=|input=context|'],
    )
);

# agent.conf pasted the same way: both parsers read the same profile.
push @fixtures, (
    map { my ($lbl, $body, $want) = @$_; +{
        label   => "agent paste: $lbl",
        agent   => $REQUIRED . $body,
        scripts => "s = /opt/s.sh profile=p\n",
        names   => [qw(s)],
        ($want ? (expect => { s => $want }) : ()),
    } } (
        ['NBSP around =',          "[profile p]\nrun_as\xc2\xa0=\xc2\xa0nobody\n",
                                   'OK path=/opt/s.sh|profile=p|run_as=nobody|nnp=1|caps=|writable=|'],
        ['NBSP in the header',     "[profile\xc2\xa0p]\nrun_as = nobody\n",
                                   'OK path=/opt/s.sh|profile=p|run_as=nobody|nnp=1|caps=|writable=|'],
        ['NBSP between caps',      "[profile p]\ncaps = CAP_CHOWN\xc2\xa0CAP_KILL\n",
                                   'OK path=/opt/s.sh|profile=p|run_as=|nnp=1|caps=CAP_CHOWN,CAP_KILL|writable=|'],
        ['narrow NBSP ending a value', "[profile p]\nrun_as = nobody\xe2\x80\xaf\n",
                                   'OK path=/opt/s.sh|profile=p|run_as=nobody|nnp=1|caps=|writable=|'],
        ['NBSP inside a writable path', "[profile p]\nwritable = /srv/a\xc2\xa0b:/srv/c\n", undef],
        ['NBSP before a comment',  "\xc2\xa0# note\n[profile p]\nrun_as = nobody\n", undef],
    )
);

# --- script_path (T-074): the PATH an action gets. Valid: used. Unset or
# invalid: the fixed default. An invalid value never stops either parser
# (report, do not break): both load the file and fall back to the default, and
# both give the same reason (checked below). The last value wins in both.
my $SP_DEFAULT = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
my $SP_OK      = 'OK path=/opt/s.sh|profile=default|run_as=nobody|nnp=1|caps=|writable=|input=context|output=stored|ownership=warn|dispatchers=*|script_path=';
my @SP_CASES = (
    # label, agent.conf line(s), the PATH both must reach (undef: a config error)
    ['absent',                       '',                                         $SP_DEFAULT],
    ['NixOS value',                  "script_path = /run/wrappers/bin:/run/current-system/sw/bin\n",
                                                                                 '/run/wrappers/bin:/run/current-system/sw/bin'],
    ['padded',                       "  script_path   =   /usr/bin:/bin   \n",   '/usr/bin:/bin'],
    ['root only',                    "script_path = /\n",                        '/'],
    ['all allowed characters',       "script_path = /opt/A-z_0.9+x/bin\n",       '/opt/A-z_0.9+x/bin'],
    ['double slash, ..x component',  "script_path = /usr//bin:/opt/..x/.y\n",    '/usr//bin:/opt/..x/.y'],
    ['last value wins (bad, good)',  "script_path = bin\nscript_path = /bin\n",  '/bin'],
    ['last value wins (good, bad)',  "script_path = /bin\nscript_path = bin\n",  $SP_DEFAULT],
    ['in [tags] is refused (T-162)', "[tags]\nscript_path = /evil\n",            undef],
    ['in a profile is refused (T-161)', "[profile x]\nscript_path = /evil\n",       undef],
    ['4090 bytes (the bound)',       "script_path = /" . ('a' x 4089) . "\n",    '/' . ('a' x 4089)],
    ['4091 bytes',                   "script_path = /" . ('a' x 4090) . "\n",    $SP_DEFAULT],
    ['100000 bytes',                 "script_path = /" . ('a' x 100000) . "\n",  $SP_DEFAULT],
    ['relative',                     "script_path = usr/bin\n",                  $SP_DEFAULT],
    ['bare .',                       "script_path = /bin:.\n",                   $SP_DEFAULT],
    ['leading colon',                "script_path = :/bin\n",                    $SP_DEFAULT],
    ['trailing colon',               "script_path = /bin:\n",                    $SP_DEFAULT],
    ['only a colon',                 "script_path = :\n",                        $SP_DEFAULT],
    ['empty middle entry',           "script_path = /usr/bin::/bin\n",           $SP_DEFAULT],
    ['. component',                  "script_path = /opt/./bin\n",               $SP_DEFAULT],
    ['.. component at the end',      "script_path = /opt/bin/..\n",              $SP_DEFAULT],
    ['space inside',                 "script_path = /usr/my bin\n",              $SP_DEFAULT],
    ['tab inside',                   "script_path = /usr/bin\t/bin\n",           $SP_DEFAULT],
    ['whitespace-only value',        "script_path =  \n",                        $SP_DEFAULT],
    ['tilde',                        "script_path = ~/bin\n",                    $SP_DEFAULT],
    ['dollar',                       "script_path = /opt/\$HOME/bin\n",          $SP_DEFAULT],
    ['semicolon',                    "script_path = /bin;/tmp\n",                $SP_DEFAULT],
    ['UTF-8',                        "script_path = /srv/caf\xc3\xa9\n",         $SP_DEFAULT],
    ['Latin-1 byte',                 "script_path = /srv/caf\xe9\n",             $SP_DEFAULT],
    ['pasted NBSP is a space',       "script_path = /usr/bin\xc2\xa0/bin\n",     $SP_DEFAULT],
    ['CR before the newline',        "script_path = /usr/bin\r\n",               '/usr/bin'],
    ['inline comment',               "script_path = /usr/bin # tools\n",         $SP_DEFAULT],
    ['empty value',                  "script_path =\n",                          undef],
);
push @fixtures, map { my ($lbl, $body, $want) = @$_; +{
    label   => "script_path: $lbl",
    agent   => $REQUIRED . $body . "[profile default]\nrun_as = nobody\n",
    scripts => "s = /opt/s.sh\n",
    names   => [qw(s)],
    expect  => { s => defined $want ? $SP_OK . $want : 'CONFIG-ERROR' },
} } @SP_CASES;

# The reason for an invalid value, word for word: the executor's stderr and
# the front end's script_path_problem must agree, so an operator reading
# either log sees the same thing.
subtest 'script_path: the same reason from both parsers' => sub {
    my $s = wf("s = /opt/s.sh\n");
    for my $c (@SP_CASES) {
        my ($lbl, $body, $want) = @$c;
        next unless defined $want && $want eq $SP_DEFAULT && $body =~ /\S/;
        my $a = wf($REQUIRED . $body . "[profile default]\nrun_as = nobody\n");
        my $raw;
        { open my $fh, '<', $a or die; while (<$fh>) {
            Exec::Agent::Config::_ascii_spaces(\$_);
            last if /^\[/; $raw = $1 if /^\s*script_path\s*=\s*(.+?)\s*$/ } }
        next unless defined $raw;          # absent at top level: nothing to explain
        my $why = Exec::Agent::Config::script_path_problem($raw);
        next unless defined $why;          # valid, the earlier value was the bad one
        my $err = `\Q$BIN\E resolve \Q$a\E \Q$s\E s 2>&1 >/dev/null`;
        like $err, qr/\Qinvalid script_path in '$a' ($why) - using the default PATH\E/,
            "$lbl: '$why' from both";
    }
};

# The executor's list of top-level keys is Exec::Agent::Config::AGENT_CONF_KEYS
# (T-162): a tag named like one is refused by both, so the lists must be equal.
subtest 'the executor and the agent share the top-level key list' => sub {
    open my $fh, '<', "$Bin/../src/ctrl-exec-executor.c" or die $!;
    my $src = do { local $/; <$fh> };
    my ($block) = $src =~ /conf_keys\[\]\s*=\s*\{(.*?)NULL\s*\}/s;
    ok defined $block, 'the executor has conf_keys';
    my @c = sort $block =~ /"([a-z_]+)"/g;
    is_deeply \@c, [ sort keys %{ Exec::Agent::Config::AGENT_CONF_KEYS() } ],
        'conf_keys equals AGENT_CONF_KEYS';
};

for my $fx (@fixtures) {
    my $a = wf($fx->{agent});
    my $s = wf($fx->{scripts});
    subtest $fx->{label} => sub {
        for my $name (@{ $fx->{names} }) {
            my $perl = perl_resolve($a, $s, $name);
            my $c    = c_resolve($a, $s, $name);
            is $c, $perl, "'$name': C and Perl agree (" . substr($perl, 0, 120) . ")";
            # Pin the outcome where the label states one, so two parsers that
            # both fail for the wrong reason cannot pass vacuously.
            if (my $want = ($fx->{expect} // {})->{$name}) {
                like $perl, qr/^\Q$want\E/, "'$name': outcome is $want";
            }
        }
    };
}

done_testing;
