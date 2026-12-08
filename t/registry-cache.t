#!/usr/bin/perl
# T-025: Exec::Registry::list_agents reads the registry through a cache held by
# the process, checked against the disk on every call. A call never returns a
# record older than its file: added, removed and rewritten records are seen,
# also two writes in one second, and a rewrite the stat check cannot see is
# caught because a file read within a second of its change is read again. An unreadable
# registry still dies (T-118); a record that does not decode is skipped and
# counted; resolve_dispatch's long-list path gives the short path's results.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";
use JSON qw(encode_json);
use Time::HiRes qw();

use Exec::Registry qw();

my $TMP = tempdir(CLEANUP => 1);
my $n = 0;

# Each test gets its own registry directory.
sub fresh_dir () { my $d = "$TMP/reg" . ++$n; mkdir $d or die; return $d }

sub put ($dir, $name, %f) {
    open my $fh, '>', "$dir/$name.json" or die;
    print $fh encode_json({ hostname => $name, ip => '10.0.0.1', %f });
    close $fh;
}

# The record files list_agents opens.
my @reads;
{
    no warnings qw(redefine once);
    my $real = \&Exec::Registry::slurp_maybe;
    *Exec::Registry::slurp_maybe = sub ($p) {
        push @reads, $p =~ s{.*/}{}r if $p =~ /\.json\z/;
        $real->($p);
    };
}
sub reads_of ($code) { @reads = (); my $r = $code->(); return ([ sort @reads ], $r) }
sub names ($list) { [ map { $_->{hostname} } @$list ] }
sub list ($dir) { Exec::Registry::list_agents(registry_dir => $dir) }

# The registry's clock as list_agents reads it: $AHEAD seconds after the real
# one, so the records this test has just written count as settled (changed
# more than a second before they are read), as on a dispatcher whose records
# are older than that. 0 reads them as just written.
our $AHEAD = 10;
{
    no warnings qw(redefine once);
    my $real = \&Time::HiRes::time;
    *Time::HiRes::time = sub :prototype() { $real->() + $AHEAD };
}

subtest 'cache hit: an unchanged registry is not read again' => sub {
    my $d = fresh_dir();
    put($d, $_) for qw(a b c);
    my ($r, $l) = reads_of(sub { list($d) });
    is_deeply $r, [qw(a.json b.json c.json)], 'first call reads every record';
    is_deeply names($l), [qw(a b c)], 'and returns them';
    ($r, $l) = reads_of(sub { list($d) });
    is_deeply $r, [], 'second call reads none';
    is_deeply names($l), [qw(a b c)], 'and returns the same agents';

    $l->[0]{ip} = 'changed by the caller';
    is list($d)->[0]{ip}, '10.0.0.1', 'a caller changing a returned record does not change the next call';
};

subtest 'invalidation: Registry writes, adds and removes' => sub {
    my $d = fresh_dir();
    put($d, $_) for qw(a b);
    list($d);
    my ($r, $l) = reads_of(sub {
        Exec::Registry::update_agent_tags(hostname => 'a', tags => { role => 'x' }, registry_dir => $d);
        list($d) });
    is_deeply $l->[0]{tags}, { role => 'x' }, 'a rewritten record is returned as written';
    is_deeply $r, ['a.json'], 'only the rewritten record is read';

    Exec::Registry::register_agent(hostname => 'c', ip => '10.0.0.3', paired => 'p', expiry => '',
        reqid => 'r', registry_dir => $d);
    is_deeply names(list($d)), [qw(a b c)], 'an added record is seen';
    Exec::Registry::remove_agent(hostname => 'b', registry_dir => $d);
    is_deeply names(list($d)), [qw(a c)], 'a removed record is gone';
    opendir my $dh, $d or die;
    is_deeply [ sort grep { !/\A\.\.?\z/ && !/\A\.registry\.lock\z/ } readdir $dh ], [qw(a.json c.json)],
        'the cache adds no file to the registry';
};

subtest 'invalidation: another program\'s writes' => sub {
    my $d = fresh_dir();
    put($d, $_) for qw(a b);
    list($d);
    put($d, 'c');
    is_deeply names(list($d)), [qw(a b c)], 'a file added by hand is seen';
    unlink "$d/b.json";
    is_deeply names(list($d)), [qw(a c)], 'a file removed by hand is gone';
    # Same size, written in place (same inode), in the second it was read in:
    # the signature (whole seconds) may not change; the file was read within
    # $SETTLE seconds of its change, so it is read again.
    local $AHEAD = 0;
    my $e = fresh_dir();
    put($e, 'a', ip => '10.0.0.7');
    list($e);
    put($e, 'a', ip => '10.0.0.8');
    is list($e)->[0]{ip}, '10.0.0.8', 'a file rewritten in place, same size, same second, is read again';
};

subtest 'a rewrite the stat check cannot see: a file just changed is read again' => sub {
    my $d = fresh_dir();
    put($d, 'a');
    for my $i (1 .. 3) {
        Exec::Registry::update_agent_tags(hostname => 'a', tags => { n => "$i" }, registry_dir => $d);
        is list($d)->[0]{tags}{n}, $i, "Registry write $i of 3 within a second is seen";
    }
    # A rewrite that keeps device, inode, size and times (possible within one
    # clock tick on a reused inode) - simulated by a signature that never
    # changes, with the file's ctime as given.
    no warnings 'redefine';
    my $ctime;
    local *Exec::Registry::_stat = sub ($p) { ('same', $ctime) };

    my $e = fresh_dir();
    local $AHEAD = 0;
    $ctime = Time::HiRes::time();          # changed just now
    put($e, 'a', ip => '10.0.0.1');
    list($e);
    put($e, 'a', ip => '10.0.0.2');
    is list($e)->[0]{ip}, '10.0.0.2', 'read within a second of its change: read again, the rewrite is seen';
    put($e, 'a', ip => '10.0.0.3');
    is list($e)->[0]{ip}, '10.0.0.3', 'and the next one';

    # Control: a file that was settled when read keeps its cached copy while
    # its signature is unchanged - which on a real file system it cannot be
    # after a rewrite, since the rewrite comes a second or more later.
    $ctime = Time::HiRes::time() - 5;
    list($e);
    list($e);
    put($e, 'a', ip => '10.0.0.4');
    is list($e)->[0]{ip}, '10.0.0.3', 'control: settled and the same signature: the cached copy';
};

subtest 'T-118: an unreadable registry dies, never an empty list' => sub {
    plan skip_all => 'running as root: permissions are not enforced' if $> == 0;
    my $d = fresh_dir();
    put($d, 'a');
    list($d);
    chmod 0000, $d or die;
    my $l = eval { list($d) };
    my $err = $@;
    chmod 0755, $d;
    ok !defined $l, 'no list';
    like $err, qr/\Acannot read the agent registry \Q$d\E: not readable by this user/, 'dies naming it';
};

subtest 'a record that does not decode is skipped and counted' => sub {
    my $d = fresh_dir();
    put($d, $_) for qw(a c);
    open my $fh, '>', "$d/b.json" or die;
    print $fh '{"hostname": "b", broken';
    close $fh;
    is_deeply names(list($d)), [qw(a c)], 'skipped, as before';
    is_deeply Exec::Registry::skipped_records(registry_dir => $d), ['b.json'], 'and counted';
    is_deeply names(list($d)), [qw(a c)], 'still skipped from the cache';
    is_deeply Exec::Registry::skipped_records(registry_dir => $d), ['b.json'], 'still counted';
    put($d, 'b');
    list($d);
    is_deeply Exec::Registry::skipped_records(registry_dir => $d), [], 'repaired: no longer counted';

    open $fh, '>', "$d/b.json" or die;
    print $fh 'not json';
    close $fh;
    require Exec::Doctor::Dispatcher;
    my @f = Exec::Doctor::Dispatcher::_registry_checks({ registry_dir => $d });
    my ($note) = grep { $_->{check} eq 'registry-unreadable-records' } @f;
    ok $note, 'doctor notes it';
    is $note->{severity}, 'note', 'as a note';
    like $note->{what}, qr/\A1 agent record\(s\) in \Q$d\E could not be read as JSON .*: b\.json\.\z/,
        'naming the file';
};

subtest 'warm_cache fills the cache without returning anything' => sub {
    my $d = fresh_dir();
    put($d, $_) for qw(a b);
    Exec::Registry::warm_cache(registry_dir => $d);
    my ($r, $l) = reads_of(sub { list($d) });
    is_deeply $r, [], 'list_agents after warm_cache reads no record';
    is_deeply names($l), [qw(a b)], 'and returns them';
    is Exec::Registry::warm_cache(registry_dir => "$TMP/none"), undef, 'a missing registry: nothing, no die';
};

subtest 'resolve_dispatch: the long-list path gives the short path\'s results' => sub {
    my $d = fresh_dir();
    my @names = map { sprintf 'h%03d', $_ } 1 .. 300;
    put($d, $_, ($_ eq 'h002' ? (port => 7500) : ()), ($_ eq 'h003' ? (lookup_by => 'ip') : ())) for @names;
    open my $fh, '>', "$d/h004.json" or die;
    print $fh 'not json';
    close $fh;
    my @refs = ((grep { $_ ne 'h004' } @names), 'h001:7600');
    my $long = Exec::Registry::resolve_dispatch(\@refs, registry_dir => $d);
    my %short = map { my $r = Exec::Registry::resolve_dispatch([$_], registry_dir => $d);
                      ($_ => $r->{hosts}[0]) } @refs;
    ok $long->{ok}, 'resolved';
    is_deeply $long->{hosts}, [ map { $short{$_} } @refs ], 'each target as resolved one by one';
    is $short{h002}{target}, 'h002:7500', 'a stored port';
    is $short{h003}{target}, '10.0.0.1', 'lookup_by ip';
    is $short{'h001:7600'}{target}, 'h001:7600', 'a port given';

    my $bad = Exec::Registry::resolve_dispatch([ @refs, 'h004', 'nope' ], registry_dir => $d);
    is_deeply $bad, { ok => 0, unknown => [qw(h004 nope)] },
        'a record that does not decode, and a name not registered: unknown, as one by one';
    is_deeply Exec::Registry::resolve_dispatch(['h004'], registry_dir => $d), { ok => 0, unknown => ['h004'] },
        'the short path agrees';

    SKIP: {
        skip 'running as root: permissions are not enforced', 2 if $> == 0;
        # Changed (chmod) a second after the records were read, as a record
        # written some time ago and read from the cache would be.
        Time::HiRes::sleep(1.1);
        chmod 0000, "$d/h005.json" or die;
        my $l = Exec::Registry::resolve_dispatch(\@refs, registry_dir => $d);
        my $s = Exec::Registry::resolve_dispatch(['h005'], registry_dir => $d);
        chmod 0644, "$d/h005.json";
        like $l->{unreadable}, qr/h005\.json/, 'a record this user cannot read: unreadable, naming it';
        is_deeply $l, $s, 'as one by one';
    }
};

done_testing;
