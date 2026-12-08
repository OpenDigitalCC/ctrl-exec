#!/usr/bin/perl
# t/dispatcher-config.t
#
# Error-path tests for Exec::DispatcherConfig::load_config, the flat INI loader
# shared by ctrl-exec-dispatcher and ctrl-exec-api. Its safety property is
# fail-closed on a missing required key: a config without cert/key/ca must not
# load. That contract was previously unpinned.

use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempfile tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib";

use Exec::DispatcherConfig qw();

sub write_conf {
    my ($body) = @_;
    my ($fh, $path) = tempfile(UNLINK => 1, SUFFIX => '.conf');
    print $fh $body;
    close $fh;
    return $path;
}

subtest 'load_config: parses keys and ignores comments/blanks' => sub {
    my $path = write_conf(<<'CONF');
# a comment
cert = /etc/ctrl-exec-dispatcher/dispatcher.crt
key  = /etc/ctrl-exec-dispatcher/dispatcher.key

ca   = /etc/ctrl-exec-dispatcher/ca.crt
dispatcher_id = disp-1
CONF
    my $c = Exec::DispatcherConfig::load_config($path);
    is $c->{cert}, '/etc/ctrl-exec-dispatcher/dispatcher.crt', 'cert parsed';
    is $c->{key},  '/etc/ctrl-exec-dispatcher/dispatcher.key', 'key parsed';
    is $c->{ca},   '/etc/ctrl-exec-dispatcher/ca.crt',         'ca parsed';
    is $c->{dispatcher_id}, 'disp-1',               'extra key parsed';
};

subtest 'load_config: dies when a required key is missing' => sub {
    my $path = write_conf("cert = /c\nkey = /k\n");   # no ca
    eval { Exec::DispatcherConfig::load_config($path) };
    like $@, qr/Missing 'ca'/, 'missing ca is fail-closed with a clear message';
};

subtest 'load_config: dies when the file cannot be opened' => sub {
    my $dir = tempdir(CLEANUP => 1);
    eval { Exec::DispatcherConfig::load_config("$dir/does-not-exist.conf") };
    like $@, qr/Cannot open config/, 'unreadable config dies';
};

# T-161: a line the loader does not read is an error, not a setting that is off.
subtest "load_config: a line in a shape the loader does not read is refused" => sub {
    my $req = "cert = /c\nkey = /k\nca = /a\n";
    for my $t ([ "  tls_require_pq = yes\n", 4, qr/an indented line is not read/, "indented" ],
               [ "\ttls_require_pq = yes\n", 4, qr/an indented line is not read/, "tab-indented" ],
               [ "[section]\n",              4, qr/has no \[sections\]/,           "a section header" ],
               [ "tls_require_pq yes\n",     4, qr/malformed line \(expected 'key = value'\): tls_require_pq yes/, "no equals sign" ],
               [ "tls-require-pq = yes\n",   4, qr/malformed line/,                   "a key with a hyphen" ]) {
        my ($text, $line, $re, $what) = @$t;
        my $path = write_conf($req . $text);
        my $c = eval { Exec::DispatcherConfig::load_config($path) };
        ok !$c, "$what: refused";
        like $@, qr/^\Q'$path' line $line: \E/, "$what: names file and line";
        like $@, $re, "$what: says why";
    }
    # What was read before is still read.
    my $path = write_conf("# c\n\n   \n  # indented comment\n$req" . "empty =\ntls_require_pq = yes\r\nport_x=5\n");
    my $c = eval { Exec::DispatcherConfig::load_config($path) };
    ok $c, "comments, blank lines, an indented comment, an empty value and CRLF still load" or diag $@;
    is $c->{tls_require_pq}, "yes", "CRLF value trimmed";
    ok !exists $c->{empty}, "an empty value is unset, as before";
    is $c->{port_x}, 5, "no spaces around = is fine";
    # The shipped example loads.
    my $ex = "$Bin/../etc/ctrl-exec.conf.example";
    my $e = eval { Exec::DispatcherConfig::load_config($ex) };
    ok $e || $@ =~ /Missing/, "the shipped example has no refused line" or diag $@;
};

done_testing;
