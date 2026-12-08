#!/usr/bin/perl
# T-157: a peer that abandons a connection must not kill a long-lived TLS
# listener. The handshake runs in the listener's own process; a write to a peer
# that has gone raised SIGPIPE, whose default action ended the process.
#
# Real: the agent (t/lib/AgentRig.pm), the API's TLS listener
# (Exec::API::run) and the pairing listener (Exec::Pairing::run_pairing_mode),
# each started in its own process and abandoned 20 times at every stage; a real
# request afterwards. A script run through the agent sees SIGPIPE at default.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use IO::Socket::INET;
use IO::Socket::SSL;
use POSIX qw(WNOHANG);
use JSON::PP qw(decode_json);
use Time::HiRes qw(sleep);
use ChildGuard ();
require AgentRig;
plan skip_all => 'openssl not available' unless AgentRig::available();
require Exec::API;
require Exec::Pairing;

my $N = 20;
my $tmp = ChildGuard::dir(tempdir(CLEANUP => 1));

my $rig = AgentRig->new(extra_conf => "rate_limit_disable = 1\n");
my $d   = $rig->{dir};
open my $sh, '>', "$d/sigcheck.sh" or die;
print $sh "#!/bin/sh\ngrep '^SigIgn' /proc/\$\$/status\n";
close $sh;
chmod 0755, "$d/sigcheck.sh";
$rig->set_conf("rate_limit_disable = 1\nscript_dirs = $d\n");
open my $al, '>', $rig->{allow} or die;
print $al "sigcheck = $d/sigcheck.sh\n";
close $al;
ok $rig->start, 'agent started' or BAIL_OUT($rig->log_text);

# One abandoned connection per stage. $cert/$key: a client certificate to use
# (undef: none); $ca unused (verification off on our side).
my %STAGE = (
    'TCP connect, then close' => sub {
        my ($port) = @_;
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port) or return;
        close $s;
    },
    'close in the middle of the ClientHello' => sub {
        my ($port) = @_;
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port) or return;
        # A TLS record header announcing 512 bytes of handshake, 24 sent.
        syswrite $s, "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" . ("\x41" x 13);
        close $s;
    },
    'handshake with no client certificate, close at once' => sub {
        my ($port) = @_;
        local $SIG{PIPE} = 'IGNORE';
        my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $port,
            SSL_verify_mode => SSL_VERIFY_NONE) or return;
        $c->close(SSL_no_shutdown => 1);
    },
    'handshake with a valid client certificate, close before a request' => sub {
        my ($port, $cert, $key) = @_;
        local $SIG{PIPE} = 'IGNORE';
        my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $port,
            SSL_verify_mode => SSL_VERIFY_NONE,
            ($cert ? (SSL_cert_file => $cert, SSL_key_file => $key) : ())) or return;
        $c->close(SSL_no_shutdown => 1);
    },
    'request sent, close before the reply' => sub {
        my ($port, $cert, $key, $req) = @_;
        local $SIG{PIPE} = 'IGNORE';
        my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $port,
            SSL_verify_mode => SSL_VERIFY_NONE,
            ($cert ? (SSL_cert_file => $cert, SSL_key_file => $key) : ())) or return;
        print $c $req;
        $c->close(SSL_no_shutdown => 1);
    },
);
my @ORDER = ('TCP connect, then close', 'close in the middle of the ClientHello',
    'handshake with no client certificate, close at once',
    'handshake with a valid client certificate, close before a request',
    'request sent, close before the reply');

# Abandon $N connections at each stage; the listener (pid $pid_of->()) must
# still be running after every stage.
sub abandon_all {
    my ($label, $port, $running, $cert, $key, $req) = @_;
    for my $stage (@ORDER) {
        $STAGE{$stage}->($port, $cert, $key, $req) for 1 .. $N;
        sleep 0.3;
        ok $running->(), "$label: still running after $N x '$stage'";
    }
}

sub running_pid { my $pid = shift; return sub { waitpid($pid, WNOHANG) == 0 } }

subtest 'agent' => sub {
    abandon_all('agent', $rig->{port}, running_pid($rig->{pid}),
        "$d/trusted.crt", "$d/trusted.key",
        "POST /ping HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}");
    is $rig->request, 200, 'a real request is still answered';
};

subtest 'a script run through the agent sees SIGPIPE at default' => sub {
    my ($status, $body) = $rig->call(POST => '/run',
        encode_json_({ script => 'sigcheck', args => [], reqid => 'r1' }));
    my $r = eval { decode_json($body // '') } // {};
    is $status, 200, 'the script ran' or diag $rig->log_text;
    my ($mask) = ($r->{stdout} // '') =~ /SigIgn:\s*([0-9a-f]+)/;
    ok defined $mask, 'the script reported its ignored-signal mask' or diag explain $r;
    is((hex($mask // 'ffff') & 0x1000), 0, 'SIGPIPE (bit 13 of SigIgn) is not ignored in the script');
};
sub encode_json_ { JSON::PP->new->encode($_[0]) }

# Listeners started in their own process.
sub in_child {
    my ($code, $out) = @_;
    my $pid = ChildGuard::guarded_fork() // die "fork: $!";
    if (!$pid) {
        open STDOUT, '>', $out or POSIX::_exit(2);
        open STDERR, '>&', \*STDOUT;
        eval { $code->(); 1 } or print "died: $@";
        POSIX::_exit(0);
    }
    return $pid;
}
sub free_port {
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1) or die;
    my $p = $s->sockport; close $s; return $p;
}
sub wait_port {
    my ($port, $pid) = @_;
    for (1 .. 100) {
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port);
        if ($s) { close $s; return 1 }
        return 0 if waitpid($pid, WNOHANG) == $pid;
        sleep 0.1;
    }
    return 0;
}
sub tls_health {
    my ($port) = @_;
    local $SIG{PIPE} = 'IGNORE';
    my $c = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => $port,
        SSL_verify_mode => SSL_VERIFY_NONE) or return;
    print $c "GET /health HTTP/1.0\r\n\r\n";
    my $l = <$c>;
    return ($l // '') =~ m{^HTTP/\S+\s+(\d+)} ? $1 + 0 : undef;
}

subtest 'API TLS listener' => sub {
    my $aport = free_port();
    my $hook = "$tmp/hook.sh";
    open my $h, '>', $hook or die; print $h "#!/bin/sh\nexit 0\n"; close $h; chmod 0755, $hook;
    my $apid = in_child(sub {
        Exec::API::run(config => { cert => 'x', key => 'x', ca => 'x', api_auth_default => 'allow',
            api_port => $aport, api_tls_cert => "$d/agent.crt", api_tls_key => "$d/agent.key",
            auth_hook => $hook });
    }, "$tmp/api.out");
    ok wait_port($aport, $apid), 'API started' or diag `cat $tmp/api.out`;
    is tls_health($aport), 200, 'GET /health over TLS before';
    abandon_all('API', $aport, running_pid($apid), undef, undef,
        "GET /health HTTP/1.0\r\n\r\n");
    is tls_health($aport), 200, 'GET /health over TLS is still answered';
    kill 'TERM', $apid; waitpid($apid, 0);
};

subtest 'pairing listener' => sub {
    my $pport = free_port();
    my $ppid = in_child(sub {
        Exec::Pairing::run_pairing_mode(cert => "$d/agent.crt", key => "$d/agent.key",
            port => $pport, bind => '127.0.0.1', ca_dir => $d, pairing_dir => "$tmp/pairing",
            timeout => 300, log_fn => sub { }, rate_limit => { disabled => 1 });
    }, "$tmp/pairing.out");
    ok wait_port($pport, $ppid), 'pairing listener started' or diag `cat $tmp/pairing.out`;
    abandon_all('pairing', $pport, running_pid($ppid), undef, undef, "GARBAGE\r\n\r\n");
    require Exec::TLS;
    ok Exec::TLS::read_served_cert('127.0.0.1', $pport), 'a handshake with the pairing listener still works';
    kill 'TERM', $ppid; waitpid($ppid, 0);
};

done_testing;
