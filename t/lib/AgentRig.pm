package AgentRig;
# A throwaway real agent for the serve-loop tests: its own CA, agent cert,
# trusted and untrusted client certs, a rogue CA, and an agent process started
# from bin/ctrl-exec-agent on a loopback port. The agent's stderr (where
# Exec::Log writes when syslog is not open) is captured so tests can read the
# log. Needs openssl; callers skip when rig() returns undef.

use strict;
use warnings;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use IO::Socket::INET;
use Socket     ();
use IO::Socket::SSL;
use POSIX      qw(WNOHANG);
use Time::HiRes qw(sleep time);

# Agents are started with ChildGuard, so a test that dies leaves none behind.
use ChildGuard ();

sub available { return system('openssl version >/dev/null 2>&1') == 0 }

sub _sh {
    my @cmd = @_;
    system(@cmd) == 0 or die "failed: @cmd\n";
}

sub _free_port {
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
        or die "no free port: $!";
    my $p = $s->sockport;
    close $s;
    return $p;
}

# The rig's port, and a socket that holds it for the rig's lifetime: bound with
# SO_REUSEADDR and never listening, so each agent the rig starts can still bind
# it (with ReuseAddr, as the agent does), but no other socket on the host can
# take it - not a bind, and not the kernel choosing it as the local port of an
# outbound connection - in the gap between one agent and the next. Without it
# such a connection made a restarted agent fail with "Address already in use"
# (T-167). Close-on-exec, so the agent does not inherit it.
sub _reserved_port {
    my $s = IO::Socket::INET->new(Proto => 'tcp') or die "socket: $!";
    setsockopt($s, Socket::SOL_SOCKET(), Socket::SO_REUSEADDR(), 1) or die "setsockopt: $!";
    bind($s, Socket::pack_sockaddr_in(0, Socket::inet_aton('127.0.0.1'))) or die "no free port: $!";
    return ($s->sockport, $s);
}

sub _slurp {
    my ($p) = @_;
    open my $fh, '<', $p or return '';
    local $/;
    return scalar <$fh>;
}

sub _make_ca {
    my ($dir, $name, $cn) = @_;
    $cn //= $name;
    _sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
      . "-keyout $dir/$name.key -out $dir/$name.crt -subj /CN=$cn -days 2 2>/dev/null");
}

# SHA-256 fingerprint of a cert file: 64 lowercase hex characters.
sub fingerprint {
    my ($path) = @_;
    my $out = `openssl x509 -noout -fingerprint -sha256 -in $path 2>/dev/null`;
    $out =~ /=\s*([0-9A-Fa-f:]+)/ or die "no fingerprint for $path\n";
    (my $f = lc $1) =~ s/://g;
    return $f;
}

# 1 when the openssl on PATH is the 1.1 (or older) line.
sub openssl_11 { return `openssl version 2>/dev/null` =~ /\AOpenSSL (?:0|1)\./ ? 1 : 0 }

# Key identifier lines for a leaf's extfile. By default the leaf carries Subject
# and Authority Key Identifiers, as every certificate Exec::CA issues from 0.14
# does. They matter once a bundle holds two CAs with one subject name: OpenSSL
# (1.1 and 3 alike) takes as the issuer the first CA of that name whose key
# identifier the AKI does not contradict, so a leaf without an AKI is checked
# against the first same-named CA, and fails its signature when another one
# issued it. `openssl x509 -req` adds the identifiers itself on OpenSSL 3 and
# never on 1.1 (T-067), so they are asked for explicitly. With $aki false the
# leaf has none on either, as 0.13.2 and earlier issued them on a 1.1 host.
sub key_id_ext {
    my ($aki) = @_;
    return "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n" if $aki;
    return openssl_11() ? '' : "subjectKeyIdentifier=none\nauthorityKeyIdentifier=none\n";
}

# _make_leaf($dir, $ca, $name, $serial, aki => 0): see key_id_ext.
sub _make_leaf {
    my ($dir, $ca, $name, $serial, %o) = @_;
    open my $x, '>', "$dir/$name.ext" or die;
    print $x "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n",
        key_id_ext($o{aki} // 1);
    close $x;
    _sh("openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
      . "-keyout $dir/$name.key -out $dir/$name.csr -subj /CN=$name 2>/dev/null");
    _sh("openssl x509 -req -in $dir/$name.csr -CA $dir/$ca.crt -CAkey $dir/$ca.key "
      . "-set_serial $serial -out $dir/$name.crt -days 2 -extfile $dir/$name.ext 2>/dev/null");
}

# new(extra_conf => "key = value\n...", allowlist => "name = /path\n",
#     second_ca => 1, aki => 0)
#
# second_ca: the agent's CA file is a bundle of 'ca' and 'ca2' (a second
# dispatcher CA with the SAME subject name as 'ca', as two CAs made with the
# defaults have), 'd2' is a dispatcher certificate from ca2 (serial 2002, in
# the map as d2), and 'evil' is a ca2 certificate carrying the serial of
# 'trusted' (1002). The map is written in the issuer-keyed form.
#
# aki => 0: every leaf is issued without key identifiers (key_id_ext), as a
# pre-0.14 dispatcher on an OpenSSL 1.1 host issued them.
sub new {
    my ($class, %o) = @_;
    my $dir = ChildGuard::dir(tempdir(CLEANUP => 1));
    my @aki = (aki => $o{aki} // 1);
    _make_ca($dir, 'ca');
    _make_ca($dir, 'rogue-ca');
    _make_leaf($dir, 'ca', 'agent',     1001, @aki);
    _make_leaf($dir, 'ca', 'trusted',   1002, @aki);   # in the trusted-dispatcher map
    _make_leaf($dir, 'ca', 'untrusted', 1003, @aki);   # CA-signed, not paired
    _make_leaf($dir, 'rogue-ca', 'rogue', 1004, @aki); # fails the agent's handshake

    my $ca_file = "$dir/ca.crt";
    open my $t, '>', "$dir/dispatchers" or die;
    if ($o{second_ca}) {
        _make_ca($dir, 'ca2', 'ca');
        _make_leaf($dir, 'ca2', 'd2',   2002, @aki);
        _make_leaf($dir, 'ca2', 'evil', 1002, @aki);
        $ca_file = "$dir/bundle.crt";
        system("cat $dir/ca.crt $dir/ca2.crt > $ca_file") == 0 or die;
        my ($f1, $f2) = (fingerprint("$dir/ca.crt"), fingerprint("$dir/ca2.crt"));
        print $t "$f1 3ea test-dispatcher\n";     # 0x3ea == 1002
        print $t "$f2 7d2 d2\n";                  # 0x7d2 == 2002
    }
    else {
        print $t "3ea test-dispatcher\n";         # 0x3ea == 1002, pre-0.14 form
    }
    close $t;

    my ($port, $reserve) = _reserved_port();
    my $self = bless {
        dir => $dir, port => $port, reserve => $reserve, log => "$dir/agent.log",
        conf => "$dir/agent.conf", allow => "$dir/scripts.conf", pid => undef,
        ca_file => $ca_file, owner => $$,
    }, $class;
    $self->set_conf($o{extra_conf} // '');
    open my $a, '>', $self->{allow} or die;
    print $a $o{allowlist} // '';
    close $a;
    return $self;
}

# (Re)write agent.conf: the fixed rig keys, then $extra (top-level keys), then
# $profiles (sections).
sub set_conf {
    my ($self, $extra, $profiles) = @_;
    my $d = $self->{dir};
    $profiles //= "[profile default]\n";
    open my $c, '>', $self->{conf} or die;
    print $c <<"END";
port = $self->{port}
cert = $d/agent.crt
key  = $d/agent.key
ca   = $self->{ca_file}
trusted_dispatchers_path = $d/dispatchers
revoked_serials = $d/revoked
async_runs_dir = $d/runs
cert_staging_path = $d/agent.crt.staged
$extra
$profiles
END
    close $c;
}

sub start {
    my ($self) = @_;
    my $pid = ChildGuard::guarded_fork() // die "fork: $!";
    if ($pid == 0) {
        open STDERR, '>>', $self->{log} or die;
        open STDOUT, '>>', $self->{log} or die;
        exec $^X, "-I$Bin/../lib", "-I$Bin/lib", '-MNoSyslog', '-MTrustSeam', @{ $self->{preload} // [] }, "$Bin/../bin/ctrl-exec-agent",
            '--config', $self->{conf}, '--allowlist', $self->{allow}, 'serve'
            or die "exec: $!";
    }
    $self->{pid} = $pid;
    my $deadline = time + 15;
    while (time < $deadline) {
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $self->{port});
        if ($s) { close $s; return 1 }
        return 0 if waitpid($pid, WNOHANG) > 0;
        sleep 0.1;
    }
    return 0;
}

sub hup { my ($self) = @_; kill 'HUP', $self->{pid}; }

sub stop {
    my ($self) = @_;
    return unless $self->{pid};
    # A forked child of the test (Engine::_fan_out's workers) ends with exit,
    # so it destroys its copy of the rig too: only the test stops the agent.
    return unless $$ == ($self->{owner} // $$);
    kill 'TERM', $self->{pid};
    waitpid($self->{pid}, 0);
    $self->{pid} = undef;
}

sub alive { my ($self) = @_; return $self->{pid} && kill 0, $self->{pid} }

sub log_text { return _slurp($_[0]{log}) }

# Wait until the log matches $re (counting from byte offset $from); returns the
# matching text or undef after $secs.
sub wait_log {
    my ($self, $re, $secs, $from) = @_;
    my $deadline = time + ($secs // 5);
    while (time < $deadline) {
        my $t = substr($self->log_text, $from // 0);
        return $t if $t =~ $re;
        sleep 0.05;
    }
    return undef;
}

sub log_len { return length $_[0]->log_text }

# request(as => 'trusted'|'untrusted'|'rogue', from => '127.0.0.x')
# Returns the HTTP status code, or undef when the handshake or read failed
# (no HTTP reply: the agent dropped or rejected the connection).
sub request {
    my ($self, %o) = @_;
    my $as = $o{as} // 'trusted';
    my $d  = $self->{dir};
    local $SIG{PIPE} = 'IGNORE';   # the agent may close on us mid-write
    my $c = IO::Socket::SSL->new(
        PeerAddr        => '127.0.0.1',
        PeerPort        => $self->{port},
        ($o{from} ? (LocalAddr => $o{from}) : ()),
        SSL_cert_file   => "$d/$as.crt",
        SSL_key_file    => "$d/$as.key",
        SSL_ca_file     => "$d/ca.crt",
        SSL_verify_mode => SSL_VERIFY_NONE,
        Timeout         => 15,
    ) or return undef;
    my $body = '{}';
    print $c "POST /ping HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    my $line = <$c>;
    close $c;
    return undef unless defined $line && $line =~ m{^HTTP/\S+\s+(\d+)};
    return $1 + 0;
}

# call($method, $path, $body, as => ...): one request as a dispatcher.
# Returns (status, response body), or () when there was no HTTP reply.
sub call {
    my ($self, $method, $path, $body, %o) = @_;
    my $as = $o{as} // 'trusted';
    my $d  = $self->{dir};
    local $SIG{PIPE} = 'IGNORE';
    my $c = IO::Socket::SSL->new(
        PeerAddr        => '127.0.0.1',
        PeerPort        => $self->{port},
        SSL_cert_file   => "$d/$as.crt",
        SSL_key_file    => "$d/$as.key",
        SSL_ca_file     => "$d/ca.crt",
        SSL_verify_mode => SSL_VERIFY_NONE,
        Timeout         => 15,
    ) or return;
    $body //= '';
    print $c "$method $path HTTP/1.0\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    local $/;
    my $resp = <$c> // '';
    close $c;
    return unless $resp =~ m{^HTTP/\S+\s+(\d+)};
    my $status = $1 + 0;
    $resp =~ s/\A.*?\r\n\r\n//s;
    return ($status, $resp);
}

# A TCP connection that never speaks TLS, held open; returns the socket.
sub silent_connect {
    my ($self, %o) = @_;
    return IO::Socket::INET->new(
        PeerAddr => '127.0.0.1', PeerPort => $self->{port},
        ($o{from} ? (LocalAddr => $o{from}) : ()),
    );
}

sub DESTROY { $_[0]->stop }

1;
