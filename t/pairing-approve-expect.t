#!/usr/bin/perl
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";

use File::Temp qw();
use JSON qw();
use Exec::CA qw();
use Exec::Pairing qw();
use Exec::Registry qw();
use Exec::Agent::AgentPairing qw();

# T-135: list-requests --json; approve --expect-name/--expect-ip/--expect-code
# (approve only if every one given matches, else nothing is approved and the
# exit status is 4); approve with no id picks the one request with a name; the
# hint after approve says the seen address may be a router's.

{
    no warnings 'redefine';
    local *main::main = sub {};
    do "$Bin/../bin/ctrl-exec-dispatcher";
    die "Could not load ctrl-exec-dispatcher: $@" if $@;
}

my $csr = Exec::Agent::AgentPairing::generate_key_and_csr(
    hostname => 'lab-1.example.com', bits => 3072)->{csr_pem};

sub rig {
    my %r = map { $_ => File::Temp::tempdir(CLEANUP => 1) } qw(ca pair reg);
    Exec::CA::generate_ca(ca_dir => $r{ca});
    Exec::CA::generate_dispatcher_cert(
        ca_dir => $r{ca}, cert => "$r{ca}/dispatcher.crt", key => "$r{ca}/dispatcher.key");
    return \%r;
}

sub queue {
    my ($r, $id, %f) = @_;
    open my $fh, '>', "$r->{pair}/$id.json" or die $!;
    print $fh JSON::encode_json({ id => $id, hostname => 'lab-1.example.com',
        ip => '10.0.0.9', source_ip => '10.0.0.9', csr => $csr, nonce => 'n',
        received => '2026-12-03T10:00:00Z', code => '123456', code_version => 2,
        name_resolves => 1, reverse_dns => '', reverse_confirmed => 0, %f });
    close $fh;
}

sub names { join ',', map { $_->{hostname} } @{ Exec::Registry::list_agents(registry_dir => $_[0]{reg}) } }

# Run mode_approve; returns exit status, stdout, stderr.
sub approve {
    my ($r, $id, %o) = @_;
    no warnings 'redefine';
    local *main::_load_config = sub { { cert => "$r->{ca}/dispatcher.crt" } };
    local *main::_resolve_dispatcher_id = sub { 'd1' };
    my ($out, $err) = ('', '');
    open my $so, '>&', \*STDOUT; open my $se, '>&', \*STDERR;
    close STDOUT; open STDOUT, '>', \$out or die;
    close STDERR; open STDERR, '>', \$err or die;
    my $rc = eval { main::mode_approve({ pairing_dir => $r->{pair}, registry_dir => $r->{reg},
        ca_dir => $r->{ca}, %o }, $id) };
    my $e = $@;
    close STDOUT; open STDOUT, '>&', $so;
    close STDERR; open STDERR, '>&', $se;
    return { rc => $rc, out => $out, err => $err . $e };
}

sub list_json {
    my ($r) = @_;
    my $out = '';
    open my $so, '>&', \*STDOUT;
    close STDOUT; open STDOUT, '>', \$out or die;
    main::mode_list_requests({ json => 1, pairing_dir => $r->{pair}, registry_dir => $r->{reg} });
    close STDOUT; open STDOUT, '>&', $so;
    return $out;
}

subtest 'list-requests --json' => sub {
    my $r = rig();
    my $empty = JSON::decode_json(list_json($r));
    is_deeply $empty, { requests => [] }, 'no requests: an empty list, still one document';

    queue($r, 'aaa111', reverse_dns => 'lab-1.lan', reverse_confirmed => 1);
    queue($r, 'bbb222', hostname => 'lab-2.example.com', source_ip => '10.0.0.10',
        ip => '192.168.1.5', code => '654321', received => '2026-12-03T10:01:00Z');
    my $raw = list_json($r);
    is scalar(() = $raw =~ /\n/g), 1, 'one line, one document';
    my $doc = JSON::decode_json($raw);
    is scalar @{ $doc->{requests} }, 2, 'every pending request';
    my ($a, $b) = @{ $doc->{requests} };
    is $a->{id}, 'aaa111', 'request id';
    is $a->{name}, 'lab-1.example.com', 'name';
    is $a->{seen_address}, '10.0.0.9', 'seen address';
    is $a->{code}, '123456', 'code';
    is $a->{code_version}, 2, 'code version';
    is $a->{received}, '2026-12-03T10:00:00Z', 'time';
    is $a->{expires}, '2026-12-03T10:10:00Z', 'expiry (600 s after)';
    is $a->{reverse_dns}, 'lab-1.lan', 'reverse DNS';
    ok $a->{reverse_confirmed}, 'confirmed';
    ok JSON::is_bool($a->{reverse_confirmed}), 'as a JSON boolean';
    is $b->{reported_address}, '192.168.1.5', 'the agent-reported address, apart from the seen one';
    is $b->{seen_address}, '10.0.0.10', 'seen address';
    is $b->{reverse_dns}, undef, 'no reverse name is null';
    is $b->{code}, '654321', 'second code';
    is_deeply $a->{replaces}, [], 'no other agent at the address';
    for my $k (qw(id name seen_address reported_address reverse_dns reverse_confirmed code
                  code_version received expires registered_by replaces keeps_certificate
                  agent_cert_fpr agent_ca_fpr)) {
        ok exists $a->{$k}, "key $k always present";
    }
    like $raw, qr/"reverse_confirmed":true/, 'true is a JSON true';
};

subtest 'check_expectations' => sub {
    my $req = { hostname => 'Lab-1.Example.com', source_ip => '10.0.0.9', code => '123456' };
    is scalar(() = Exec::Pairing::check_expectations($req)), 0, 'nothing expected, nothing differs';
    is scalar(() = Exec::Pairing::check_expectations($req, name => 'lab-1.example.com')), 0, 'name, case-insensitive';
    is scalar(() = Exec::Pairing::check_expectations($req, ip => '10.0.0.9')), 0, 'ip';
    is scalar(() = Exec::Pairing::check_expectations($req, code => '123 456')), 0, 'code, spaces ignored';
    my @m = Exec::Pairing::check_expectations($req, name => 'other', ip => '10.0.0.8', code => '000000');
    is_deeply [ map { $_->{field} } @m ], [qw(name ip code)], 'each differing field reported';
    is $m[1]{expected}, '10.0.0.8', 'expected';
    is $m[1]{seen}, '10.0.0.9', 'and seen';
};

for my $case (
    [ 'name'  => { expect_name => 'lab-1.example.com' }, { expect_name => 'lab-9.example.com' } ],
    [ 'ip'    => { expect_ip   => '10.0.0.9' },          { expect_ip   => '10.0.0.77' } ],
    [ 'code'  => { expect_code => '123456' },            { expect_code => '999999' } ],
    [ 'all three' => { expect_name => 'lab-1.example.com', expect_ip => '10.0.0.9', expect_code => '123456' },
                     { expect_name => 'lab-1.example.com', expect_ip => '10.0.0.9', expect_code => '999999' } ],
) {
    my ($what, $good, $bad) = @$case;
    subtest "approve --expect ($what)" => sub {
        my $r = rig();
        queue($r, 'aaa111');
        my $no = approve($r, 'aaa111', %$bad);
        is $no->{rc}, 4, 'mismatch: exit status 4';
        is names($r), '', 'nothing registered';
        ok -f "$r->{pair}/aaa111.json", 'request still pending';
        ok !-e "$r->{pair}/aaa111.approved", 'nothing delivered to the agent';
        like $no->{err}, qr/Not approved/, 'says so';
        my ($field) = keys %$bad;
        $field =~ s/^expect_//;
        like $no->{err}, qr/\Q$field\E:\s+expected \S+, seen \S+/, 'names the field, expected and seen'
            if $what ne 'all three';
        like $no->{err}, qr/code:\s+expected 999999, seen 123456/, 'the differing field named'
            if $what eq 'all three';
        unlike $no->{err}, qr/name:\s+expected/, 'matching fields not listed' if $what eq 'all three';
        my $yes = approve($r, 'aaa111', %$good);
        is $yes->{rc}, 0, 'match: exit status 0';
        is names($r), 'lab-1.example.com', 'registered';
        ok -f "$r->{pair}/aaa111.approved", 'approval delivered';
    };
}

subtest 'approve with no expectation is unchanged' => sub {
    my $r = rig();
    queue($r, 'aaa111');
    my $a = approve($r, 'aaa111');
    is $a->{rc}, 0, 'approved';
    like $a->{out}, qr/Approved 'lab-1\.example\.com'/, 'as before';
};

subtest 'approve by name when exactly one request has it' => sub {
    my $r = rig();
    queue($r, 'aaa111');
    queue($r, 'bbb222', hostname => 'lab-2.example.com');
    my $a = approve($r, undef, expect_name => 'lab-1.example.com', expect_code => '123456');
    is $a->{rc}, 0, 'approved by name';
    is names($r), 'lab-1.example.com', 'the right one';
    ok -f "$r->{pair}/bbb222.json" && !-e "$r->{pair}/bbb222.approved", 'the other untouched';

    my $r2 = rig();
    queue($r2, 'aaa111');
    queue($r2, 'ccc333');
    my $two = approve($r2, undef, expect_name => 'lab-1.example.com');
    is $two->{rc}, 4, 'two with the name: refused';
    like $two->{err}, qr/2 pending requests have the name/, "says there are two"; like $two->{err}, qr/aaa111/, "names one"; like $two->{err}, qr/ccc333/, "and the other";
    is names($r2), '', 'nothing approved';

    my $none = approve($r2, undef, expect_name => 'nobody.example.com');
    is $none->{rc}, 4, 'none with the name: refused';
    like $none->{err}, qr/no pending request has the name/, 'says so';

    my $bad = approve($r2, undef, expect_ip => '10.0.0.9');
    like $bad->{err}, qr/Usage/, 'no id and no name is a usage error';

    my $r3 = rig();
    queue($r3, 'aaa111');
    my $wrongip = approve($r3, undef, expect_name => 'lab-1.example.com', expect_ip => '10.9.9.9');
    is $wrongip->{rc}, 4, 'name picks it, a wrong address still refuses';
    is names($r3), '', 'nothing approved';
};

subtest 'unknown request id still fails as before' => sub {
    my $r = rig();
    my $a = approve($r, 'nope', expect_code => '123456');
    like $a->{err}, qr/No pending request 'nope'/, 'no such request';
};

subtest 'hint: the seen address may be a router' => sub {
    my $r = rig();
    queue($r, 'aaa111', source_ip => '203.0.113.5');
    my $a = approve($r, 'aaa111');
    like $a->{out}, qr/The address this request came from is 203\.0\.113\.5; behind NAT or a router\s+that is the router's address, not the agent's own\./,
        'says what the address is, and that it is the router behind NAT';
    like $a->{out}, qr/register the agent's own\s+address instead/, 'offers the agent\'s own address';
    like $a->{out}, qr/edit-agent lab-1\.example\.com --lookup-by ip --ip <agent-address>/, 'the exact form to register another address';
    unlike $a->{out}, qr/--ip 203\.0\.113\.5/, 'the seen address is not offered as the address to register';
    
};

done_testing;
