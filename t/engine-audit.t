#!/usr/bin/perl
# t/engine-audit.t  (T-123)
#
# The dispatcher side of the capability audit: Exec::Engine::audit_all asks each
# host's GET /audit; an agent without the endpoint (404) is 'unsupported', one
# that refuses (403) is 'denied', a transport failure is 'error' - none of them
# stops the audit of the other hosts. audit_summary counts the hosts and lists
# the runnable entries that run as root or keep capabilities. `ced audit`
# prints a host x script table and that summary.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use HTTP::Response;
use JSON qw(encode_json);

use Exec::Engine ();
use Exec::Log    ();

{ no warnings 'redefine'; *Exec::Log::log_action = sub { }; }

{
    package MockUA;
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub get { my ($s, $url) = @_; $s->{on_get}->($url) }
}

sub _resp {
    my ($code, $msg, $body) = @_;
    return HTTP::Response->new($code, $msg, [ 'Content-Type' => 'application/json' ], $body);
}

my %AGENT = (
    'agent-01' => _resp(200, 'OK', encode_json({
        status => 'ok', host => 'agent-01', version => '0.14.13', agent_user => 'ctrl-exec-agent',
        executor => JSON::true, executor_available => JSON::true, script_ownership => 'warn',
        scripts => [
            { name => 'backup', decision => 'allow', user => 'nobody', caps => [], writable => [],
              nnp => JSON::true, input => 'context', output => 'stored' },
            { name => 'deploy-cert', defined_in => '/etc/ctrl-exec-agent/scripts.d/certs.conf', decision => 'allow', user => 'root', caps => ['CAP_CHOWN'],
              writable => ['/etc/ssl'], nnp => JSON::false, input => 'context', output => 'stored' },
            { name => 'netfix', decision => 'allow', user => 'www-data', caps => ['CAP_NET_ADMIN'],
              writable => [], nnp => JSON::true, input => 'fields', output => 'confidential' },
            { name => 'stray', decision => 'deny', reason => 'not-in-script-dirs' },
        ],
    })),
    'agent-02' => _resp(404, 'Not Found', '{"error":"not found"}'),
    'agent-03' => _resp(403, 'Forbidden', '{"error":"not authorised"}'),
    'agent-04' => _resp(500, 'Can\'t connect to agent-04:7443 (Connection refused)', ''),
    'agent-05' => _resp(200, 'OK', encode_json({
        status => 'ok', host => 'agent-05', version => '0.14.13', agent_user => 'ctrl-exec-agent',
        executor => JSON::false, script_ownership => 'warn',
        scripts => [ { name => 'uptime', decision => 'allow', user => 'ctrl-exec-agent',
                       caps => [], writable => [], nnp => undef, input => 'context', output => 'stored' } ],
    })),
);

no warnings 'redefine';
local *Exec::Engine::_build_ua = sub {
    MockUA->new(on_get => sub ($url) {
        my ($h, $path) = $url =~ m{^https://([^:/]+):\d+(/\S*)$};
        return _resp(404, 'Not Found', '{}') unless $path eq '/audit';
        return $AGENT{$h};
    });
};

my $results = Exec::Engine::audit_all(hosts => [sort keys %AGENT], config => {});
my %by = map { $_->{host} => $_ } @$results;

subtest 'audit_all: one result per host, by status' => sub {
    is scalar @$results, 5, 'every host answered';
    is $by{'agent-01'}{status}, 'ok', 'ok';
    is scalar @{ $by{'agent-01'}{scripts} }, 4, 'scripts carried through';
    is $by{'agent-02'}{status}, 'unsupported', 'no /audit (404): unsupported';
    like $by{'agent-02'}{error}, qr/no \/audit endpoint/, '... and says so';
    is $by{'agent-03'}{status}, 'denied', '403: denied';
    like $by{'agent-03'}{error}, qr/not authorised/, '... with the agent reason';
    is $by{'agent-04'}{status}, 'error', 'transport failure: error';
    like $by{'agent-04'}{error}, qr/connection refused/, '... classified';
};

my $s = Exec::Engine::audit_summary($results);

subtest 'audit_summary' => sub {
    is $s->{hosts}, 5, 'hosts';
    is $s->{ok}, 2, 'audited';
    is_deeply $s->{unsupported}, ['agent-02'], 'unsupported';
    is_deeply $s->{denied}, ['agent-03'], 'denied';
    is_deeply $s->{error}, ['agent-04'], 'error';
    is $s->{scripts}, 5, 'scripts';
    is $s->{allowed}, 4, 'runnable (the DENY is not)';
    is_deeply $s->{root}, [{ host => 'agent-01', script => 'deploy-cert', caps => ['CAP_CHOWN'] }],
        'root entries';
    is_deeply $s->{caps}, [{ host => 'agent-01', script => 'netfix', user => 'www-data',
                             caps => ['CAP_NET_ADMIN'] }], 'capability entries (not root)';
    is_deeply $s->{no_executor}, ['agent-05'], 'hosts without the executor';
};

subtest 'ced audit: text table and summary' => sub {
    {
        local $SIG{__WARN__} = sub {};
        local @ARGV;
        do "$Bin/../bin/ctrl-exec-dispatcher" or die "load: $@";
    }
    my $out = '';
    {
        open my $fh, '>', \$out or die;
        my $old = select $fh;
        main::_format_audit($results, $s);
        select $old;
    }
    like $out, qr/^agent-01\s+deploy-cert\s+root\s+CAP_CHOWN\s+\/etc\/ssl\s+no\s+context\s+stored\s+\/etc\/ctrl-exec-agent\/scripts.d\/certs.conf$/m,
        'a root entry row';
    like $out, qr/^agent-01\s+backup\s+nobody\s+-\s+any\s+yes\s+context\s+stored\s+-$/m, 'unconfined writable reads "any"';
    like $out, qr/^agent-01\s+stray\s+DENY not-in-script-dirs$/m, 'a DENY row with the reason';
    like $out, qr/^agent-02\s+\(unsupported: the agent has no \/audit endpoint/m, 'old agent reported';
    like $out, qr/^agent-05: .*no executor: every script runs as ctrl-exec-agent/m,
        'no-executor host stated';
    like $out, qr/^Runs as root: 1\n\s+agent-01\s+deploy-cert\s+caps CAP_CHOWN$/m, 'root summary';
    like $out, qr/^agent-03\s+\(denied: the agent refused the audit/m, 'a refusing agent reads "denied"';
    like $out, qr/^5 host\(s\): 2 audited, 1 without \/audit, 1 denied, 1 failed;/m,
        'the counts say "denied"';
    unlike $out, qr/\brefused;|\d+ refused/, 'no "refused" count';
    like $out, qr/^Keeps capabilities \(not root\): 1$/m, 'capability summary';
};

done_testing;
