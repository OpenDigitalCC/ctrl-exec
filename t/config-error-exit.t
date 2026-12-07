#!/usr/bin/perl
# config-error-exit.t
#
# A configuration error must NOT make the agent die with a generic exception and
# let systemd respawn it forever (the "restart counter is at 134" symptom that
# buries the real error). serve must print a clear configuration error naming the
# file, and exit EX_CONFIG (78) - which the unit lists in
# RestartPreventExitStatus, so systemd reports one failure instead of a loop.

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);

my $bin = 'bin/ctrl-exec-agent';
plan skip_all => "$bin not found" unless -e $bin;

my $dir = tempdir(CLEANUP => 1);

# A base agent.conf with valid syntax; cert/key/ca must not exist - config
# loading/validation runs before the not-paired (cert-present) check. They are
# under the test's own directory, so nothing on the host can supply them.
my $base = "port = 7443\ncert = $dir/missing\nkey = $dir/missing\nca = $dir/missing\n";

sub run_serve {
    my ($agent_conf, $scripts_conf) = @_;
    my $ac = "$dir/agent.conf";
    my $sc = "$dir/scripts.conf";
    open my $f, '>', $ac or die $!; print $f $agent_conf; close $f;
    open my $g, '>', $sc or die $!; print $g $scripts_conf; close $g;
    my $out = `$^X -Ilib $bin serve --config $ac --allowlist $sc 2>&1`;
    return ($? >> 8, $out);
}

subtest 'invalid capability -> exit 78 with a clear message, not a loop' => sub {
    my ($code, $out) = run_serve(
        $base . "[profile p]\ncaps = CAP_CHOWN  # inline note\n",
        "s = /srv/x.sh profile=p\n");
    is $code, 78, 'exits EX_CONFIG (78), so systemd does not respawn-loop';
    like $out, qr/configuration error/i, 'frames it as a configuration error';
    like $out, qr/invalid capability/,   'names the specific problem';
    like $out, qr/\Q$dir\E/,             'names the offending config file';
};

# T-059: an undefined profile skips only that script; it is not a
# configuration error (serve then stops only because the rig is not paired).
subtest 'undefined profile -> that script is skipped, not a configuration error' => sub {
    my ($code, $out) = run_serve($base, "s = /srv/x.sh profile=ghost\n");
    unlike $out, qr/configuration error/i, 'not a configuration error';
    like $out, qr/skipping 's' - profile 'ghost' is not defined in agent\.conf/,
        'the entry is skipped with the reason';
    like $out, qr/not been paired/, 'start-up goes on to the next check';
};

# T-161: a key that is not a profile key, and an unknown section, stop the agent
# the way every agent.conf error does: exit 78, the file and line printed.
subtest "T-161: a top-level key after a [profile] header -> exit 78 naming the line" => sub {
    my ($code, $out) = run_serve($base . "[profile main]\nrun_as = nobody\ntls_require_pq = yes\n",
                                  "s = /srv/x.sh profile=main\n");
    is $code, 78, "exits EX_CONFIG (78)";
    like $out, qr/configuration error/i, "framed as a configuration error";
    like $out, qr{\Q$dir\E/agent\.conf' line 7: 'tls_require_pq' is a top-level setting, not a \[profile main\] key: move it above the first \[section\]},
        "names file, line, key, section and the fix";
};

subtest "T-161: an unknown section -> exit 78 naming the line" => sub {
    my ($code, $out) = run_serve($base . "[profile main]\nrun_as = nobody\n[extras]\nfoo = bar\n",
                                  "s = /srv/x.sh profile=main\n");
    is $code, 78, "exits EX_CONFIG (78)";
    like $out, qr/line 7: unknown section \[extras\]; agent\.conf may hold \[tags\], \[profile NAME\]/, "names the line and the sections";
};

# self-check and doctor print the same message (not only an exit status), so the
# line is found before the agent is restarted on the new version.
subtest "T-161: self-check and doctor name the line" => sub {
    my $ac = "$dir/agent.conf";
    open my $f, ">", $ac or die $!;
    print $f $base . "[profile main]\nrun_as = nobody\ntls_require_pq = yes\n"; close $f;
    open my $g, ">", "$dir/scripts.conf" or die $!; close $g;
    my $sc = `$^X -Ilib $bin self-check --config $ac --allowlist $dir/scripts.conf 2>&1`;
    isnt $? >> 8, 0, "self-check fails";
    like $sc, qr/line 7: 'tls_require_pq' is a top-level setting/, "self-check prints the line";
    my $dr = `$^X -Ilib $bin doctor --config $ac --allowlist $dir/scripts.conf 2>&1`;
    isnt $? >> 8, 0, "doctor reports a problem";
    like $dr, qr/line 7: 'tls_require_pq' is a top-level setting/, "doctor prints the line";
};

done_testing;
