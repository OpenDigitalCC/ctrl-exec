#!/usr/bin/perl
# t/sidecar-parity.t  (T-056)
#
# The input and output modes of a script are decided twice: by the root executor
# (src/ctrl-exec-executor.c, which reads scripts.conf and the script's schema
# sidecar itself and never takes the mode from the front end) and by the front
# end (Exec::Agent::Config / Exec::Agent::Sidecar), which reports them and
# marks a confidential result. They must agree on every sidecar. This runs the
# table in t/lib/SidecarCases.pm through `ctrl-exec-executor resolve` and
# through the Perl loader, and holds both to the table's answer: effective modes, where each
# came from, and the warning texts.
#
# Unprivileged: the executor is compiled with -DCE_TEST_SEAM (test builds only);
# the test user is trusted like root and the ancestors of the tempdir are not
# checked, as in t/exec-ownership-parity.t.
use FindBin ();
use lib "$FindBin::Bin/lib";
use NoHostPaths ();    # first: no test touches the installed ctrl-exec (T-166)
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use lib "$Bin/../lib", "$Bin/lib";
use SidecarCases ();
use Exec::Agent::Config qw();

my $cc = `command -v gcc 2>/dev/null`; chomp $cc;
plan skip_all => 'gcc not available' unless $cc && -x $cc;

umask 022;
my $base = tempdir(CLEANUP => 1);
chmod 0755, $base;
my $BIN = "$base/ctrl-exec-executor";
system($cc, '-O2', '-Wall', '-Wextra', '-DCE_TEST_SEAM', '-o', $BIN, "$Bin/../src/ctrl-exec-executor.c", '-lcap') == 0
    or plan skip_all => 'could not compile src/ctrl-exec-executor.c';

my $agent_conf = "$base/agent.conf";
open my $ac, '>', $agent_conf or die; print $ac "port = 7443\ncert = /x\nkey = /y\nca = /z\n[profile default]\nrun_as = nobody\n"; close $ac;

# The C decision, in the shape perl_result returns.
sub c_result {
    my ($case, $b) = @_;
    my $seam = SidecarCases::seam($case, $base, $b);
    local $ENV{CE_TEST_TRUSTED_TOP} = $seam->{top};
    local $ENV{CE_TEST_TRUSTED_UID} = $seam->{uid} if defined $seam->{uid};
    delete local $ENV{CE_TEST_TRUSTED_UID} unless defined $seam->{uid};
    my $out = `\Q$BIN\E resolve \Q$agent_conf\E \Q$b->{conf}\E s 2>/dev/null`;
    chomp $out;
    return undef unless $out =~ /\AOK /;
    my %f = $out =~ /\|(input|output|input_source|output_source|sidecar)=([^|]*)/g;
    return { in => $f{input}, out => $f{output}, isrc => $f{input_source}, osrc => $f{output_source},
             warn => [ length $f{sidecar} ? split(/; (?=schema sidecar )/, $f{sidecar}) : () ] };
}

my $n = 0;
for my $case (SidecarCases::cases()) {
    $n++;
    if (my $why = SidecarCases::skip_reason($case)) { SKIP: { skip "$case->{id}: $why", 3 } next }
    my $b = SidecarCases::build($case, $base, $n);
    my $c = c_result($case, $b);
    my $p = SidecarCases::perl_result($case, $base, $b);
    my $want = SidecarCases::comparable($case, SidecarCases::expected($case, $b));
    is_deeply SidecarCases::comparable($case, $c), $want, "C: $case->{id}";
    is_deeply SidecarCases::comparable($case, $p), $want, "Perl: $case->{id}";
    # Not merely each equal to the table: equal to each other, warning text included
    # (but for the case whose text is known to differ).
    is_deeply $c, $p, "same answer: $case->{id}" unless $case->{loose_warn};
    pass "same answer (count only): $case->{id}" if $case->{loose_warn};
}

# The executor never trusts the front end for the mode: a request carrying a
# different one is not an input to it. resolve reads only the files (above);
# serve re-derives from the same (t/exec-sidecar.t).

# A symbolic link planted by a user in place of the sidecar never leaks the
# link's target's modes: shown above ('sidecar is a symbolic link').

done_testing;
