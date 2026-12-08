#!/usr/bin/perl
# t/agent-sidecar.t  (T-056)
#
# A script's input and output modes come from scripts.conf input= / output=
# when it sets them, else from the script's schema sidecar (input.mode,
# output.mode), else the defaults. A sidecar is used only when it passes the
# ownership rule the script passes and is not a symbolic link, is at most
# 64 KiB and is a JSON object; otherwise it is ignored with one warning. This is
# the Perl side, case by case (t/lib/SidecarCases.pm); t/sidecar-parity.t holds
# the C executor to the same table, and t/agent-sidecar-pp.t runs this table
# with JSON::PP in place of JSON::XS.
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
use Exec::Log           qw();

umask 022;
my $base = tempdir(CLEANUP => 1);
chmod 0755, $base;

diag 'JSON backend: ' . JSON->backend;

my $n = 0;
for my $case (SidecarCases::cases()) {
    $n++;
    if (my $why = SidecarCases::skip_reason($case)) { SKIP: { skip "$case->{id}: $why", 1 } next }
    my $b = SidecarCases::build($case, $base, $n);
    my $r = SidecarCases::perl_result($case, $base, $b);
    is_deeply SidecarCases::comparable($case, $r), SidecarCases::comparable($case, SidecarCases::expected($case, $b)),
        $case->{id};
}

# --- the entry carries the effective modes, and the accessors report them -----
{
    my $dir = "$base/entry"; mkdir $dir;
    my $s = "$dir/x.sh"; open my $fh, '>', $s or die; print $fh "#!/bin/sh\n"; close $fh; chmod 0755, $s;
    open $fh, '>', "$s.schema.json" or die;
    print $fh '{"input":{"mode":"fields"},"output":{"mode":"confidential"}}'; close $fh;
    open $fh, '>', "$dir/scripts.conf" or die;
    print $fh "plain = $s\nlined = $s input=raw\n"; close $fh;
    local @Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
    local $Exec::Agent::Config::TRUSTED_TOP    = $base;
    my ($al) = Exec::Agent::Config::load_allowlist_full("$dir/scripts.conf");
    is Exec::Agent::Config::script_input_mode('plain', $al),    'fields',       'plain: input from the sidecar';
    is Exec::Agent::Config::script_output_mode('plain', $al),   'confidential', 'plain: output from the sidecar';
    is Exec::Agent::Config::script_input_source('plain', $al),  'sidecar',      'plain: input source';
    is Exec::Agent::Config::script_output_source('plain', $al), 'sidecar',      'plain: output source';
    is Exec::Agent::Config::script_input_mode('lined', $al),    'raw',          'lined: the line wins for input';
    is Exec::Agent::Config::script_output_mode('lined', $al),   'confidential', 'lined: output still from the sidecar';
    is Exec::Agent::Config::script_input_source('lined', $al),  'scripts.conf', 'lined: input source';
    is Exec::Agent::Config::script_input_source('nope', $al),   'default',      'unknown script: default';
    is_deeply Exec::Agent::Config::script_sidecar_warnings('plain', $al), [], 'no warnings';
}

# --- a warning is logged once per call of log_sidecar_warnings, and shown by script_warnings ---
{
    my $dir = "$base/warn"; mkdir $dir;
    my $s = "$dir/x.sh"; open my $fh, '>', $s or die; print $fh "#!/bin/sh\n"; close $fh; chmod 0755, $s;
    open $fh, '>', "$s.schema.json" or die; print $fh '{"input":{"mode":"bogus"}}'; close $fh;
    open $fh, '>', "$dir/scripts.conf" or die; print $fh "w = $s\n"; close $fh;
    local @Exec::Agent::Config::TRUSTED_OWNERS = (0, $>);
    local $Exec::Agent::Config::TRUSTED_TOP    = $base;
    my ($al) = Exec::Agent::Config::load_allowlist_full("$dir/scripts.conf");

    my @logged;
    {
        no warnings 'redefine';
        local *Exec::Log::log_action = sub { push @logged, [@_] };
        Exec::Agent::Config::log_sidecar_warnings($al);
    }
    is scalar(@logged), 1, 'one log line';
    is $logged[0][0], 'WARNING', 'at WARNING';
    is $logged[0][1]{ACTION}, 'sidecar-ignored', 'ACTION=sidecar-ignored';
    is $logged[0][1]{SCRIPT}, 'w', 'names the script';
    like $logged[0][1]{REASON}, qr/\Q$s.schema.json\E.*input ignored.*'bogus'/, 'names the file and the reason';

    my @sw = grep { $_->{kind} eq 'sidecar' } Exec::Agent::Config::script_warnings('w', $al, {});
    is scalar(@sw), 1, 'self-check and doctor see it through script_warnings';
    like $sw[0]{text}, qr/input ignored/, 'with its text';
}

# --- a skipped (bad input=) entry reads no sidecar ---------------------------
{
    my $dir = "$base/skip"; mkdir $dir;
    my $s = "$dir/x.sh"; open my $fh, '>', $s or die; print $fh "#!/bin/sh\n"; close $fh; chmod 0755, $s;
    open $fh, '>', "$s.schema.json" or die; print $fh '{"output":{"mode":"confidential"}}'; close $fh;
    open $fh, '>', "$dir/scripts.conf" or die; print $fh "bad = $s input=nonsense\n"; close $fh;
    local $SIG{__WARN__} = sub { };
    my ($al, $sk) = Exec::Agent::Config::load_allowlist_full("$dir/scripts.conf");
    ok !exists $al->{bad}, 'a bad input= still skips the script';
    ok exists $sk->{bad}, 'with its reason';
}

done_testing;
