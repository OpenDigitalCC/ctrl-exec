package Exec::Agent::Sidecar;

use strict;
use warnings;
use feature qw(signatures);
no warnings qw(experimental::signatures);
use B       qw();
use Fcntl   qw();
use JSON    qw();

# T-056: the input and output modes a script declares in its schema sidecar
# (docs/SCHEMA-SIDECAR.md, "Delivery modes"). scripts.conf input= / output=
# win when set; the sidecar is the next source, the default the last.
#
# The sidecar is data the front end reads on the executor's behalf only to
# report and to mark a result confidential. The executor never takes the mode
# from the front end: it reads the sidecar itself, with the same rules, in
# src/ctrl-exec-executor.c (sidecar_modes). KEEP IN SYNC: the same checks in the
# same order, the same reason texts (t/sidecar-parity.t compares the two).
#
# Only two things are read: `input.mode` and `output.mode`, top-level objects
# each holding a `mode` string, with exactly the values scripts.conf accepts
# for input= / output=. Nothing else in the file changes how a script runs.
#
# A sidecar is used only when it passes the ownership rule the script itself
# passes (Exec::Agent::Config::script_owner_check: the file and every directory
# above it root-owned, not group- or world-writable, a regular file) and is
# not a symbolic link, is at most 64 KiB, and parses as a JSON object. Under
# every policy, script_ownership = warn included: a sidecar that breaks the
# rule is ignored (the default applies) with a warning, never used.

use constant MAX_BYTES => 65536;      # as Exec::Agent::Schema and the C executor
use constant MAX_DEPTH => 512;        # JSON nesting, as the C parser

# What the file at "$script_path.schema.json" declares.
#
#   sidecar_modes($script_path, $want_input, $want_output)
#     -> { file => $path, input => $mode|undef, output => $mode|undef,
#          warnings => [ text, ... ] }
#
# $want_input / $want_output say which modes scripts.conf left to the sidecar;
# a problem with one that is not wanted is not reported. No sidecar at all is
# no warning. A mode that is not usable is left undef and reported.
sub sidecar_modes ($script_path, $want_input = 1, $want_output = 1) {
    my $file = "$script_path.schema.json";
    my %r    = (file => $file, input => undef, output => undef, warnings => []);

    my @l = lstat $file;
    unless (@l) {
        return \%r if $!{ENOENT} || $!{ENOTDIR};
        return _ignored(\%r, "it cannot be examined: $!");
    }
    return _ignored(\%r, 'it is a symbolic link') if Fcntl::S_ISLNK($l[2]);

    my ($verdict, $why) = Exec::Agent::Config::script_owner_check($file);
    return _ignored(\%r, $why) unless $verdict eq 'ok';
    return _ignored(\%r, 'it is larger than ' . MAX_BYTES . ' bytes') if $l[7] > MAX_BYTES;

    # Not through a link and not through a different file than the one checked.
    sysopen(my $fh, $file, Fcntl::O_RDONLY() | Fcntl::O_NOFOLLOW() | Fcntl::O_NONBLOCK())
        or return _ignored(\%r, "it cannot be read: $!");
    my @s = stat $fh;
    unless (@s && $s[0] == $l[0] && $s[1] == $l[1]) {
        close $fh;
        return _ignored(\%r, 'it changed while it was read');
    }
    my $raw = '';
    my $n = read($fh, $raw, MAX_BYTES + 1);
    close $fh;
    return _ignored(\%r, "it cannot be read: $!") unless defined $n;
    return _ignored(\%r, 'it is larger than ' . MAX_BYTES . ' bytes') if length($raw) > MAX_BYTES;

    my $body = parse_object($raw);
    return _ignored(\%r, 'it is not valid JSON')     if !defined $body;
    return _ignored(\%r, 'it is not a JSON object')  if !ref $body;

    for my $key (qw(input output)) {
        next unless ($key eq 'input' ? $want_input : $want_output);
        my ($mode, $problem) = _declared_mode($body, $key);
        if (defined $problem) {
            push @{ $r{warnings} }, "schema sidecar '$file': $key ignored: $problem";
        }
        elsif (defined $mode) {
            $r{$key} = $mode;
        }
    }
    return \%r;
}

# The file is not used: one warning, no modes.
sub _ignored ($r, $why) {
    $r->{input} = $r->{output} = undef;
    $r->{warnings} = [ "schema sidecar '$r->{file}' ignored: $why" ];
    return $r;
}

# ($mode, undef) when the body declares a usable one, (undef, $problem) when it
# declares one that cannot be used, (undef, undef) when it declares none.
sub _declared_mode ($body, $key) {
    return unless exists $body->{$key};
    my $v = $body->{$key};
    return (undef, "$key is not an object") unless ref $v eq 'HASH';
    return unless exists $v->{mode};
    my $m = $v->{mode};
    return (undef, "$key.mode is not a string") unless _is_string($m);
    # Shown, and judged, as printable ASCII: a character outside it is '?'.
    (my $shown = $m) =~ s/[^\x20-\x7e]/?/g;
    my $why = $key eq 'input'
        ? Exec::Agent::Config::input_mode_problem($shown)
        : Exec::Agent::Config::output_mode_problem($shown);
    return (undef, $why) if defined $why;
    return ($shown, undef);
}

# A decoded JSON string, as against a number, a boolean (a reference) or null.
sub _is_string ($v) {
    return 0 if !defined $v || ref $v;
    my $f = B::svref_2object(\$v)->FLAGS;
    return ($f & B::SVp_POK()) && !($f & (B::SVp_IOK() | B::SVp_NOK())) ? 1 : 0;
}

# The document as the C parser reads it, so that both accept the same files
# whichever JSON backend (JSON::XS, JSON::PP) is installed: strict UTF-8 first
# (no overlong forms, surrogates or code points above U+10FFFF), then the
# backend with the nesting limit set. Returns the hash, 0 for valid JSON that
# is not an object, or undef when it is not valid.
sub parse_object ($raw) {
    return unless $raw =~ m{\A(?:
          [\x00-\x7f]
        | [\xc2-\xdf][\x80-\xbf]
        | \xe0[\xa0-\xbf][\x80-\xbf]
        | [\xe1-\xec\xee\xef][\x80-\xbf]{2}
        | \xed[\x80-\x9f][\x80-\xbf]
        | \xf0[\x90-\xbf][\x80-\xbf]{2}
        | [\xf1-\xf3][\x80-\xbf]{3}
        | \xf4[\x80-\x8f][\x80-\xbf]{2}
    )*\z}x;
    # The nesting limit is applied here as well, whatever the backend does.
    my $doc;
    my $ok = eval { $doc = JSON->new->utf8->allow_nonref->max_depth(MAX_DEPTH)->decode($raw); 1 };
    return unless $ok;
    return ref $doc eq 'HASH' ? $doc : 0;
}

1;
