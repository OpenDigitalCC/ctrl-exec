package Exec::Doctor;

# The part of 'ctrl-exec-agent doctor' and 'ctrl-exec-dispatcher doctor' (T-055)
# that both share: a finding, the --fix pass, the report on stdout and the log
# line per finding. The checks themselves are in Exec::Agent::Doctor and
# Exec::Doctor::Dispatcher, which reuse the parsers and checks the programs
# already have (load_config, load_scripts, conf_dir_state, listen_plan, ...).
#
# A finding is a hashref:
#   severity  'problem' (something does not work as configured, or is unsafe)
#             or 'note' (works; worth knowing, or could not be checked)
#   check     a short stable id, e.g. 'script-ownership' (for automation)
#   what      one sentence: what was found
#   fix       the command (or edit) that fixes it; '' when there is none
#   autofix   optional coderef: the change --fix makes. Only for changes that
#             cannot lose data or widen access; returns undef when done, or the
#             reason it could not be done
#   fixed     set by apply_fixes: 1 when --fix made the change

use strict;
use warnings;
use feature      qw(signatures);
no warnings      qw(experimental::signatures);
use JSON         qw();
use Exec::Log    qw();
use Exec::TLS    qw();

# Exit status of a doctor run: 0 nothing to fix (notes may remain), 1 one or
# more problems remain, 2 doctor could not run (usage).
use constant { EXIT_OK => 0, EXIT_PROBLEMS => 1, EXIT_USAGE => 2 };

sub problem ($check, $what, $fix = '', %o) {
    return { severity => 'problem', check => $check, what => $what, fix => $fix, %o };
}

sub note ($check, $what, $fix = '', %o) {
    return { severity => 'note', check => $check, what => $what, fix => $fix, %o };
}

# Run the autofix of every finding that has one. A fix that succeeds marks the
# finding fixed; one that fails leaves it as found and says why in 'what'.
sub apply_fixes ($findings) {
    for my $f (@$findings) {
        next unless ref $f->{autofix} eq 'CODE';
        my $err = eval { $f->{autofix}->() };
        $err = ($@ || 'failed') if !defined $err && $@;
        if (defined $err) {
            $err =~ s/ at \S+ line \d+\.?\s*$//; $err =~ s/\s+\z//;
            $f->{what} .= " (--fix could not change it: $err)";
        }
        else {
            $f->{fixed} = 1;
        }
    }
    return $findings;
}

sub _counts ($findings) {
    my %n = (problem => 0, note => 0, fixed => 0);
    for my $f (@$findings) {
        if ($f->{fixed}) { $n{fixed}++ } else { $n{ $f->{severity} }++ }
    }
    return \%n;
}

sub exit_status ($findings) {
    return _counts($findings)->{problem} ? EXIT_PROBLEMS : EXIT_OK;
}

# One log line per finding (ACTION=doctor-finding), WARNING for a problem that
# remains, INFO otherwise.
sub log_findings ($program, $findings) {
    for my $f (@$findings) {
        Exec::Log::log_action(($f->{severity} eq 'problem' && !$f->{fixed}) ? 'WARNING' : 'INFO', {
            ACTION   => 'doctor-finding',
            PROGRAM  => $program,
            SEVERITY => $f->{severity},
            CHECK    => $f->{check},
            WHAT     => $f->{what},
            FIX      => (length $f->{fix} ? $f->{fix} : '-'),
            ($f->{fixed} ? (FIXED => 1) : ()),
        });
    }
}

# The JSON form: one object on one line.
#   { program, ok, problems, notes, fixed,
#     findings => [ { severity, check, what, fix, fixed }, ... ] }
# ok is true when no problem remains. A fixed finding counts as fixed, not as
# a problem or note.
sub to_json ($program, $findings, $tls = undef, $certs = undef) {
    my $n = _counts($findings);
    return JSON->new->canonical->encode({
        program  => $program,
        ($tls ? (tls => { %$tls, pq_capable => ($tls->{pq_capable} ? JSON::true : JSON::false),
                                  require_pq => ($tls->{require_pq} ? JSON::true : JSON::false) }) : ()),
        # T-154: { mldsa_capable, setting (dispatcher), cert_algorithm (agent) }
        ($certs ? (certs => { %$certs,
            mldsa_capable => ($certs->{mldsa_capable} ? JSON::true : JSON::false) }) : ()),
        ok       => ($n->{problem} ? JSON::false : JSON::true),
        problems => $n->{problem},
        notes    => $n->{note},
        fixed    => $n->{fixed},
        findings => [ map { {
            severity => $_->{severity},
            check    => $_->{check},
            what     => $_->{what},
            fix      => $_->{fix},
            fixed    => ($_->{fixed} ? JSON::true : JSON::false),
        } } @$findings ],
    }) . "\n";
}

sub _plural ($n, $word) { return "$n $word" . ($n == 1 ? '' : 's') }

# The human form: one line per finding, problems first, then notes, then what
# --fix changed; then one summary line. With brief (the installers' form) only
# problems and fixes are listed, so a host with nothing to fix prints the
# summary line alone.
#   PROBLEM  <what> Fix: <fix>
#   note     <what> Fix: <fix>
#   fixed    <what>
sub to_text ($program, $findings, %o) {
    my $n   = _counts($findings);
    my $out = '';
    my $line = sub ($tag, $f) {
        $out .= sprintf "%-8s %s", $tag, $f->{what};
        $out .= " Fix: $f->{fix}" if length $f->{fix} && !$f->{fixed};
        $out .= "\n";
    };
    $line->('PROBLEM', $_) for grep { !$_->{fixed} && $_->{severity} eq 'problem' } @$findings;
    unless ($o{brief}) {
        $line->('note', $_) for grep { !$_->{fixed} && $_->{severity} eq 'note' } @$findings;
    }
    $line->('fixed', $_) for grep { $_->{fixed} } @$findings;

    my @parts;
    push @parts, $n->{problem} ? _plural($n->{problem}, 'problem') : 'no problems';
    push @parts, _plural($n->{note}, 'note') if $n->{note};
    push @parts, "$n->{fixed} fixed" if $n->{fixed};
    $out .= "tls      $o{tls}\n" if defined $o{tls} && !$o{brief};
    $out .= "certs    $o{certs}\n" if defined $o{certs} && !$o{brief};
    my $sum = "$program doctor: " . join(', ', @parts);
    if (!$n->{problem} && $n->{note} && $o{brief}) {
        $sum .= " (see them with: $program doctor)";
    }
    elsif (!$n->{fixed} && grep { $_->{autofix} } @$findings) {
        $sum .= " (some can be fixed with: $program doctor --fix)";
    }
    return $out . "$sum.\n";
}

# The certificate line of the text report (T-154).
sub certs_text ($st) {
    require Exec::CertAlg;
    my $t = Exec::CertAlg::status_text({ setting => 'rsa', %$st });
    $t =~ s/; cert_algorithm \S+\z// unless defined $st->{setting};
    $t .= "; this agent's certificate: $st->{cert_algorithm}" if defined $st->{cert_algorithm};
    return $t;
}

# Print the report (JSON or text), log every finding, and return the exit
# status. Opts: json, brief, tls, certs.
sub report ($program, $findings, %o) {
    log_findings($program, $findings);
    print $o{json} ? to_json($program, $findings, $o{tls}, $o{certs})
                    : to_text($program, $findings, brief => $o{brief},
                              # The text form stays one line on a clean host: the tls
                              # line is shown when it matters (the flag is on, or the host
                              # has no ML-KEM); --json always carries it, and self-check
                              # always prints it.
                              ($o{tls} && ($o{tls}{require_pq} || !$o{tls}{pq_capable})
                                  ? (tls => Exec::TLS::status_text($o{tls})) : ()),
                              # Likewise the certificate line (T-154): shown with
                              # cert_algorithm = ml-dsa or on a host without ML-DSA.
                              ($o{certs} && (($o{certs}{setting} // '') eq 'ml-dsa'
                                             || !$o{certs}{mldsa_capable})
                                  ? (certs => certs_text($o{certs})) : ()));
    return exit_status($findings);
}

1;
