package Exec::Agent::ConfError;

# A problem with the agent's configuration directories (T-137): a name defined
# twice, a directory or file that cannot be read, an ownership break under
# script_ownership = strict. A class of its own so a caller can tell it from a
# scripts.conf that merely cannot be read; it reads as its message.

use strict;
use warnings;
use overload '""' => sub { $_[0]{msg} . "\n" }, fallback => 1;

sub new {
    my ($class, $msg) = @_;
    return bless { msg => $msg }, $class;
}

sub message {
    my ($self) = @_;
    return $self->{msg};
}

1;
