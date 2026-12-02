package JSON;
# OpenWrt has no JSON (JSON::XS/JSON::backportPP) package, only perlbase-json-pp:
# this shim gives the agent's `use JSON` JSON::PP. Its functions are exported
# as JSON's, and JSON->new is a JSON::PP object (the @ISA), as doctor --json
# and the schema check use it.
use JSON::PP qw(encode_json decode_json);
use Exporter 'import';
our @ISA       = ('JSON::PP');
our @EXPORT    = qw(encode_json decode_json);
our @EXPORT_OK = qw(encode_json decode_json);
use constant true  => JSON::PP::true;
use constant false => JSON::PP::false;
1;
