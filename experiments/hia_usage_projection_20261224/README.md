# Private native usage projection, source-paired numeric guard

This bounded HIA component is only the original final usage JSON projection
after the stock archive transaction, pending view, active registry, owner,
and membership/namespace fences have already supplied trustworthy facts.
It is not a new registered route, an archive reader or an authenticator.
The candidate uses only deterministic synthetic facts.

Original safety repair #599 (69c9f155f5ef09e4a5d72f605a9bd244bff394ab):
checked active subtraction and total sum; explicit representable timestamp
check. The HIA component exposes the same private distinctions, preserves
the exact canonical sorted original JSON fields, and independently
calculates the actual SDK wire extent (79 bytes for the locked SDK envelope
plus JSON bytes and escaped quote count). This experiment only admits
<=1024 sorted tool-count rows, each original lowercase-or-underscore
name 1..64 bytes. More rows are outside this private profile, not a new
public limit. The original archive input membership and preprojection raw
counts budget remain separate.

Input header 68 bytes: four u64 LE state populations/active, two presence
flags, first/last u128 LE timestamps, u16 LE tool count. Followed by fixed
73-byte rows: name byte length, 64-byte zero-padded ASCII name, u64 LE
count. All structural/canonical/order/extent and numeric checks precede
the first output byte. Output is exact compact JSON bytes, with private
u32 length on success. Dedicated private error codes distinguish framing,
active, sum, timestamp, SDK wire and short output refusals. No caller
metadata is authenticated by this component.

Actual original historical B2 initially refused the monolithic version at
its existing 16-argument bound (workspace reason 15, source/output
unchanged). The authoring was factored into smaller HIA functions; no
old cap was widened. Exact initial refusal identity and final candidate
are recorded in qualification-history.json. The final same HIA source
was compiled into actual Direct and historical B2 native images.

218 exact Rust #599 projection rows per backend (195 valid, 23 explicit
original projection/wire errors). Each backend actually ran 390 valid
output calls, 195 one-byte short atomic refusals, 23 explicit original
refusals, and 103 malformed private envelope refusals. Actual Rust SDK
wire-size observations include 65,535, 65,536 (accepted) and 65,537
(refused), matching the HIA envelope calculation exactly. Input, scratch
and output canaries are checked. Seven independent solver source
arithmetic step/bound claims are UNSAT and two false formula mutants
are SAT; this is not an all-input machine-code refinement or ownership
proof. No actual customer request, installed service, archive content or
production-native route is involved.

Run oracle_extract.py and qualify.py with the exact #599 source copy,
stock Rust 1.95.0 and locked serde_json/rmcp/anyhow artifacts, pinned
Hepta Direct and historical B2 image, and the paths indicated in the
scripts. Run prove.py with pinned Z3.
