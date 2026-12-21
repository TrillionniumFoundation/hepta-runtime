# HBRMF001 raw-mass F64 potential ABI — source only

Target: hia_bellman_rawmass_f64_potential_v1(graph:readbuf, expected_header:readbuf, out:mutbuf) -> u32.
The byte wrapper exposes six C u64 argument words (pointer and length per buffer), and one full u64 return. High32 is wrapper status; low32 is Core status. Inputs must be genuine live immutable mappings disjoint from writable output. Linux x86_64 LP64 little endian only. The maximum extent remains1MiB per buffer.

## Input

Header384bytes:16 little-endian u64 words plus eight32byte commitments.
0 magic HBRMF001;1 version1;2 direction1(lower) or2(upper);3 n;4 e;
5 node_bytes64;6 edge_bytes24;7 grid_shift2148;8 magnitude_limbs66;
9 max_degree64;10 max_tick6;11 node_offset384;
12 edge_offset384+64*n;13 exact_output_bytes256+576*n+2144;
14 and15 reserved0.

Commitments bind model/actions, law/producer, states/masks, potential bytes,
protection/objective, encoding profile, implementation/protocol, input manifest.
expected_header must contain exactly384bytes equal to the full input header.
The core does not hash either body or authenticate the meaning of any commitment.

n=1..1536; e=0..16384. Total input length is exactly384+64*n+24*e.
Each64byte node has eightu64:
potential F64 bits; selected terminal reward F64 bits (exact+0 for continuation);
action0..5; nonempty legal6bit mask containing that action; tick0..6;
CSR edge_begin; edge_count; reserved0.
Terminal actions0/4/5 have zero edges. Continuation1/2/3 has1..64.
CSR prefixes are contiguous in node order, including terminal rows, and end at e.

Each24byte edge: original raw F64 mass, original raw F64 fee, child node index.
Mass and fee are finite and numerically nonnegative; -0 is permitted as zero.
Every continuation has at least one strictly positive mass. Child is greater
than parent and less than n; its node tick is parent tick+1. All child potentials
are read from the same complete node table.
The host must preserve producer edge order, duplicates, fees and exact words;
this core does not sort, deduplicate or regenerate any law.

## Preflight and status

Order: minimum lengths; n/e caps; fixed header/direction/layout; exact graph and
output lengths; full expected header; nodes and their edges in source order;
final CSR end.

Core0: valid-input computation completed, possibly mathematical false.
Core1: fixed header/profile/direction.
Core2: lengths/count caps/output extent.
Core3: expected header mismatch.
Core4: nonfinite values or negative mass/fee.
Core5: action/mask/reserved/CSR/degree/DAG/tick or nonpositive total mass.
Core7: internal integer-helper/capacity failure.

All preflight1..5 refusals precede every output store. A valid input's arithmetic
bounds make overflow7 unreachable under the intended implementation; it remains
an implementation obligation. Do not mutate helpers or call unadmitted exports
to manufacture code7 coverage.

## Output

Length256+576*n+2144, initialized only after complete preflight.
Header32u64:
0 HBRMO001;1 version1;2 n;3 e;4 direction;5 attempted rows;6 completed rows;
7 mathematically refused rows;8 first refused index or2^64-1;
9 negative Z count;10 positive Z count;11 zero Z count;12 DONE;
13 source-qualified0;14 whole-DAG-qualified0;15 NDU-admitted0;
16 production-eligible0;17 grid shift2148;18 magnitude limbs66;
19..31 zero.

Each576byte row: sixu64(index,action,degree,signcode,passed,reserved0), then
66u64 little-endian magnitude. Signcode0=zero,1=negative,2=positive.
Lower accepts Z>=0; upper accepts Z<=0.
Continuation Z/2^2148 = M*(T(W)-W); terminal Z/2^2148 = reward-W.
The full integer and its scaling are retained, not just a Boolean.

Four536byte workspace slots follow:66 magnitude words plus signbit0 for
nonnegative and1 for negative. Zero signbit is0. Slot0 is the final row sum;
slot1 is its final exact product;slots2/3 remain zero. Every workspace byte is
compared with the independent reference. Input -0 remains a distinct retained
word even though exact arithmetic zero is canonical.

Attempted increments just before each row evaluator; completed only after its
successful return. Row arithmetic accumulates in scratch and commits row
magnitude and metadata after the complete expression. An internal failure may
leave an incomplete prefix/scratch and never sets DONE. Core0 with DONE1 still
requires refused_rows=0 for the local lower/upper condition.

## Source and quality boundary

Before any real call, the typed host must bind the checkpoint, actual policy
including masks/ties, original producer and all raw laws/rewards, full state
order, complete potential vector, frozen protection/roots/objective, numeric
profile and real execution receipt. Opaque header equality is not that proof.
Whole-world coverage and root comparisons remain separate requirements.
A failed proposed witness is not proof of actual policy harm.
No original46686 acceptance, owner inverse, production pointer change or global
NDU claim is performed by this entry.

All native routines in this generator have a buffer parameter. The intended
public export list contains only the target above; actual compiler/export
closure must still be frozen and verified before qualification. No external
helper invocation is part of the functional plan.
