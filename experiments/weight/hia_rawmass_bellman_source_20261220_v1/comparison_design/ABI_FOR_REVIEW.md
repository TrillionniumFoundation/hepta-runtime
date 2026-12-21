# Source-only Bellman bridge ABI

No capacities, emitted assembly, native ELF or functional qualification are approved by this file. The actual F64 secant32 profile remains unchanged. Candidate interfaces:

- hia_bellman_fraction_subsolution_v1(graph: readbuf, numbers: readbuf, expected_header: readbuf, out: mutbuf) -> u32
- hia_bellman_rawmass_f64_subsolution_v1(same four buffers) -> u32

The existing pinned borrowed-byte wrapper supports up to eight loans and mixed register/stack word arguments. Four buffers expand to eight C ABI u64 words, not four; the actual C return remains full u64: high32 wrapper status, low32 Core status. This source support is not yet a new four-buffer qualification. Every buffer retains the 1 MiB cap. Caller must supply genuine mapped live buffers, immutable inputs disjoint from output, Linux x86_64 LP64 little endian. All counts, capacities and complete export list must be frozen before emission.

## Layout

graph header is 384 bytes. Words 0..15:
magic8, version, mode, row_count, edge_count, global_n, row_start,
primary_count, floor_count, natural_count, atom_limbs, natural_limbs,
work_limbs, exact_output_bytes, reserved0, reserved0.
Bytes128..383 hold eight32byte commitments in HostBindings. expected_header is exactly these384bytes, copied and compared before output stores. Native equality does not authenticate either body or the meaning of a commitment.

Rows are128bytes (16 u64):
state_id, tick, action, legal_mask, edge_begin, edge_count,
self_value_atom, terminal_reward_atom, floor_atom, floor_relation,
D_natural, self_cofactor, reward_cofactor, reserved0, reserved0, reserved0.
Rows must be contiguous state_id=row_start+local_ordinal and all rows covered exactly once by the typed whole-DAG consumer. CSR edges are complete, ordered by original producer ordinal; no edge sorting, deduplication or target reselection. Terminal actions0/4/5 have0edges and a reward; other actions have1..max_degree complete edges and no reward. All original child IDs are greater than the parent and child_tick=parent_tick+1. Masks use only6bits and contain the fixed action.

Edges are96bytes (12 u64):
child_id, child_tick, mass_or_probability_atom, child_value_atom, fee_atom,
value_cofactor, fee_cofactor, reserved0, reserved0, reserved0, reserved0, reserved0.
MISSING=2^64-1 is required for unused fields. Mode A uses normalized exact P atoms and positive natural cofactor indices; mode B uses original raw F64 mass atoms and MISSING cofactors.

numbers starts with64bytes:
magic8, version, primary_bytes, floor_bytes, natural_bytes,
primary_count, floor_count, natural_count.
Then three contiguous pools, with exact lengths and no trailer:
A primary atoms are sign-u64 plus atom_limbs little-endian u64 magnitude numerator plus atom_limbs denominator. Sign zero0/negative1/positive2; denominator>0, zero numerator iff sign0, unused high bits zero as required by the frozen bit caps. The native core does not compute gcd; the typed host binds the original canonical Fraction bytes.
B primary atoms are raw finite F64 u64 words. +0/-0 are distinct bytes but equal exact numeric zero; infinities/NaNs refused. No F64 arithmetic is used by the proposed integer computation.
Both modes' floor pool uses rational atom format. Natural pool is fixed natural_limbs u64 words per entry, positive only; it exists only for A.

## Output and state

Output header256bytes; each output row is64bytes metadata followed by:
residual sign-u64 + work_limbs magnitude words;
floor-cross sign-u64 + work_limbs magnitude words.
It is therefore80+16*work_limbs bytes per row. Eight signed workspace slots follow. Header declares actual attempted/completed rows, DONE, local all-residual-nonnegative/all-floors-passed, exact mode/scaling and status. source_qualified/whole_dag_admitted/ndu_admitted/production_eligible remain0.

For A, residual is Z with positive D from the retained input: Z/D=T(W)-W.
For B continuation, Z/2^2148=M*(T(W)-W); for B terminal, Z/2^2148=reward-W. Do not report B Z/2^2148 as the normalized continuation residual. Its sign is equivalent because all masses are nonnegative and some positive.
Floor cross is n_W*d_floor-n_floor*d_W in A, and I(W)*d_floor-n_floor*2^1074 in B. Output preserves its full integer, not merely its sign.

Structural/header/length/index/atom/sign/finite preflight precedes output writes. Arithmetic D, normalization and capacity checks happen per row, using scratch before committing that row. Failure may preserve an explicitly incomplete prefix; it must not set DONE or whole-DAG acceptance. Negative residual or failed floor is a mathematical false result, still a completed row. Native COMPLETE status0 plus DONE is not proof that all conditions are true. Unknown/overflow/incomplete receipt cannot be promoted to an acceptance.

## Whole-DAG source and quality consumer

Before calling, the host must bind exact full bytes to the saved model/action/mask/world/law, original normalization producer, original value or new declared potential, floors and any weighting. All source identity, row identities, exact atom conversions and deterministic batch coverage are recorded. Afterward it verifies complete outputs, all-returned statuses, full original row coverage, bound scaling and no unknowns. Only a genuine subsolution plus original protected floors supports the corresponding value bound; a failed proposed W may merely be an insufficient witness, not actual policy harm.

A uses original Fraction values without conversion. B expressly uses another F64 potential. Constructing B potentials from saved Fraction data is a new separately bounded exact preparation, requiring F64 representability and no ordinary rounding. Neither bridge supplies optimal weights, NDU global optimum, a new policy value DP, or production admission. Existing original46686 failures remain recorded regardless of this separate result.

## Pending implementation and qualification

This directory implements typed interface/layout and an uninvoked independent exact reference, not native multiply/generator. Native work next needs bounded carry-complete products, full limb overflow handling, sign accumulation, graph routing and transactional output. Actual capacity choices require the observed data report plus analytical intermediate bounds. The test matrix/request must then be frozen once; no extra synthetic or original-case execution has occurred in this design stage.
