# Exact raw-mass Bellman potential verifier — source only

This package implements the source for a new HIA integer row verifier. It keeps the
original normalized law P_j=m_j/sum(m), checks the complete signed expression
sum m_j*(W_child-fee_j-W_s), and supports both lower and upper F64 value potentials.
It does not round original Fraction probabilities or claim identity with original
Fraction values. All source/whole-DAG/NDU/production flags remain false.

The source includes a new exact 53x53-bit product, 66-limb accumulation, full graph
preflight, transactional row output, an independent bigint reference, and a fixed
36-case qualification plan. One symbolic HIA text generation produced the retained
58,232-byte program. No fixture/reference, assembly parse, compilation, native,
model, Actor, DP, solver, training or MCP execution has occurred for this package.

Start with METHOD_ZH.md, ABI.md and FUNCTIONAL_GATE_PLAN.md.
READY_SOURCE_ONLY.json and SOURCE_MANIFEST.json bind the actual source.
WSP_PRODUCT_STATIC_REVIEW_ZH.md covers the product arithmetic only.
comparison_design/ preserves the separate general Fraction/common-denominator
proposal and the static peer review of the root dyadic-potential theorem.

The intended target is hia_bellman_rawmass_f64_potential_v1 with three borrowed
buffers. Full graph limits are n<=1536, edges<=16384, degree<=64, with the original
1 MiB per-buffer cap. All source identities and full real policy/law coverage remain
host obligations. A refused proposed potential is not proof of real policy harm.

This is separate from the already completed finite-DAG F64 secant32 qualification
at runtime commit e2676100557e459e4f38ce25403b2e8b4457fb2e and its unchanged source
at327bc6dc3bdf9b1579070f452ef2a89e6ddb046c. No old test was repeated.

Full30-member source archive:
Hepta_Rawmass_Bellman_Source_20261220_V1.zip
63103 B, SHA256 d5eaa4456cd2c0b0c1c1878f257c70a42509267469f32630a926fba028896e01.
Library libfile_fde3_f-2ba048b87994819197cb033e79e67806_8da960a3c0b48191a74898256d846263,
file_00000000c3948212b3a3e912d373fe52/v0. Returned metadata and xattrs were verified.
