# ScaleNet complete-state native transaction qualification

## Outcome

The explicit ScaleNet canonical F32 family completed one real authenticated HTTP inspection and one real typed transaction. The transaction reconstructed the existing CCA_BOTH candidate, rejected its bound failing DEV metrics, and restored every byte of the original 4,190,448-byte canonical state.

This is an engineering rejection and rollback result. The actual candidate did not pass the supplied quality criterion. Native neural inference, ranking, ROCm equivalence, evaluator authentication, and held-out improvement are not claimed.

The implementation builds on the conditional-planner source at `aaae9cab9a1fa0ad3ef7b404c72bb0b36549c2dd`. It adds a separate family without relaxing the generic checkpoint, typed parameter, instruction, worker, frame, response, or resource limits.

## Complete state and editable scope

The fixed layout covers all 30 named F32 state tensors and buffers: 1,047,612 little-endian words. Its only four editable views are center [3,64] and three head weights [16,64], totaling 3,264 words. The other 1,044,348 words remain protected byte for byte.

The editable word interval is [960616,963880), corresponding to bytes [3842464,3855520). Candidate materialization checks both protected ranges, the full fixed layout, every finite word, complete candidate SHA, and the exact words returned by the typed ISA. The layout and complete parent are independently bound.

The container is a complete canonical numerical state. The native code does not decode a PyTorch pickle and does not claim preservation of its original pickle metadata.

The real target contains no negative-zero target words. Eight fixed instructions, SCALE(0) and ADD(1,target) for each view, changed all 3,264 editable words. A target-minus-parent floating subtraction was not used to assume target reconstruction.

## Actual authenticated HTTP result

| Check | Observed result |
| --- | --- |
| Complete actual inspections | 1 |
| Complete actual transactions | 1 |
| Native worker dispatches / durable terminal receipts | 2 / 2 |
| Complete state words / protected words | 1,047,612 / 1,044,348 |
| Editable / changed stored words | 3,264 / 3,264 |
| Typed instructions | 8 |
| Transaction outcome | REJECTED_AND_RESTORED |
| New neural / ranking evaluations | 0 / 0 |
| Gradient / optimizer steps | 0 / 0 |
| New worlds | 0 |
| Complete observed driver and reaped descendants CPU | 3.188354 s |
| Owner CPU, separately recorded | 0.006788 s |
| Owner wall through final audit and cleanup | 5.678091103996849 s |

The entire report and final checkpoint were recovered through the controlled 64 KiB artifact API. Each page's offset, range hash, terminal identity, total size, and EOF were checked. Full artifact hashes were recomputed after concatenation, and every final checkpoint byte was compared with the original.

Both original inputs were then removed from their invocation paths. Repeating their original execute identities returned the same immutable receipts without new worker dispatch. The same identities and receipts also survived a server restart. Another operator identity and unauthenticated stdio access were refused. Private authentication tokens were excluded and scanned for outside their private credential directory.

No source checkpoint, live model pointer, trading service, or production policy was changed.

## Actual failed external DEV predicate

The fixed criterion is strict mean R10 improvement and nondecreasing mean MRR. The existing supplied DEV aggregates are:

| Metric | Original KEEP | Existing CCA_BOTH | Stored-F64 exact difference, approximately |
| --- | ---: | ---: | ---: |
| Mean R10 | 0.0295 | 0.02716666666666667 | -0.0023333333333333296 |
| Mean MRR | 0.017454012887435966 | 0.014474768623457444 | -0.002979244263978522 |

The independent Fraction checks and native exact dyadic checks agreed:

- R10 difference: -672537544353993 / 288230376151711744.
- MRR difference: -858708694854359 / 288230376151711744.
- Squared distance over all actual editable stored F32 words: 819814464493185966400363117149 / 75557863725914323419136, approximately 10850154.094708895.

The squared distance is diagnostic. This family imposes no scalar L2 radius and does not import the Hepta Neuron Q147 ball or mathematical law.

The gate checks complete parent, actual materialized candidate, layout, evaluator/source identities, aggregate words, and the expected nine external array roles. It does not load those arrays, reproduce ranking, authenticate their producer, or establish that a supplied receipt is scientifically true. Reports explicitly retain false values for these unverified properties. An actual external evaluation requires its separately trusted source owner.

## Exact arithmetic and failure behavior

Every instruction uses the existing qualified typed ISA and rounds to actual F32 storage. For finite F32 a and b, the absolute difference is less than 2^129. The sum of 3,264 squared differences is less than 2^270, hence its integer representation at scale 2^-2148 needs fewer than 2,418 magnitude bits. This fits the existing checked 8,192-bit integer without a floating norm tolerance.

Metrics must be finite in [0,1]. Decimal parsing uses float_roundtrip, and each metric must match the exact hexadecimal representation of its stored F64 bits. The two difference predicates are then compared as exact dyadics.

An executed transaction rejected after materialization invokes typed undo, checks all four original private parameter views, and returns the complete original canonical bytes. Unsupported programs rejected before mutation remain prewrite refusals; they do not receive an invented executed-rollback claim.

## Required gates

Rust 1.95.0 and nextest 0.9.137 were used. No toolchain installation, resource-cap relaxation, production deployment, or scientific rerun was performed.

| Gate | Result |
| --- | --- |
| Core format, offline locked check and clippy -D warnings | PASS |
| Core workspace tests | 86 passed, including 11 new family groups |
| Core release build | PASS |
| Runtime format, all-feature and no-default checks / clippy | PASS |
| Runtime targeted owner / worker controls | 28 passed |
| Runtime all-feature nextest | 2,662 passed, 44 configured skips |
| Runtime no-default nextest | 2,621 passed, 32 configured skips |
| Runtime all-feature release binaries and examples | PASS |
| Frozen actual authenticated HTTP owner | PASS, real candidate REJECTED |

The 11 new core groups cover complete admission, protected NaNs and truncation, layout and duplicate-field rejection, exact edit cost and byte preservation, declared external failure, honest manufactured acceptance, post-edit candidate mismatch, metric/source identities, later-instruction failure rollback, protected targets and unsupported opcodes, and subnormal/signed-zero metrics. Three new controller groups require complete protection and honest scope, complete original bytes for refusal, and preservation of the legacy anchor-budget contract.

The first Runtime gate failed while expanding one large manufactured JSON test object. The exact failed receipt is preserved. Only that test constructor was split into smaller JSON objects. The implementation, global recursion limit, and resource caps were unchanged. The second complete Runtime gate passed with its source unchanged throughout.

Observed child CPU and wall, including required build/test work:

| Stage | Child CPU seconds | Wall seconds |
| --- | ---: | ---: |
| Core qualification | 40.177019 | 18.50873119899188 |
| Preserved first Runtime gate failure | 23.395529 | 22.709087670998997 |
| Complete second Runtime gate | 3314.301766 | 1499.985631100004 |
| Actual HTTP engineering qualification | 3.188354 | 5.678091103996849 |

These are named observed scopes, not a claim that compilation, transport, source review, or this engineering qualification constitute a matched-budget model-training experiment.

## Immutable identities

| Object | Bytes | SHA-256 |
| --- | ---: | --- |
| Core source binding | 6809 | 4e7ea169b8e9efe01ea0b890d011867fa9ac198d26299f765ac261f7ab97f4a6 |
| Complete frozen Runtime source manifest | 950609 | 5e3e4d45e511d50bc358520ea18adae0dc78bec61f1458acc5760486e441ff65 |
| Qualified Runtime ELF | 25441064 | 38833b3ea907e1c0b72791ff1eb0f41ce193d52990d06758462a408f5fe1f728 |
| Runtime gate result | 4945 | f516aa1c43169e4b507e27b14ff1c03b245dbfc6f1d6151b25f0e3e2d210014e |
| Preserved first Runtime failure result | 1308 | a687ea4ad07cc42946d85418396d5d263f8e7e9e0ea6a93b4c470077d5e8d154 |
| Actual HTTP frozen protocol | 7725 | e44d12b8c13be24dda03688f7b59bedd5aea4e58a45a37b0feaad2ea87d3a3e2 |
| Actual HTTP child result | 2939 | 5ef9ee74c086c85cd01c21787a2b57b0e4ea65bab1f857fff7490ed20c7fefb2 |
| Actual HTTP owner result | 1093 | 074ddd3b943bbf84c0a75d0c5898efc988ab5cadd2aadb86b435e79aa56f4fce |
| Independent exact audit | 642 | d3abf26fdfc3088fc185e21337d81d582ace309f8d00121bac4b628df05969f3 |
| Actual original and fully restored state | 4190448 | 99c499ead80df9c3e82ba1ee33c220281b2afe68d29098cdc2088d99f3947592 |
| Actual materialized existing candidate | 4190448 | 83467c2f26cf270ef7945aa20c8f74df9870cd172601c71b6fb2d02716982225 |
| Complete native transaction report | 8388158 | 4857ca0300e6379388201d3956e9a288581d0272f0670c1691fb5b31008ee41d |
| Private complete evidence archive | 128157425 | 0fd18ff0f391dedf89abf921f851f0bdc68a9521fab2204c6ea6fcb33906986a |

The private archive contains 6,204 members, all independently decompressed and rehashed. Its index SHA is 6a578ff7be7cc90524354faa8f306f3990c592186d19fb0385e25bae8fb43c3a. Credentials and internal runtime state directories are excluded. Actual weights, inputs, private original source, host paths, and raw private evaluation data are not published with this code change.

The public change contains implementation, manufactured controls, fixed geometry, source commitments, and this scalar qualification summary. It is a draft research increment and is not merged or activated.
