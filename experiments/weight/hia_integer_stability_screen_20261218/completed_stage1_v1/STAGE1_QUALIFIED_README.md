# Native HIA gamma100 stability screen: stage 1 qualified

The single frozen qualification passed on 2026-12-18 at 14:04:32 UTC. It used
integer-only HIA program v9 source, the existing pinned 52-file compiler closure,
one assembly, one machine emission and one link. No source repair or retry was
performed. This new component has not replaced the production MCP owner.

## Observed result

| Quantity | Actual result |
|---|---:|
| Native calls returned | 82 / 82 |
| Positive synthetic batches | 14 |
| Positive rows, exact Python-integer oracle agreement | 9,234 / 9,234 |
| Refusal cases with unchanged input/output/canaries | 68 / 68 |
| All native calls, measured wall time sum | 0.720303192 s |
| Largest 4,096-row batch, five complete comparisons per row | 0.411667467 s |
| Supervisor total wall time | 4.784061123 s |
| Worker own CPU | 3.215914 s |
| Worker's completed linker children CPU | 0.253480 s |
| Supervisor completed-child CPU | 3.505988 s |
| Supervisor own CPU | 0.376634 s |
| Maximum recorded resident set | 40,456 KiB |
| Executed ELF size | 71,848 bytes |

Supervisor completed-child CPU includes the worker tree and is not an additional
independent charge to add to worker/linker CPU. Rlimits were per process:
child CPU60 seconds, parent CPU10 seconds, AS512 MiB, FSIZE16 MiB. Both parent
and child were pinned to CPU0. The total90-second wall alarm did not fire.
No Actor, model optimizer, value DP, saved-state dot oracle, model-weight write,
or new actual model-state evaluation occurred.

The 34-limb capacity is justified by a full finite-domain intermediate bound:
the largest left-side positive intermediate is strictly below 2^2152, within
2176 bits; the scaled right side is strictly below 2^1263. The independent
static reviews and concrete tests are separate evidence. Tests cover finite
F32/F64 extremes, all signed-zero/mask combinations, exact strict/weak error
equality, carry/borrow boundaries, unchanged-head roundoff, and batch refusal
before any output write.

## Identities

- Protocol: `84db27ba4a81a733c12c8d29421151aeaa6133a71d9483857918bef7251abdee`
- HIA source: `1237d3db809742bce55ed6dd96d1437e0dc2799f160d0c1f34940306263e2da6`
- Executed ELF: `160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9`
- RESULT: `6e45e194681cf5a57a5ab88272b82d3c3364065d0d017a0d4f7e0253ca2e7895`
- SUPERVISOR: `7465348626585c2af0b4dc5bca5faf1e164eb3e708b1553cd8628e568c868d6d`
- Complete267-member Library archive: `e98181c14d1a73cbed1f38b7a974439da4fcfbb3679d55986433ced55599931a`

The Library archive includes the exact compiled source closure, ELF, all input
and expected bytes, every output, attempts, build/import records and both peer
and root reviews. The Git publication exposes source and readable qualification
receipts; no original model data is included in this experiment.

## Scope still open

This is the same sufficient arithmetic predicate as the existing Rust BigInt
screen. Synthetic scores are not claimed to come from the synthetic head; the
outer owner must still bind full checkpoints, saved-H provenance, terminal
sources, masks/generation, and the prior old-dot error qualification.

Stage 2 will require a separately frozen, single use of this same ELF against
the existing BP4 scores and fixed D/T parameter words on 71,433 rows each, with
byte comparison to the already frozen exact stability masks. Stage 2 remains
pending and no production integration or model-quality admission is claimed.
