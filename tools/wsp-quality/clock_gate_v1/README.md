# Native HIA clock selector

This component restricts an upstream model edit to one valid tick. The exported function returns the candidate word exactly when both tick arguments are in 0..6 and equal; otherwise it returns the parent word.

| ABI position | Type | Meaning |
| --- | --- | --- |
| 1 | u64 | parent word |
| 2 | u64 | candidate word |
| 3 | u64 | actual tick |
| 4 | u64 | target tick |
| return | u64 | selected input word, unchanged |

The symbol is wsp_clock_select. Inputs and the output are integer words. No floating-point operation is performed, so NaN payloads, signaling-NaN bit patterns, signed zeros, infinities and subnormals are preserved. Since the ABI is unsigned, every representable tick is nonnegative; words above six are invalid. Equal invalid ticks still select the parent.

## Source and executable evidence

CLOCK_GATE.core.json is a standalone HIA Core v8 program with seven primitive operations, one block, no loops and no memory effects. The source SHA256 is 20df0e44d4331a748d0a5a5e134bf42d447ff2ec4675188a7f9f6720c7fddf42. Its admitted canonical Core SHA256 is 877484ea227fac83fbdb02feae3700936ae758ae39d88f65ee8a560452aae144.

The existing live HIA artifact/context/candidate/verify/emit route emitted the ELF using hia-direct and GNU ld, without LLVM, C/Rust code generation or an external assembler. The emitted object SHA256 is ea7fbef0d87dcd7694349b12951b33612eba1b315cb950daacb071265ae0562c. The shared ELF SHA256 is d3eabf725493b86576a3dba09356681a4cc63595ece53eecf167878614aa0cac.

Independent supplied-image validation established Core-to-ELF refinement within the declared Safe Core model. Caller nonvacuity was SAT; memory violations, SysV violations, missing termination and return/abort/caller-byte disagreement were UNSAT. The model decoded 75 instructions, visited two machine terminal paths and performed 81 symbolic machine steps. Maximum observed stack use was 248 bytes. The proof took 0.1342592400033027 seconds in the identified installation.

This theorem relies on the recorded checker, Core/x86/ELF models, Z3, caller, loader and hardware assumptions. It is not a machine-checked proof of the complete x86 ISA or the Python checker. The independent proof receipt SHA256 is 87cbb92e7604c1882a931d9683435fdd443911751859c6009e7b6ae68ed8b6f8.

## Actual native qualification

qualify_clock.py called the pinned ELF 255 times through the scalar ABI. Every returned word matched the frozen expected word.

- Three payload families each cover all 49 pairs in the 7-by-7 valid-clock grid.
- Seventy-two cases cover out-of-range clocks, including equal invalid clocks.
- Thirty-six additional cases check exact payload selection for candidate, parent and invalid-equal branches.

The workload SHA256 is 6e43947b4fe6af5b4e130bd8e714cc2fd52393ce722460c8ae3cf6cb096f93ea. The actual qualification receipt SHA256 is 5086a0af453e8223070cf1d9a3a6338a6e5e1039d3d58d48a54bbd716230c626. Native values are recorded as hexadecimal words, avoiding lossy JSON floating-point transports.

To replay against the retained, verified ELF:

    python3 qualify_clock.py --native /path/to/CLOCK_GATE.so --expected-native-sha256 d3eabf725493b86576a3dba09356681a4cc63595ece53eecf167878614aa0cac --output /path/to/clock_qualification.json

A newly emitted binary needs its own verified image identity before use.

## Complete-Actor integration

native_clock.NativeClock verifies the ELF digest, loads an immutable sealed memory copy and exposes select(parent_word, candidate_word, actual_tick, target_tick). Its role(actual_tick, target_tick=4) method passes parent=0 and candidate=1 to the same native function and returns the resulting model index. There is no Python fallback for the tick-selection condition, and gate.calls records completed native calls.

For pure deterministic Actor score functions, selecting model index first and evaluating that model once gives the same six score words as evaluating both models and selecting each word afterward: the condition depends only on the tick. The experiment must bind this purity/determinism premise and model identity, and count actual gate and Actor calls. Native word selection does not establish the premise by itself.

The clock selector adds a computation-graph branch around existing checkpoints. Its correctness does not prove a model-quality improvement, independent holdout validity, or a favorable NDU cost/quality tradeoff. No new MCP endpoint, production adoption or deployment was performed.
