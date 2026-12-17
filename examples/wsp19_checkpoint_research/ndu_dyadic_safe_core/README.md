# Checked dyadic interval accumulation in native HIA

This example implements an interval-sum step in HIA assembly and emits a real x86-64 shared ELF through HIA direct code generation. Its 58 operations and five unsigned ABI arguments fit the installed scalar Safe Core validation profile. It uses constants, comparisons, bit operations, selects and additions.

## Mathematical contract

Let S = 2^40 and B = 16 S. A caller first encloses a bounded exact root value v in the dyadic interval [floor(Sv)/S, ceil(Sv)/S], with |v| <= 16. It supplies the biased lower integer a = floor(Sv) + B and width w = ceil(Sv) - floor(Sv). Thus 0 <= w <= 1 and a + w <= 2B.

The input state after n leaves consists of A = sum(a) and W = sum(w). The exported function is:

    step(n, A, W, a, w) -> 128 * (A + a) + W + w

All arguments and the result are u64. It checks n < 64, w <= 1, a+w <= 2^45, W <= n, and A+W <= n*2^45. Arithmetic overflow or a failed guard aborts. The output's low seven bits hold the new width; the remaining bits hold the new biased lower sum. The caller increments n and unpacks the result for its next invocation.

For an admitted n, the bound n*2^45 is computed exactly from its six low bits using bit-and, compare, select and addition. Seven checked doublings compute multiplication by 128. The code contains no shift, multiplication, division, floating-point operation, loop, internal call or borrowed entry. Invalid high count bits still fail n < 64. This spelling preserves the arithmetic contract while fitting the current independent validator.

Inductively A+W <= n*2^45 and W <= n. After 64 admitted leaves, the packed result is at most 2^58, so no valid execution needs wrapping overflow. The exact mean lies in

    [(A - 64B)/(64S), (A + W - 64B)/(64S)].

Its interval width is at most 2^-40. For candidate and baseline states, the guaranteed mean-gain lower bound is (A_candidate - A_baseline - W_baseline)/(64S). A positive lower bound proves strict improvement for those exact roots; an interval containing zero is unresolved.

The caller remains responsible for exact floor/ceiling construction, the value bound, exactly 64 distinct required root identities, complete input provenance, and any additional quality or risk conditions. The width is a deterministic arithmetic enclosure, not a statistical confidence interval.

## Files

- `ndu_dyadic_step.hia`: exact assembly that was compiled and checked.
- `boundary_workload.json`: five admitted examples and nine expected-abort examples. JSON integer words are written without conversion through binary64.
- `scoped_validation.json`: exact source/Core/object/image digests, checker and solver identities, five obligation results and explicit model limits.
- `objective.json`: the three required claims used for the check.

Discover current profiles with `hia_describe`, retain the source, workload, objective and an explicit cost policy through `hia_artifact`, and create a context. Import the assembly with `hia_candidate` using format `hia-asm.v1`. Request `core_admission`, emit shared output with the discovered canonical lowering profile, then verify the native-artifact subject using the returned image and build receipt. Request both `encoding_check` and `lowering_refinement`. Finally evaluate the immutable image under the complete workload. The context used for this engineering validation allowed 600 seconds overall and 30 seconds of native execution. Same-image baseline/candidate evaluation checks correctness and does not establish a speedup.

## Observed validation and boundary

The exact final ELF digest is 513de88feb2f0e0250b6adbff36ce5aca3df2848c201f67a1fb94f9014e219fc. All three required claims passed. The independent checker recorded nonvacuity SAT and four violation queries UNSAT. It decoded 315 instructions, explored 896 terminal machine paths and observed a maximum modeled stack extent of 688 bytes. The 14 supplied boundary examples were also exercised in the frozen native workload.

The scoped all-input result assumes the stated SysV caller, live stack, loader and nonreturning abort behavior, and trusts the identified independent Core/x86/ELF models and Z3 implementation. It is not a kernel-checked proof of the complete hardware ISA or HIA language. Native abort is the observed trap behavior.

An earlier spelling used shifts and multiplication. It compiled, but independent lowering refinement returned unsupported for `int.shr.checked`; that attempt remains retained. This replacement keeps the mathematical guards and all three required claims. It changes the ABI to take the prior lower sum and width separately.

This primitive performs bounded arithmetic inside a weight-space evaluation pipeline. Weight diagnosis, policy-region search, arbitrary-precision rational preprocessing, model selection and transaction management require their respective implementations and checks. No production model was adopted by this example.
