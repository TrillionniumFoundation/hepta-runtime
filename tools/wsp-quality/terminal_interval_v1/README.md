# Native interval terminal selector

This component implements the strict interval terminal decision rule as a new HIA scalar kernel. It accepts three u64 words, has one acyclic block with 29 operations, and has no borrowed memory, floating-point arithmetic, model access or training step.

The exact emitted ELF passed the installed independent Core-to-final-image refinement check. A separate IEEE-754 semantic bridge checked the actual canonical Core over all **2^192** action/lower-word/upper-word triples in the identified SMT model. The new ELF then completed **7,182 actual calls** with zero mismatches: 4,410 edge combinations and 2,772 uses of already saved TRAIN rows. No old native suite was rerun.

These are decision-kernel results. The supplied intervals have not thereby been calibrated, and no model-quality, world-coverage, population-gate or deployment approval follows.

## Exact contract

`wsp_terminal_interval(parent_action: u64, lower_bits: u64, upper_bits: u64) -> u64`

The endpoint arguments carry exact IEEE-754 binary64 encodings. Rules are applied in this priority order:

| Condition | Return |
|---|---:|
| Action greater than 5 | 7: invalid action |
| Otherwise either endpoint is NaN, infinite, below 0 or above 1 | 6: invalid endpoint |
| Otherwise both endpoints are individually valid but L > U | 8: reversed interval |
| Valid ordered interval and action 0–3 | Parent action |
| Valid terminal action 4/5 with L > 0.5 | 5 |
| Valid terminal action 4/5 with U < 0.5 | 4 |
| Remaining valid terminal interval, including 0.5 | Parent action |

Return codes 6, 7 and 8 are rejection codes, not model actions. An invalid interval rejects even when the supplied parent action is nonterminal. Invalid action takes precedence over all endpoint failures.

Both signs of zero are valid and compare equally. The Core explicitly normalizes negative zero before ordering and half comparisons, so both [-0,+0] and [+0,-0] are valid zero intervals. A point interval [0.5,0.5] preserves the parent, including parent action 5. This deliberately differs from the older point-majority kernel's tie-to-4 rule; that older kernel and its evidence remain unchanged.

The native function does not construct the interval or compute a calibration threshold. The upstream contract must separately identify the probability event, model and target laws, interval construction, numerical conservatism and valid calibration provenance.

## Implementation and artifact identity

| Artifact | SHA-256 |
|---|---|
| Submitted Core including newline | `a21e9f6bfeb7f84c87303ce949474ac900e61a8c220442221673db79f44ac81a` |
| Exact canonical Core, 3,728 bytes | `10401d7b61d6707e4a54703cf944ba95cbbc29468e22bd5ce08a68b95be52c74` |
| Actual direct object | `d487ede015fa4af0840f0108875141aa57acb264cd1db972fb7b4a8473b14d21` |
| Actual shared ELF, 13,728 bytes | `e6139107669e369ae743003c09e818d1f27863fb3dfdcb68517f8aadee2c6f64` |

The live HIA tools retained the source, workload, objective and cost policy, created an isolated context and candidate, admitted Core, emitted with `hia-direct`, and verified the exact final native artifact. No C/Rust generator, LLVM code generator or external assembler was used. GNU ld linked the emitted object. The installed backend SHA is `929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe`; full installation/profile and tool receipts are retained.

The HIA workload schema permits at most 512 cases. Its context therefore binds all 21×21 endpoint combinations for parent action 5, totaling 441 cases. The independent native qualifier separately executes the complete requested 10×21×21 boundary grid. No partial context workload is represented as the full 7,182-call qualification.

The caller binds the ELF hash, copies its bytes to a memfd, installs and verifies all four Linux seals, and invokes the actual three-u64 export. Stable Linux UAPI seal values are checked against Python names where exposed. The wrapper does not implement routing in Python. Python's numeric reference is used only to compare observed native outputs.

## Three distinct verification layers

### Core admission and actual-machine refinement

Core admission is the installed verifier's acceptance predicate, not a language-soundness theorem. Encoding check is same-implementation reemission identity, not independent semantics.

The separate `lowering_refinement` check uses the independent supplied-ELF Core/x86/ELF models. It checks the exact retained object and final shared library without regenerating those proof inputs. The caller-contract query is SAT; the four violation queries for memory bounds, SysV stack/register preservation, modeled termination and Core/final-image return/abort agreement are UNSAT.

The result identifies 183 decoded instructions, 120 terminal machine paths and 2,179 symbolic steps. Its maximum observed modeled stack use is 392 bytes under the stated live 16 KiB caller-stack assumption. The raw validation elapsed time is 1.012224356 seconds; that is a checker wall interval, not full HIA-service CPU accounting.

The complete assumptions and unproved obligations remain in `VERIFY_NATIVE.public.json` and the machine proof receipt. They include the identified Python/Z3 models, the actual caller and loader, sequential execution, live stack and absence of hostile interposition. Complete hardware ISA refinement, arbitrary faults/signals/concurrency and whole-language soundness are not claimed.

### IEEE semantic bridge over all word triples

`prove_ieee_semantics.py` reads and hash-checks the exact canonical Core, then interprets its admitted unsigned operations into bit-vector formulas. Its independent reference decodes the two words as Z3 Float64 and expresses finite [0,1] validity, numeric interval ordering, strict majority, parent preservation and the rejection priority.

Eight counterexample queries were UNSAT, including the complete output comparison, endpoint validity, valid-interval ordering, nonterminal preservation, ambiguous-parent preservation, action-error priority, signed zeros and the half-point case. Six domain queries were SAT to expose meaningful valid, invalid, reversed, strict-positive, strict-negative and ambiguous cases. All 14 exact SMT files and their results are retained.

The all-input claim is conditional on the named interpreter, Z3 Float64/bit-vector semantics and separate native ABI/refinement assumptions. It is not a kernel-checked proof of Python, Z3 or a complete hardware specification.

### Actual native calls

The fixed endpoint set includes both zeros, subnormal boundaries, 0.25, the three words around 0.5, values around 1, maximal finite values, infinities, NaNs and negative values. Actions include 0–7 and two large invalid u64 values.

The actual qualifier executed:

| Dataset | Native calls | Outcome |
|---|---:|---|
| 10 actions × 21 lower words × 21 upper words | 4,410 | Zero mismatches |
| 1,386 saved TRAIN point intervals [p,p] | 1,386 | Zero mismatches; seven terminal directions changed |
| The same saved TRAIN actions with [0,1] | 1,386 | Zero mismatches; every parent action preserved |
| **Total** | **7,182** | **All passed** |

The original saved TRAIN gzip is exactly 75,040 bytes, SHA `c616a4779b2334b133529c3acd64d3d71f86a75a85e72e10c04fea3d7aeabadd`. It is copied from the existing research artifact, not regenerated by an Actor. The original input is rechecked after qualification. The point and full intervals are mechanical controls; they are not actual calibrated confidence intervals.

Every native output is appended with all three hexadecimal input words, expected and observed result, case identity and match flag, followed by fsync. Failures retain their last attempted input and the completed prefix. The private archive contains the 1,282,478-byte full observation log and its 53,945-byte compressed copy. There were zero new Actor calls, worlds, entropy draws, training steps, holdout reads or GPU use.

## Cost and interruption accounting

The complete fresh native qualification process used **0.545010 CPU seconds**, **7.227773325 wall seconds** and **28,600 KiB maximum RSS**, including imports, input verification and per-output fsync. Its internal 0.492216278 CPU seconds is a subset.

The complete fresh IEEE proof process used **0.429338 CPU seconds**, **0.465498537 wall seconds** and **88,264 KiB maximum RSS**, including imports and evidence writes. Its internal 0.295370243 CPU seconds is a subset. Both processes exited 0 with empty stderr. These costs do not include HIA-service discovery/build/verification CPU, which is not reported as zero or silently folded into these subprocess totals.

Before new source materialization, the local executor disconnected. No new native call had run there. Work continued in a durable remote research directory. One remote source-preparation request was rejected because its executable was relative; the corrected absolute-path request is separately retained. The first native-verification tool response timed out at transport; reconciliation with the same request key returned the authoritative completed proof for the same artifact. These events are retained and are not converted into extra successful experiments or duplicate native tests.

## Reproduction and integration

The public component contains generator, Core, contract, frozen edge domain, HIA context workload, sealed loader, qualifier, proof source, exact proof queries, scoped receipts and process costs. The private archive additionally contains the actual object/ELF, original TRAIN rows, complete native observations, raw tool journal, process status and source capture.

Use the discovered HIA artifact/context/candidate/verify/emit interfaces with the retained requests and exact profiles to reproduce the native build. The canonical source and expected ELF hash must match before invoking the qualifier. With the retained inputs in a new component directory:

```bash
python run_with_cost.py --mode native --base /absolute/new-component-directory
python run_with_cost.py --mode ieee --base /absolute/new-component-directory
```

The IEEE mode needs the recorded Z3 4.15.4 environment. Each mode refuses to overwrite an existing output or cost receipt. The real integration boundary is an upstream calibrated interval and a supplied parent action; this standalone decision kernel grants no coverage, profitability, global NDU guarantee, production registration or deployment permission.
