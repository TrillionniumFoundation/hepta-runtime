# Native HIA guard for a small serialized linear circuit

`w22_dyadic_guard` is a Core-v8 HIA program that validates a restricted F32 parameter vector using **integer machine-code arithmetic**. It reads the actual stored words, checks exact linear equalities and an exact squared-norm budget, and returns two exact metrics. The compiled guard does not call Python, NumPy, a solver or a floating-point model.

This is one narrow primitive for a WSP subsystem. It does not implement general neural inference, optimize NDU, own a live model, or replace the transaction coordinator. The host still owns proposal construction, immutable source identities, support masks, full checkpoint budgets and quality evaluation.

## Measured qualification

Two independent object/shared-library builds are byte-identical under compiler commit `4eb5d1242f49745f5bceb2134e2db5f189952478`. The HIA compiler emitted the machine-code object directly; `cc` only linked that object into a shared library. The compiler's metadata explicitly does not claim backend refinement, whole-language soundness or self hosting.

On the observed x86_64 Linux host, **590/590 logical cases** matched an independent exact-fraction oracle on status and both metrics. This includes all 25 neighbors of the pinned WSP serialization regression at two budgets, 512 fixed random images, and domain boundaries. Two direct ABI calls additionally rejected overlapping buffers and a 4,097-byte extent. Invalid-domain calls left the output untouched; all logical calls preserved their input bytes.

The 25-candidate repair neighborhood has two accepted candidates at the declared relaxed budget and zero at the exact real-minimum budget. This reproduces the mathematical outcome of the CPU finite synthesizer in `hepta-private-ci`, using HIA machine code for validation. It is not a new model quality experiment. The approximately 0.020-second qualification duration includes the 590 host/oracle comparisons and two ABI checks; it is not a kernel throughput benchmark or comparison with training.

Key identities:

| Artifact | SHA-256 |
|---|---|
| HIA source | `91cf4c34e4d1913be5013e4830ab51cc1d4de8234bb64ef4fd4125f780906ac7` |
| Native machine text | `75390c2a73ba9cc61fcc9224307fd276495912c998373a278752fdb7d1602ac5` |
| Linked shared library | `389c60d110f2dfc595bb033510892d43c6328e919fd5555af5c52af68376568a` |
| Qualification result | `e25674bda080efe7d9bd12871df09093bd87d75d98ed63ccadfa75b7d4e45326` |

The source, protocol, fixture, build record and full per-case result are versioned. Generated binary objects can be rebuilt with the commands below; they are not committed. The checked-in build record is evidence of the observed build, not a substitute for verifying newly built bytes.

## Exact domain

The input contains one to eight stored F32 values. Each must have magnitude at most four and lie exactly on the grid `2^-26`; both signed zeros are accepted. Values outside this domain, including finite off-grid values, are rejected. Up to eight linear equalities use integer coefficients from -8 to 8 and targets on the same grid. The squared-norm budget is an integer in units `2^-52`.

The guard therefore covers many small bounded linear controls, but **does not cover arbitrary HeptaTrader matrices or all F32 weights**. A real-valued budget `beta` can be compiled into `floor(beta * 2^52)` by a trusted exact host calculation. This floor is mathematically equivalent to comparing the integer squared norm against beta; no tolerance is added.

`PROFILE.json` specifies the complete 176-byte input and 16-byte output layout. Reserved/inactive fields are not interpreted; a surrounding transaction must still bind the entire byte image and its schema. There is no hidden state or model pointer. Statuses 1–3 reject malformed/domain inputs without writing metrics. Once all input fields are valid, statuses 0, 4 and 5 report the exact norm and maximum equality residual. A budget failure takes precedence if both mathematical gates fail. Borrowed-buffer ABI errors use the compiler's distinct encoding.

## Rebuild and run

From the repository root, with the exact compiler checkout available:

```bash
python -m examples.wsp22.dyadic_linear_guard.build /absolute/path/to/Hepta
python -m examples.wsp22.dyadic_linear_guard.qualify
```

`kernel.author` is a restricted authoring source used by `author.py` to generate the checked-in `.hepta` program. The build checks that regeneration produces the same HIA bytes and rejects a different compiler commit or tracked compiler modification. `native.py` requires an externally approved build-record SHA, verifies that record and the source/object/shared-library identities, and loads a private immutable copy. The qualifier owns the just-built fixture; an agent caller must obtain the approved SHA from its trusted plan, rather than reading it from an editable build path. A separate check verifies rejection before load when this expected identity differs. Python only marshals the buffers and reads the returned metrics. `oracle.py` is used by qualification, not by the guard.

The pinned related regression is [CI commit 311d62f](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/311d62fbd1a8e4b1d44f6ee361f58cb5a216d170/qualification/wsp_r22_20261217/library_contracts). `FIXTURE.json` records its exact result digest and source parameter words. In that example, ordered three-term F32 execution was already unchanged before correction. Our conclusion is exact preservation of the stored real-linear map, not an improvement in that execution or in model quality.

## Integration boundary

A trusted validator can use this guard for a circuit whose complete arithmetic contract fits the declared domain. The remaining pipeline must bind the circuit to the actual checkpoint and graph, enforce all other support and budget constraints, execute the approved quality evaluator, and preserve failure/rollback evidence. A passing result here is one necessary mathematical check; it cannot approve a full-model edit by itself.

This standalone example does not register an MCP tool or alter the existing Rust owner. It can be integrated alongside the F32 transaction and trusted-validator work without importing the separate F64 fit53 research owner's dtype or scientific contract. Repository release, Rust feature-matrix and platform gates are not claimed by this example's local HIA qualification.
