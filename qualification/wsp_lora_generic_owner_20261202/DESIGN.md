# One immutable pocket4 LoRA adapter: storage qualification

## Scope

This protocol uses the native generic safetensors inspector, Standard1024 single-tensor patch owner, and exact inverse owner. No network execution, model-quality improvement, production pointer update, or NDU price is inferred from artifact creation.

The source is the immutable pocket4 candidate whose full file SHA-256 is 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0 (9988 bytes). A verified private research copy is the only patch source. It has 2379 F32 elements in six tensors: model.act_head.2.A [1,64], model.act_head.2.B [2,1], model.scorer.1.A [2,768], model.scorer.1.B [4,2], model.scorer.3.A [1,768], model.scorer.3.B [1,1]. The current Laya ACT/ESCALATE task is distinct from the 4324-element Hepta Neuron renewal policy.

The fixed candidate changes exactly two elements of one tensor, model.act_head.2.B, in one publication. It requires the existing two words to be finite nonzero exact sign opposites. B[0] moves by one F32 representable step toward positive infinity; B[1] is the exact sign-opposite of that new word. Overflow, a failed source/layout/symmetry check, or an excessive effective radius stops without a candidate. No other proposal or chained patch is allowed.

## Effective-weight budget

The actual forward uses the first 64 action-head columns and has no alpha/rank scale, so W_eff = B A on those columns and zero on the others. The A words are frozen. Let delta = B_new[0] - B_old[0]. Exact dyadic arithmetic verifies

    ||Delta W_eff||_F^2 = 2 delta^2 sum_i A_i^2,
    ||Delta W_eff||_max = |delta| max_i |A_i|.

The frozen sufficient budget is ||Delta W_eff||_F <= 2^-20, checked by its squared exact-rational comparison. This is not a factor-space L2 or LoRA gauge certificate. Both absolute old/new BA matrices and their differences are retained privately with exact dyadic numerators and denominators. The native generic owner only enforces the original 1024-element single-tensor byte contract; the independent driver authenticates this effective-weight budget against the same complete source/candidate bytes.

## Native execution

An isolated Rust research example delegates to the unchanged public native inspector and generic patch/restore functions. It accepts an explicit private runtime configuration and one typed operation, validates its compiled source identity, and delegates the existing isolated model-parser worker before creating runtime threads.

The final budget is one metadata identity process, one full-hash inspect request, and one roundtrip request containing the sole two-element patch and its native inverse. No synthetic negative request is issued against the private checkpoint; request-schema controls use synthetic strings only. The driver independently compares the full original, candidate, and inverse containers and confirms the 472-byte tensor-payload boundary, all six descriptors, all 2377 unmodified F32 words, and exact source/inverse byte equality.

Every stdout, stderr, pre-launch intent, native process exit and request is retained. Ordinary source/runtime drift or unexpected native failure stops the run and retains its prefix; there is no candidate retry. The operation creates research artifacts only. It does not demonstrate active serving-pointer rollback or recover a killed live model process.

## Open interfaces

The full 321,908,995-parameter base model, tokenizer, activation precision, model-level evaluation and deployment owner are not admitted here. Actual F32 staged-linear evaluation can differ from real BA algebra because of rounding. Therefore the dyadic effective-weight radius is a structural planning metric, not a behavioral bound. Actual NDU utility profiles, units, prices and amortization remain unbound, and the result is Unpriced.

Exact binary/runtime/source seals and the finite driver are required before the one actual storage roundtrip. The previous 77a24 research result and its formal CI remain frozen.
