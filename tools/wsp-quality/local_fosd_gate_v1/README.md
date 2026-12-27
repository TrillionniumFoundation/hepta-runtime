# Native local-FOSD action selector

This HIA Core function selects a terminal child action only when a supplied conservative local certificate meets an explicit learned-model rule. The scalar function does not build a conditional PMF or establish the correctness of the certificate.

## ABI and rule

`wsp_local_fosd_select(parent_action, candidate_action, cdf_margin_lower_bits, mean_gain_lower_bits, model_proof_scope) -> u64`

All five arguments and the result are unsigned 64-bit words. The candidate is returned precisely when parent is in 1..3, candidate is in {0,4,5}, the CDF margin is finite and nonnegative, the mean gain is finite and strictly positive, and scope is 1. Every other input returns the original parent word unchanged, including an invalid parent action.

CDF margin means the minimum of F_parent(x) − F_candidate(x) over the union of the complete supports. The upstream witness uses the full parent continuation policy under its own learned law, not independent environment outcomes. The terminal child substitution makes first divergence an antichain for the separate root-level model-law argument. That argument and the exact witness are external to this selector.

Scope 1 here denotes a learned-model local PMF certificate. It is a different ABI and namespace from the quality gate, where scope 1 is TRAIN and is rejected. This selector grants no statistical, global objective, or deployment authority.

## Binary64 transport

The inputs transport binary64 words without floating-point arithmetic inside HIA. CDF signed zero is admitted; mean signed zeros are rejected. NaNs and infinities are rejected. The host `lower_bound_word` accepts exact integers or Fractions and rounds down. A tiny negative CDF margin becomes a negative subnormal rather than a passing negative zero; a tiny positive mean may conservatively become zero and fail. Already rounded Python floats are rejected.

The loader uses a sealed memfd for the exact pinned ELF and calls the machine code. There is no Python replacement for the branch. A caller must select the parent full prediction whenever the returned action equals the parent action; comparing only with the child action would be ambiguous when both actions coincide.

## Actual qualification

The retained ELF SHA256 is `86214ce326819cd063f8756677e6cd3b450c82a0da0313c20d3d35edef492ccf`. All 309 actual calls passed:

- 64 action-domain cases.
- 196 bound-word combinations, covering signed zeros, signed minimum subnormals, finite extrema, infinities, and signaling/quiet NaNs.
- 45 scope/action combinations.
- Four directed-underflow cases.

There were 34 candidate selections. The host codec separately passed 265 exact rational checks and refused three float inputs. The full private qualification receipt SHA256 is `788399b4681e277c5cc0bdfce41604398981e73ecb86d4cd158d31a52190ecd4`.

Independent supplied-ELF validation discharged five obligations under the explicit Safe Core/x86/ELF model: caller nonvacuity, modeled memory bounds, SysV state/alignment, termination, and Core/final-image agreement. It examined 167 decoded instructions, two terminal machine paths, and 173 symbolic steps, with a maximum modeled stack extent of 440 bytes. This is not a soundness proof of the checker or complete ISA.

To repeat the actual ELF qualification on Linux x86-64 after obtaining the retained image:

```sh
python3 qualify_fosd.py --native /path/to/LOCAL_FOSD.so \
  --expected-native-sha256 86214ce326819cd063f8756677e6cd3b450c82a0da0313c20d3d35edef492ccf \
  --output /path/to/new-qualification.json
```

The seven-arm follow-up used this exact native selector. Its 42 simultaneous population quality packets were separately passed to the strict quality ELF and all returned rejection mask 30. Passing an own-law local certificate therefore is not described as independent-environment or population qualification. See the package-level `FOSD_HOLDOUT_NATIVE_RESULT.json`.
