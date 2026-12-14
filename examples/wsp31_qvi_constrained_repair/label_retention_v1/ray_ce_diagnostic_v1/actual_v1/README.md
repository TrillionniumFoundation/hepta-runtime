# WSP31: retained-ray CE certificate results

## Outcome

The one frozen job `1a27653c560-10ced-1af5b` completed with authoritative succeeded/exit 0, status **FIXED_POOL_DIAGNOSTIC_COMPLETE**. Both intercept families have **15 strictly positive derivative certificates, one certified nonpositive derivative, and zero unresolved rows**. Selection rank 14 is the nonpositive result in both; it is preserved.

A single positive derivative, together with convexity of real CE along the fixed ideal ray, proves that every real positive scale violates that protected row's CE nonincrease relative to its own ideal scale-zero CE. The 15 witnesses in each family separately supply that sufficient obstruction. This excludes one ideal ray, not every F64 encoding or another direction in the 90-dimensional head.

The midpoint remains **CACHE_PRIMARY_GATE_REJECTED** and the original weak-label LP remains **REACHABILITY_UNRESOLVED**. The original parent and all acceptance gates remain unchanged. No accepted checkpoint, original-oracle forward or production edit is produced.

## Frozen selection and separate families

Source/root review was published before dispatch in commit `edc3be0a9df5075dce8af7a7783c6a5e323e3022`. Source SHA: `90e3b110f9559f07d180d6c7521239b06d894f0e4dba33b44b09ac2eefb7590f`; plan SHA: `8304e83182fe43cc8123086e4f4d30ae58c856b19a957a0f74118e0939c21bb0`; request SHA: `bcf87f7f13d5094f0e3bdbc806a0f0c3aa1dd7574879866e8c0608d7a72686c6`.

The pool was the 16 smallest original row IDs in the existing fit protected-CE-increase list. This is disclosed post hoc diagnosis on exposed retained evidence. Derivatives did not select or replace rows.

| Intercept | Positive | Nonpositive | Unresolved |
|---|---:|---:|---:|
| Exact rational feature-by-parent head | 15 | 1 | 0 |
| Exact dyadic stored baseline logits | 15 | 1 | 0 |

Both use the same exact retained feature-by-LP-direction product. Rank 0 has rational derivative lower bounds approximately 0.005368025786044799 and 0.005368025786044811 respectively. Decimals are for display; exact rational comparisons decide the certificates. Mathematical CE of stored machine-logit words is not automatically identical to the original floating exp/reduction/log gate.

## Arithmetic and actual costs

For each row, L''(lambda)=Var_softmax(z+lambda*d)(d)>=0. The numerator N=sum_j exp(z_j-max(z))*(d_j-d_y) has a strictly positive rational lower bound for each positive witness. No epsilon is used. Each exponential uses degree-64 Taylor plus a positive geometric tail, reversed positive reciprocal bounds, and P256 outward dyadic rounding before and after every interval square. The full traces are private.

| Operation | Actual |
|---|---:|
| Scientific wall / CPU seconds | 0.599998128018342 / 0.5113517989999999 |
| Existing input files / bytes | 9 / 3,062,198 |
| Selected rows | 16 |
| Fit NPY payloads opened / rows decoded per payload | 6 / 16 |
| Parent head / retained direction words | 90 / 90 |
| Exact parent-logit / direction-logit rows | 16 / 16 |
| Derivative rows attempted/completed | 32 / 32 |
| Exp enclosures attempted/completed | 320 / 320 |
| Exact-zero exp cases / Taylor-tail cases | 32 / 288 |
| Taylor terms / range halvings / outward squares | 18,720 / 1,162 / 1,162 |
| Outward endpoint roundings | 2,900 |
| Original-oracle / new baseline / LP / QP / BP | 0 / 0 / 0 / 0 / 0 |
| Test / new scales / new directions / encodings / writes | 0 / 0 / 0 / 0 / 0 |

Limits were 1 CPU, 512 MiB, inner 120 seconds and outer 180 seconds. Exact affine products are explicitly counted retained-evidence arithmetic, not full-model forwards. Platform exp/log calls were zero; no numerical trial or repeated qualification preceded the unique run.

## Launch and complete collection

Stable key: `wsp31-ray-ce-derivative-20261214-5177-v1`; launched/reused=false; request digest `d9714bd3cc085ba2e06e92b2b8ab10d64a62cca15f33d25e25229812155527d9`. Staging job `1a276533e9e-10ced-1af54` succeeded; all nine package files were independently read back byte-for-byte. Science stdout is complete at 10,471 bytes, stderr empty. Start, status, staging and log records are included.

Five raw public files and all 34 private members were collected. Private members are 32 family-row records, SELECTION.json and INPUT_AUDIT.json. Private row IDs, vectors and weights are not published.

| ZIP | Bytes | SHA-256 |
|---|---:|---|
| Private, 34 members | 236432 | 87f85dbcfc08781e67e4b5a9046960cf9b2df1a9e28e943d60412a215d8df5ea |
| Public, 5 members | 12049 | 0640e8054270627d9f1be9eae8f0cf5dc178c9e4d019bff066e72c87dba5d537 |

Metadata collector `1a27655afc6-10ced-1af78` succeeded with nine hash/archive/receipt checks. Four version-pinned private chunks and every ZIP member were independently verified locally, with five checks passing. Collection decoded no scientific arrays and recomputed no derivatives, losses, solver or model. ROG paths/member identities are in collection manifests. Local private extraction: /tmp/wsp31_ce_ray_collected_5177_v1/private.

Root's independent rational audit is a separate receipt, not a producer or transport check. It does not import the producer functions or perform a new model forward. Head/features still depend on the earlier executor-source identity chain; arithmetic transcript verification must not be advertised as an independent full forward.

## Remaining scope

This result closes the ideal-ray CE question without a scale grid or retraining. Machine-rounding bridges, other directions, whole-head feasibility, unseen performance and global NDU quality remain outside the claim. It does not relax the protected-row gate to mean loss or rewrite any earlier rejection.
