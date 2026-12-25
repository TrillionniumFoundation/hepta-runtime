# Confirmed actual159 owner, recovery and native affine integration

**Completed, exit 0.** The fixed accepted candidate passes the finite evidence gate, the fixed rejected candidate fails its real quality gate and restores the complete zero159 parent, and the same file-backed owner survives the predeclared crash/reopen cases. Nothing was deployed, committed, or written into an existing runtime checkout.

The completed public result is `QUALIFICATION_SUMMARY.json`, SHA-256 `290bd1b4ab8cccaf8c3801d5ebf606f263d60d72b8ff633a6b36cf64185091a0`. `ALLOWLIST.public.json` gives the exact public parameter identities. `COST_LEDGER.public.json` includes both qualification attempts and both source freezes. Raw results, original failures and the first frozen source archive are retained in private evidence.

## Exact public allowlist

Both objects may be staged so that the owner can check their evidence. The native quality decision determines acceptance; membership in this list does not grant acceptance.

| Candidate | Exact parameter SHA-256 | Result |
| --- | --- | --- |
| `teacher_occupancy_direct__budget_bias` | `cb3a6044e66ebe014aae7c3714bf1991d392c84a815dba68c7dcd19e01694d57` | Accepted; all 12 cohort/law/baseline groups pass |
| `original_support_direct__budget_bias` | `c5dd4ae75c8b33da6e813529e5617c723843f678a0055478aca65245327e50e3` | Rejected; 4 of 12 groups pass; exact parent restored |

Each object contains 1,272 bytes and changes 159 F64 words. Both satisfy the original exact radius `708199901541993/1125899906842624`. The parent is the 159 positive-zero-word object, SHA-256 `fbb4fa31c3fa0c14ccb3fe426e39dcad529b17e379309c0adbe27fcc93feba50`. The unchanged control profile is `fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d`. All other candidates, altered edits, wrong control profiles, changed owner identities and caller-supplied acceptance flags are rejected.

The quality contract uses pooled512, IID256 and OOD256, both saved laws, and both E6 and zero159 baselines. For every group, candidate mean lower must be at least baseline mean upper; candidate CVaR95 and calls upper must each be at most baseline lower; candidate J lower must be strictly above baseline J upper. The four interval comparisons execute in HIA. Python transports the original endpoint words without computing differences or J. Exact equality follows the complete mask and first-index tie contract.

The rejected object fails IID mean/J against both baselines and IID risk against zero159 under both laws; it fails pooled mean/risk against zero159 under both laws, plus pooled learned J; it also increases OOD calls against E6 under both laws. These observations are retained rather than replaced by an artificial rejection predicate.

## What was joined and qualified

`confirmed_owner.py` adds the new immutable candidate/evidence contract around the original `SnapshotOwner`. `recovery_v3.py` versions the three image-binding methods needed to use the formally admitted word-patch image, while reusing the original file lock, identity checks, quarantine and SQLite lifecycle. Neither the original owner nor recovery_v1 was modified or monkeypatched. `backend.py` captures actual official-service buffers into an fsynced file CAS and records the exact code generation and leases.

The actual affine qualification is exactly development_000 rows 0–7 for the two listed candidates: **16 unique candidate/row pairs**. Repeated transaction and restart scenarios produced **40 actual row calls**, with zero exact-score/action/tie discrepancies, zero saved-F64 action discrepancies and zero actual transport refusals. All six native scores were checked against an independent Fraction oracle outside the owner decision. The kernel consumes the staged parameter bytes, cached 53-feature vectors, six parent scores and full legal masks; no new encoder forward, world, PMF or fitting was run.

The completed run made **255 official native calls**: 40 actual affine calls and 5 affine boundary calls, 192 real quality comparisons and 6 quality boundary calls, and 12 patch/inverse calls. It used 11 subprocesses, five planned SIGKILLs and 33 newly acquired official leases, all released. There were no new compiler emissions, Worker admissions or ctypes calls. Existing generation-1 admissions for the pinned HIA word-patch and affine159 images were reused; quality comparison and actual affine computation use separate leases of the same affine image.

The preserved cases cover native parameter output durable before SQLite publication, published parameters before quality, committed accepted quality before process death, and death after an inverse output became durable but before rollback publication. Reopen starts quarantined. Incomplete work restores only its exact parent with a fresh lease; a committed accepted object is consumed only after fresh admission. Duplicate stage, decision and recovery requests do not repeat native execution. An intentionally short inverse output produces native status 1 without writes; its failed recovery is followed by an interrupted second attempt and a successful third attempt. The durable recovery ledger remains **failed → interrupted → complete**.

Boundary checks retain Q96 underflow at both signs of 2^-97, out-of-range and nonfinite refusals, two malformed atomic affine refusals, first-index ties, a native 2^-192 product and 2^-57 comparisons. These tests do not widen the fixed Q96 domain.

## Preserved first failure and correction

Attempt 1 returned exit 1 after 18 official native calls. Its first actual metric comparison used `risk53_exact_action`, whose unchanged contract requires STOP=0. The arbitrary endpoint pair violated that contract and received native status 12 with an untouched output. No quality acceptance occurred; all three leases were released.

Revision 2 uses the already admitted affine159 image, whose contract accepts six arbitrary parent scores, to compare endpoint pairs with zero weights/features. Positive nonzero STOP and negative-score regression cases were added. Candidate parameters, row subset, evidence, native sources and the original resource limits stayed fixed. The earlier source freeze, its full source/configuration archive, raw failure and cost remain available. `REVISION.json` records this correction explicitly.

## Cost ledger

| Measured operation | Exit | CPU seconds | Qualification wall seconds |
| --- | ---: | ---: | ---: |
| Source/input freeze 1 | 0 | 0.233469 | — |
| Qualification attempt 1 | 1 | 5.427912 | 4.974561926 |
| Source/input freeze 2 | 0 | 0.191658 | — |
| Qualification attempt 2 | 0 | 67.749297 | 68.161257640 |
| Cumulative measured preparation and qualification | | **73.602336** | **73.135819566** |

The original limits remain 120 CPU seconds and 240 execution-wall seconds. Across both attempts there were 273 official native calls and 36 leases acquired/released. The root's completed 218.888919699-CPU explicit replay was only bound by its receipt; it was not repeated or charged as work performed here. `STATIC_REVIEW.public.json` separately reports the final read-only source/artifact checks and packaging cost.

## Portable commands

Run in a fresh source copy of this addon alongside the unchanged `recovery_v1`, `affine159_v1` and exact-gate sources. The environment variables below must point to the authorized, already existing pinned inputs and private admission states. The freezer validates their identities and refuses missing or changed inputs. A shipped frozen copy already has `SOURCE_FREEZE.json`; preserve it rather than overwriting it to bind another machine's private paths.

```bash
python -B freeze.py \
  --runtime "$WSP_RUNTIME" \
  --review "$FRESH2_REVIEW" \
  --fresh "$FRESH2_RUN" \
  --replay "$FRESH2_REPLAY" \
  --fixture "$AFFINE159_FIXTURE" \
  --development "$BUDGET_VALIDATION" \
  --ray-admission "$RAY_OWNER_ADMISSION" \
  --affine-admission "$AFFINE159_ADMISSION"
python -B qualify.py --output "$CONFIRMED_OWNER_OUTPUT"
```

The output directory must be new. The actual retained freeze commands exited 0 twice; the two qualification commands exited 1 and 0, respectively. Exact local commands, subprocess exits, SQLite databases, native input/output buffers and event logs are in private evidence. Only official APIs acquire, invoke and release the isolated admissions; this addon creates no cloud job or new runtime.

## Scope and integration

The independent fresh2 review and the completed 1,026-artifact byte-equal replay are pinned into the evidence identity. The historical missing pre-entropy dependency pin remains explicitly recorded; replay does not retroactively create that timestamp.

This is a finite saved-evidence engineering admission with unknown actual edit cost and unknown J after edit cost. `production_adoption=false` and `population_qualification=false`. It does not qualify a full encoder/planner in HIA, all fresh-world affine rows, power-loss hardware behavior, or external concurrent revocation of another process's leases. Freshness here is enforced by the wrapper's ownership of newly acquired official leases and its release registry, with official lease validation on every native call.

There are 764 Python source lines: 392 in the owner/evidence/backend/recovery addon and 372 in the source freezer and meaningful subprocess qualification harness. This exceeds the initial soft 500-line target when the harness is included; the original native sources are reused unchanged.

Integrate as a new `confirmed_owner_v3` addon beside the existing owner/recovery/affine components on the current runtime branch. The current source freeze is `1e69a3980ccf5cae2050a316721a6d9e1d2bf2111c34fdf9d14e8a4e6335b403`; no Git operation or runtime publication was performed here.
