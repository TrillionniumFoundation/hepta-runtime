# V2 evidence supplement to the frozen 413 reader publication

This supplement appends evidence to the frozen v1 tree `258c68f5ae3a0b274bae1ba011e4b9660c98df13`. All 85 v1 public files remain byte-for-byte identical, including its README, projection map, complete source manifests, old failures and logs. The 13 source modifications are unchanged. The actual commit parent remains `413d0984dd5e3cf40909c264a728d69780668d04`; the fixed tested source remains `2cfad8b211eb9bb37ddc8ddc7a49db1a6a64e0ed`, tree `a7fbc66b790b09ebe3b70fde7b68df93f7b9f26d`. V1 is an evidence-tree base, not a replacement commit parent.

## Added records

The complete `runtime-2cf-source-relation-review-final.json` adds the read-only JSON, AST and byte-replay review of 65 source files. Its original 31,431-byte SHA-256 is `2e7457bbfaeec7e8943c43dfccf20942ee24355eb41c4ec053eb168a877309cb`. It checks complete source relations and inverses without importing repository modules, executing qualifiers, running race controls or generating native code. That source-review result provides no original-suite or whole-300-second qualification.

The data flow is precise: current -> 413 -> 53 is fully checked first. The current tuple is then independently projected to 2609 and 2594. Returned 53 bytes are not relabelled as physical current files. The earlier list of domain sizes should be read with this distinction, not as an assertion that every later projection consumes the preceding returned bytes.

The v1 publication review separately rechecks the complete mode/blob tree maps, independently recomputes the parent/source/publication Git tree identities, verifies all 85 public payloads and 82 private archive members, and checks all 17 v1 path projections. It also identifies the source-relation report missing from v1. Its reviewer previously prepared v1; the report calls this a separately implemented mechanical revalidation, not a different-reviewer authorship claim.

The new strict source-only 13-method gate record has status **NOT_RUN_STATIC_GUARD_INCOMPATIBILITY**, with zero methods run. Original loader paths import `ctypes`; this Python standard library's first import performs `PyDLL(None) -> CDLL.__init__ -> _dlopen(None)`. The proposed prohibition of every `ctypes.dlopen` therefore led to stopping at static review. No preload, stub or guard exception was introduced, and no test process, new worktree, native qualifier main or FIFO experiment was started. This dependency does not establish that the original 13 methods would fail or that native qualifier main would run. The original test source is already preserved by the source history and is not duplicated in this supplement.

## Result boundaries remain unchanged

| Evidence scope | Retained result |
| --- | --- |
| Seven complete 2cf suites | 269 methods PASS, zero skips |
| Appended original 13 methods on the current 2cf tuple | FAIL: 10 OK, two failed methods, one error method; five failure records |
| Complete recorded 2cf nine-command group | FAIL; 900-second per-command diagnostic bound |
| Fixed b00 corrected-sparse 300-second reproduction | FAIL; no transfer to 413 or 2cf |
| Original later session 95549 | unknown |
| New stricter source-only 13-method gate | NOT_RUN_STATIC_GUARD_INCOMPATIBILITY; zero methods run |

The retained complete-413 source preimage PASS is a source-input receipt. It is not a terminal result for session 95549 or a current-tuple test qualification. The additional 13-method audit command is not a direct top-level Runtime CI command. Native campaigns, whole installation, current product activation and whole-300-second qualification remain unclaimed. The historical CI observations inside v1 remain historical; this preparation obtains no new CI terminal result.

## Independent checkpoint branch

The proposed branch is `audit/hia-runtime-413-reader-checkpoint-20261209-698def`. At the fixed parent and source, `.github/workflows/ci.yml` has identical bytes and its push filters are `main`, `hepta-runtime-base`, `feature/**`, `feat/**`, `codex/**`, `fix/**`, `perf/**`, and `experiment/**`. The proposed `audit/` name does not match, so this fixed workflow does not select a Runtime CI run for that branch's push.

Its concurrency key uses workflow name plus PR number or full ref, with `cancel-in-progress: true`. An independent branch ref differs from the original repair branch and PR 437 groups. This is a fixed-workflow inference, not a claim about every other Actions workflow. No branch, PR or dispatch is created during preparation; the original repair ref is not moved.

## Custody and projection

Four complete new originals are retained in a separate small archive, with every member read back. V1's existing 82-member archive is retained by its original byte identity and is not duplicated. This supplement's `PROJECTION.json` records each new original/public byte identity. Only the full private Python installation prefix in the strict static report is replaced with `<recorded-python-prefix>`. All status fields, counts, source pins, original hashes and dependency excerpts remain unchanged. Public path placeholders are evidence redactions, not executable replacements for the original locations.

The local prepared metadata records the new full publication tree, the unchanged v1 relationship, all source and evidence blobs, and cumulative 40-entry tree batches based on the actual 413 tree. The supplemental source relation and static records add evidence; they do not turn any retained FAIL, unknown or NOT_RUN into PASS.
