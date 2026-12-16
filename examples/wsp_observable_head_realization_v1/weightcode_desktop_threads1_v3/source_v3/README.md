# SCAN published program: one-thread adaptation v3

This source-only package proposes one new numerical configuration after the original Desktop CLI attempt timed out at the author's unchanged300-second program limit. The historical attempt remains a failed direct CLI reproduction. No execution is included in this package.

## Source-derived issue

The pinned CLI `reproduce()` hardcodes `memory_bytes, threads = 8 * 2**30, 4`. Its `--threads` option sets the parent environment but does not override this runner. `isolated_environment(runner.threads,...)` sets the subprocess OMP/OpenBLAS/MKL environment again. Merely changing the CLI option would leave the program configured for4threads.

The new thin wrapper calls the original `scan.run(out, UnisolatedRunner(...,threads=1))` with no scientific options. It changes the configured thread count in both parent and program. The original program, forward, module.run, replay, test reconstruction, batch sizes, input hashes and300-second deadline remain byte-identical. The six reused files, owner mechanical replacements and audit path-only change are indexed in the review package.

This does not prove four active threads caused the timeout. The frozen transformer has four128-wide blocks, and the original update performs many dense forwards before its first print. Empty driver logs do not identify the stalled operation. One-thread execution is a fixed, falsifiable configuration repair; it is not a promise of speed or success.

## Exact result remains necessary

Changing threads can change F64 reductions and the resulting F32 weights. No numerical result is inherited. The original expected child hash,257changed words, test identity, new/old exact-match counts and all result audit predicates remain required. A completed child with a different hash is retained as a mismatch, never relabelled an exact reproduction.

## Custody and limits

Original environment/source/assets are read-only. The owner checks the original timeout receipt, stderr and entire old output manifest before and after. It copies only existing pinned download bytes into fresh `paper_out_threads1_v3`; no old file is deleted or overwritten. A fresh `attempt_threads1_v3` is an exclusive one-use barrier. Preparation partial files remain on failure.

One CPU0,4GiB H resident limit,8GiB child address-space cap, CPU350/351, original300-second program,360-second command,5-second direct reap,10-second adopted reap and420-second H deadline are unchanged. The existing public-libc pidfd helper and exact own-child cleanup are unchanged. Failures or UNKNOWN never trigger an automatic retry, new key, increased time or changed batch. Platform loss or external SIGKILL remains unresolved unless original evidence establishes the outcome.

`PROTOCOL.json` is the retained historical v1 document. `THREAD_AMENDMENT.json` defines this v3 adaptation and its limits. `SCIENCE_REQUEST.json` is unexecuted. Stage source and science are separate root-authorized actions. The source stage can parse the seven Python files as AST; it imports no science and creates no model.

This is a reproduction of one exposed historical author program, not new LLM synthesis, fresh holdout evaluation, all paper cases, a matched training study or a Hepta weight repair.
