# Original cold-trace failures and external observer controls

This is a byte-preservation checkpoint. It does not qualify a common package,
installed native Worker, fresh Agent, or new source revision.

The two archive parts reconstruct a 3,757,015-byte ZIP with SHA-256
d6750b708d78afe9b6fa5c4c2361c555ee93ac538e50c685ecdcacf400678a46.
It contains 202 original files (18,754,649 bytes) plus the exact manifest and
snapshot context. Every original member is retained in full. The verifier
checks the part and complete-archive identities, every ZIP member CRC and every
original file's complete length and SHA-256. It executes no native product.

## Preserved outcomes

| Original execution | Actual result retained |
| --- | --- |
| R8 push, run 47118228072, job 144294926533 | Cold owner hit its original 180-second deadline: 180.005401123 seconds of work, 0.021451489 seconds cleanup, zero remaining processes. Whole job remains failed. |
| R8 PR, run 47118236690, job 144294958029 | Native cold completed all 60 phases and 1,882 sources in 151.188582955 seconds, followed by 0.004338404 seconds cleanup. External trace admission refused six opaque pathname pointers. Whole job remains failed. |
| First privileged observer control, source 555e6e292ca4bdc0cd4f80dac4e491e9ea8d6276, run 47136600854 | Original 10 controls passed; the new comparison correctly failed because sudo changed the native stack, descriptor and core resource limits. The complete 51-member artifact is retained. |
| Corrected external observer control, source 7856aa4008992d3f3e66a103dab3e8c3d1ae8212, run 47138592457 | Original 10 controls and three new actual control methods passed. The complete 72-member artifact is retained, including ordinary non-dumpable refusal, explicit privileged capture, actual ignored-SIGTERM cleanup and native directory-replacement refusal. |

Both R8 jobs actually checked out Runtime
7ac33c853daa65f852db9302eaf4bf2761a09fbc. The PR artifact's 8cb5595 label names
its synthetic merge ref, not the checked-out Runtime source. The complete
12,455,947-byte original cold trace is retained, together with all selected
owner receipts, observation bytes, stdout and source-tuple records.

The six opaque calls belong to the original and modified CLI fault capsules
for closed stdin, full stdout and mmap failure. Those capsules deliberately
set PR_SET_DUMPABLE(0). The original parser rejects their missing path strings.
The correction does not reinterpret a pointer as an empty string or remove
the fault controls.

The R8 archives themselves were not downloaded in full; their selected members
were completely read through independently checked ZIP local headers, exact
deflate EOF, CRC and descriptors. The preserved index and range windows make
that limited scope explicit. The two R9 control archives were downloaded in
full and matched their advertised whole-archive digests.

Earlier transport failures and the first parser-diagnosis caller's mistaken
repository identity check remain in the original records. They are not edited
into successful executions. The deliberately tampered control receipt remains
tampered evidence, even where its untrusted JSON claims PASS.

## Readback

Run from this directory:

    python3 -I -B verify_original_records.py

The verifier accepts an explicit directory argument as well. A successful
readback establishes preservation of the original bytes. The original product
outcomes and qualification limits above remain unchanged.

## Successor scope

Runtime source 8dfed98c986b72136e06a67da2f0a6002cf4081f wires the explicit
observer into the common cold chain in PR #346, stacked on the exact R8 source.
The snapshot CONTEXT.json was frozen while that common run was pending.
Subsequent run 47141120413 failed at the actual cold stage after its source,
observer and native prebuild gates passed. That later artifact is outside this
checkpoint and is being read independently; this archive does not declare it
passed.

Source and workflow records:

- https://github.com/TrillionniumFoundation/hepta-runtime/pull/346
- https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47136600854
- https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47138592457
- https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47141120413
