# Convergence of the runtime source captures and the two current compiler campaigns

**Scope correction:** The earlier two 300-second runs used full source checkouts,
not the inherited sparse checkout. The current inherited provider also has a
separately reproduced blocking-open gap. Read
[QUALIFICATION_SCOPE_CORRECTIONS.md](QUALIFICATION_SCOPE_CORRECTIONS.md) and its
three exact receipts alongside the source and gate evidence below.

## Fixed source identity

This candidate is the actual local Git commit
`3a017a709f8a25617926f67b849d47432bb946b3`, with parent
`39e1f996e666b732466a0f33ccd184ec3e6d5bf4` and source-only tree
`308ee5c106da56636fe570f0b94f9a9ee56c5198`. It contains 8,460 files and
318,705,901 source bytes. Its 254 changed paths comprise 239 restored control
inputs and 15 modifications. All 8,206 other files from the actual parent keep
their complete Git blob and mode identities. The source-only candidate does
not contain this evidence directory.

The previous local `9a042852ff48fb647700f5f722293edf68d71ef2` candidate was
never published. Before publication, the remote branch legitimately acquired
`ed46244b3820453cec0c46dd689ab33708061346` and then the parent named above.
Those commits added a source-capture-aware current compiler provider and a
separate, explicitly selected `7dffa867` compiler campaign. This candidate is
derived from that actual newer parent. It does not overwrite either campaign
with the older audit tree.

## What is combined

The candidate restores the previously reviewed 239 missing inherited control
inputs. There are 238 exact donor blobs from
`45b28f2bdd87757f03ad1c78db82964402064398`; the remaining added file carries the
reviewed invocation-fixture correction. These inputs are an explicit source
extension, not a claim to have recovered an unavailable historical complete
tree or to inherit any historical native qualification.

The metadata preflight rejects only necessary-condition failures that the
existing full reader would already reject. Accepted inputs still undergo the
original physical captures, hash checks, second complete capture, and inverse
checks. The invocation fixture selects the existing strictly reconstructed
Rust fixture roots. Its 16 original test methods remain unchanged, and its
synthetic invocation receipts do not represent Rust or native execution.

The main source-loading chain uses descriptor-bound captures in the actual
relation reader, composition bootstrap, and generated prepare/configuration
products. The captures compare the original metadata identity with the opened
descriptor, read at most the originally observed extent plus one byte, compare
both descriptor and pathname at the end, and close descriptors on failures.
The existing mode and stable-hardlink policies are retained. The six real
FIFO substitution cuts cover four entry points; they are separate from the
earlier four capture readers and the public producer's `checked()` repair.

The current binding retains the newer parent's exact 2,617-name domain. The
four `7dffa867` selection files, both original provider test suites, existing
compiler source/image pins, original qualification programs, and native
deadlines remain unchanged. The provider gains a strictly bounded inverse for
the six changed main-composition sources and their derived composition
identity. Its original 2,609-source and 2,594-source binding pins remain
unchanged and must still be reconstructed in full. The complete relation
records retain their previous transformations and append this transformation.

The normal producers regenerated the map, binding, prepare metadata,
configuration composition, and provider relation. The observed final pins are
recorded in `REGENERATION.json`; the full source domain and every physical
file's identity are recorded in `SOURCE_MANIFEST.json`.

The separate registry-reader and immutable instruction-match prototype (R19)
is not included in this candidate.

## Actual validation results and their limits

The first runner invocation used the fixed commit above with Python 3.12.16.
It passed the six real main open-cut controls and these assertion suites:

| Suite | Assertions | Reported unittest time |
| --- | ---: | ---: |
| Source capture, including the convergence controls | 25 | 8.838 s |
| Original main source composition | 14 | 0.541 s |
| Original current-source suites | 95 | 0.735 s |
| Original current compiler provider | 24 | 5.040 s |
| Original explicit `7dffa867` provider | 6 | 1.220 s |
| Original prepare controls | 70 | 163.984 s |

These are 234 passing assertions. The final transport process returned 120
after 0.115 seconds and produced an empty log, so `ASSERTION_GATES.json`
correctly retains **FAIL**. Disk pressure was observed at that time, but the
empty output does not establish the failure's cause.

An explicitly separate invocation of the same unchanged transport command
on the same fixed commit passed all 16 methods in 1.413 seconds. Its complete
new output and receipt are stored as `transport-recheck-original-transport.log`
and `transport-recheck-RESULT.json`. `ASSERTION_RECONCILIATION.json` records
the exact distinction: 250 assertions passed across the identified separate
invocations; the first runner did not pass as a whole. Source hashes before
and after the first runner were identical, and the Git tree remained clean
after the separate transport run.

Neither invocation is the inherited whole `archive_controls` job. That job
is in `hia/.github/workflows/hia-runtime-native.yml`, not a current repository
top-level GitHub Actions workflow. Its original 300-second whole-job budget
remains unchanged. The earlier full-budget runs on the fixed `4b643a90` and
`9a042852` candidates failed at 300.010 seconds and 300.053 seconds,
respectively. This candidate has not received that whole-job qualification.
Independent assertions or a diagnostic continuation cannot replace it.

There is no transferred or newly asserted full native build, installed MCP,
phone, cross-platform, or current-product qualification in these source
receipts. The original compiler campaigns still require their own matching
artifacts, inputs, and complete native execution. Construction-layer speedups
also provide no evidence that generated code outperforms Rust or C++.

## Evidence interpretation

`SOURCE_CANDIDATE.json` is the immutable pre-gate source snapshot and therefore
continues to say that no full assertions had been executed at its creation.
The later gate receipts report the later observed executions; the source
snapshot is not edited to rewrite that chronology.

Historical recovery, preflight, invocation-fixture, and main-reader receipts
refer to their own exact source tuples. They remain useful evidence for the
individual transformations and failures, but their previous passing results
are not treated as qualifications of this newly combined source tree.

Independent reviews of the actual current provider inverse and complete Git
source tree are separate receipts. When published, this evidence is placed
outside `hia/` so it does not silently change the runtime source domain.
