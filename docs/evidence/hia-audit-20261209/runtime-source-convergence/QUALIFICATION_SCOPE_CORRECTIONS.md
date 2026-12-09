# Qualification scope correction and remaining source-read gap

This note corrects interpretation of the retained receipts. It does not edit
their original bytes or promote a failed run to a pass.

## The two 300-second failures used a complete checkout

The 4b643a90 and 9a042852 timed drivers reproduced the original ten commands
and 300-second wall budget using complete source checkouts. They did **not**
reproduce the original workflow's sparse checkout. Their 300.01023-second and
300.0527371-second failure observations remain real failures in that scope.
Earlier receipt filenames and descriptions containing `original-300s`,
`whole job`, or `inherited` must be read with this correction. Neither run
qualifies the exact sparse-checkout workflow or the current candidate.

The original `hia/.github/workflows/hia-runtime-native.yml` is 51,546 bytes,
SHA256 `c49f72949284f0818816e35155b9c9bc8f901acc9b0bc6787adcfcfe179c8efc`.
Its archive and prepare sparse directory lists are identical. Actual Git
check-rules observations using both cone directories and generated non-cone
patterns, under the recorded hia/ relocation for the inherited component,
select 2,614 of its 2,617 required source names. This is not an active
repository-top-level GitHub job. They omit:

- `docs/hia-native-config-operator-cwd.md`
- `docs/hia-native-public-observation.md`
- `docs/hia-source-capture-20261209.md`

The root agent independently checked the exact workflow bytes and reproduced
both results. Adding `docs` in a read-only rule experiment selects all 2,617.
No workflow is changed by this publication. A production correction must
retain both identical sparse blocks and the workflow's complete historical
inverse; it must not shrink the bound source domain. The nested workflow is
also not a repository-top-level GitHub Actions workflow.

## The inherited provider physical reader remains vulnerable to blocking

The fixed candidate preserves the original provider `physical()` function.
Its `os.open` includes NOFOLLOW but omits NONBLOCK. An actual regular-to-FIFO
replacement at the open boundary blocked for 0.5 seconds. A controlled test
process then received SIGTERM and was reaped with exit -15; this is external
test containment, not a product rejection. A stable regular positive passed.

This known remaining gap is tracked separately as R21. It does not invalidate
the exact six main-reader FIFO controls or their source inverses, and those
limited controls do not close this provider gap. R19's separate registry and
instruction-match prototype is also not included in this publication.

The current source remains 3a017a709f8a25617926f67b849d47432bb946b3's exact
reviewed source tree. No new whole-budget, native, installed MCP, phone or
current-product qualification is asserted. The first assertion runner still
failed after 234 passing assertions; its separate 16-method rerun remains a
separate observation.
