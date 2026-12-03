# Current source boundary, PR 184 revision 3

Source qualification entries must restore the exact qualified public207 source
before the retained public190, writer175, read162, public126 and public58 readers
inspect it. The previous two-workflow normalization left direct materialize
and public-control entries outside that restoration. This change adds their
two complete source preimages and routes the current entries through the same
outer normalizer.

All original function and test bodies, historical authority hashes and the
1420-file production binding remain unchanged. The five source changes were
qualified as tree 5a892108837b011fba2f8b899c65c42c8941f3ec. This publication adds
evidence after qualification, so its complete Git tree has a different identity.

## Actual source validation

- Six original historical workflow commands and 7 + 9 + 12 tests passed within
  the original 600-second deadline (184.734552 seconds).
- Complete current materialization, original 127 controls (16 + 22 + 5 + 64 +
  8 + 12), the two actual public126 source commands and 11 refusal controls
  passed. Materialization took 147.063232 seconds; the completion driver took
  425.429522 seconds.
- All 29,599 candidate files were checked before and after execution for bytes
  and modes. All 36 complete streams and their terminal reports are retained.

The additional 180-second performance probe failed and its report remains
unchanged. It is not a current public207 CI requirement: the historical workflow
carrying that budget checks out the fixed history99 commit. A controller import
failure before business work is retained too. The completion driver is a source
diagnostic, not a substitute for the published candidate's original 15-minute
GitHub Native prepare step.

The separate 42c6 archive contains that revision's actual public126 default build
and uploaded-reader proof, with an independent full archive readback. It does
not qualify public207 or change either compiler cold outcome. No whole Runtime
replacement, old-stack removal or production activation is claimed.

See HANDOFF.json and originals/ for exact receipts, counts, source inverses and
the retained failures. CI_READBACK_INDEX.json describes the prior-head archive.
