# Public documentary records and original execution evidence

The 24 December publication changed 1,096 existing documentary files and added
two publication notices. Their exact source and publication trees are selected
by `PUBLIC_EVIDENCE_PROVENANCE_20261224.json`. The public files contain redacted
text. Their retained inner stdout digests, source pins and PASS fields continue
to describe their earlier original records.

The public derivative cannot satisfy a reader that requires those original
bytes. In particular, `rea_compatibility_ledger.py check-mapping` previously
refused the redacted environment observation with `dependency observation stdout
identity mismatch`. With the exact publication inputs available, it now reports
`ORIGINAL_EVIDENCE_REQUIRED` for that verified derivative and still exits with
code 2. A changed file, different input value or unavailable provenance retains
the original integrity refusal. That refusal must not be repaired by replacing the old
stdout hash with a hash of the redacted text or publishing the private contents
again. Original execution replay still needs the original restricted evidence
or a newly executed qualification with fresh source and output identities.

## Verify the public publication

From a current Runtime checkout, obtain the two exact public Git subjects:

```sh
git fetch --no-tags --depth=1 https://github.com/TrillionniumFoundation/hepta-runtime.git \
  2f35060acd31b9b3822a9a13297a219a4e910801 \
  d47af0debb9c5dc3d07f334aa21ee8c9697b5f41
python3 -B scripts/public_evidence_state.py
```

The checker compares commit/tree bindings, the complete changed-file set and
count, file modes, current physical-file bytes and both publication notices.
It reads immutable Git metadata and public worktree files; it neither restores
original documents nor runs the programs mentioned in them. Missing Git inputs,
changed documentary bytes and symbolic-link substitutions fail the check.

The independent `Public documentary evidence provenance` workflow runs this
check even when an original-evidence job fails. A successful result is
`PUBLIC_DERIVATIVES_VERIFIED`, with `qualification_imported`,
`native_or_mcp_qualified` and `production_activated` all false. It verifies
consistency with the selected publication, not that every edit was semantically
neutral or that the earlier execution occurred.

The original-evidence boundary remains executable:

```sh
python3 -B scripts/public_evidence_state.py --require-original-replay
```

This returns `ORIGINAL_EVIDENCE_REQUIRED` and exit code 2 even for an exact public
publication. No earlier qualification gate is removed, skipped, relaxed or
relabelled by this documentary check. The existing Runtime and Repository
Hygiene failures therefore remain unresolved until their original-evidence
prerequisite is satisfied.

`original_input_state(root, path)` offers a positive
`PUBLIC_DERIVATIVE_REQUIRES_ORIGINAL` classification for one selected, unchanged
public file. An unlisted path returns no classification; it does not acquire an
original-authenticity claim. Consumers can use that distinction for diagnostics
without admitting a derivative as an execution receipt. The original
compatibility ledger uses this classification only after its stdout identity
check has failed and after binding the entire supplied environment value to the
selected public file. Valid original observations keep their existing path.
