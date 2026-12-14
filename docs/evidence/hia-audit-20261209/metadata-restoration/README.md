# Restore omitted current prepare and migration inputs

This change restores 145 omitted files needed by the existing current compiler
and native source preparation controls. It adds no new runtime route and does
not change any of the 8,033 files published in parent commit
`29a186c1758d30e110c8a0c5693eade7b770e207`. The prior source capture and
source-domain fixes remain byte-for-byte identical.

The three original test commands now finish successfully on the complete
candidate: 70 native prepare controls, 95 current compiler controls, and six
source capture controls. All 171 tests passed with exit code zero. The original
70-test prepare suite took 422.637 seconds, including its complete source,
mode, missing-member, and mixed-profile negative controls.

## Source identity

| Object | Identity |
| --- | --- |
| Parent commit | `29a186c1758d30e110c8a0c5693eade7b770e207` |
| Parent tree | `a59c93ae87e5de67ec80b1e365b016ebab96fe0f` |
| Parent plus 145 restored source files | `017523f003465f1bc11d2b35bc7c69d7fe89a39b` |
| Declared inode profile base commit | `b93f1880c1c7b1dec86ff6f27a050de214203000` |
| Declared inode profile base tree | `24faebac0df3d908e21c9da0b060f517e22e2054` |
| Exact donor commit | `45b28f2bdd87757f03ad1c78db82964402064398` |
| Exact donor tree | `8f39d4fba6594f6b6a818e1aef865242d73eaf28` |

The source-only tree above excludes this new evidence directory. Its complete
8,178-file domain consists of all 8,033 unchanged parent files plus 145 additions
totaling 16,196,886 bytes. The final publication tree also includes this evidence
directory. Every changed path, size, mode, SHA-256 digest, Git blob, and source
classification is in [FINAL_RESTORED_SOURCE_MANIFEST.json](FINAL_RESTORED_SOURCE_MANIFEST.json)
and [FINAL_CHANGED_PATHS.tsv](FINAL_CHANGED_PATHS.tsv).

## What was restored and why it is admitted

| Input class | Files | Source authority |
| --- | ---: | --- |
| Fixed migration inputs | 3 | Exact donor bytes equal the existing original migration pins. |
| Current prepare, migration, and README metadata | 3 | Re-executed the original metadata producer fragment on the final parent binding/helper/map tuple. |
| Workflow projection and retained workflows | 10 | Exact donor Git blobs; every original workflow inverse and forward replay is preserved. These files are under `hia/.github`, not the repository's active workflow directory. |
| Catalog relation and Rust reference fixtures | 4 | Exact donor bytes selected by the existing fixed catalog profile. |
| Original native input members | 106 | Git blobs and modes match both the inode profile's declared base commit and the exact donor commit. |
| SSH profile inputs | 5 | Existing complete fixed SSH profile, unchanged. |
| Retained fixtures | 9 | Existing original fixture pins, unchanged. |
| Wrapped entrypoints | 3 | Complete original wrapper derivation equals the actual donor bytes, using each fixed original fixture and the reader digest. |
| Inode reader and controls | 2 | Explicit new source authority from the exact donor commit. Their reader identity was not independently pinned by the incomplete current carrier. |

The last two files are an explicit source extension. Their arrival does not
prove the unavailable complete `2004126` origin tree. The 106 matching native
members also do not establish that whole-tree claim. No old byte assertion,
name-domain requirement, negative control, or qualification field was relaxed.

## Metadata follows the final source tuple

The unchanged producer is
`hia/authoring/current_compiler_master/author_admission.py` from the parent.
Its original lines 602-654 regenerate the three metadata files from the
retained baseline and the final binding/helper/map identities. The entire
prepare transformation has an exact inverse and forward replay. The existing
125 migration production obligations and prior prepare profiles remain intact.

| Generated file under `hia/` | Bytes | SHA-256 |
| --- | ---: | --- |
| `.github/scripts/hia_native_prepare.py` | 103002 | `f501f1248438689a77eed4f1031ce4e709d1b7d126f0c68d4c254b7726f5c25b` |
| `native/migration.json` | 132488 | `5f3599c8a99e07202d780bbdbb3be3b8d3e2e1ae26375e9cf61b421cee2fc7a6` |
| `native/README.md` | 18172 | `65b2ce596c9107f74d459844b7d72aad78c4739bb983669be3efbd337dd9fc2c` |

After that derivation, the complete existing `verify_current` owner and registry
document checks were executed. They confirm the unchanged 2,612-member public
binding and the corrected parent source relation. The full `author_admission`
program was not re-executed; this evidence identifies the reused stage exactly.
See [INTEGRATED_PREPARE_REGENERATION.json](INTEGRATED_PREPARE_REGENERATION.json).

## Executed gates

```sh
python -I -B hia/.github/scripts/test_hia_native_prepare.py -v
python -I -B -m unittest discover -s hia/tests -p 'test_hia_current_*.py' -v
python -I -B hia/tests/test_hia_source_capture.py -v
```

| Gate | Result | Recorded unittest time |
| --- | --- | ---: |
| Original native prepare controls | 70/70, exit 0 | 422.637 s |
| Current compiler controls | 95/95, exit 0 | 0.655 s |
| Source capture controls | 6/6, exit 0 | 0.648 s |

The host was Linux x86-64 with CPython 3.12.16. These are the original isolated
Python gate commands, not a claim that the separate pinned Python 3.14.4 job,
complete native cold gate, Rust suite, installed MCP worker, or physical target
execution passed. Terminal logs and their digests are recorded in
[FINAL_GATE_RESULTS.json](FINAL_GATE_RESULTS.json). The two fast commands were
repeated once to preserve explicit subprocess exit codes after an earlier tool
response was truncated; the long prepare gate was run once on the final tuple.

## Independent review and qualification boundary

Independent review compared the declared source commits and trees, every one
of the 125 native/control additions, all final metadata derivations, all 8,033
parent bytes and modes, and the entire 8,178-file candidate tree. The individual
receipts are `runtime-missing-input-git-comparison.json`,
`runtime-restored-inputs-physical-review.json`,
`runtime-final-metadata-review.json`, and
`runtime-final-source-tree-review.json`. Their original review scripts are
retained alongside the receipts. Audit scripts retain the local execution
paths so their performed work can be inspected; they are not runtime entrypoints.

All current product, historical-pass relabelling, production activation,
whole-runtime replacement, and old-stack-removal qualifications remain false.
This change closes the omitted source-input and import blockers for the listed
original controls. It does not transfer historical execution results into a
new current runtime qualification.
