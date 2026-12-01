# Integrated helper and runtime gate candidate

The first sections retain the initial integration evidence at
ffeaf7984a43a19f897a53475fd1722d0f89b1ea. The follow-up section records
subsequent product and workflow corrections separately; earlier failures and
receipts keep their original outcomes.

## Exact source combination

The merge commit `483d4733d598f42fca274d1e12612c08e3e30127` has both original
parents: shell/source-transport follow-up
`34f8cce5a82147b6eb8ae8c8d50c4d01873c59a9` (#269) and helper lifecycle repair
`fb1f7116dc3bb6ae1145d6d5fd02bbad54d51869` (#267). Their common ancestor is
`6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62`. The shared session qualification
changes merge identically.

The complete `src` tree of the merge is
`767d2252890d5432f08798b062cd9534e7c31c02`, identical to #267's frozen
source tree. The source relationship below does not change product Rust code.

## Initial helper source freeze

#267's original native, shell and historical-custody workflows refuse the new
`src/mcp/mod.rs` registration before they can qualify their historical input.
The earlier two-file relation admits the retained `6a4b29a` pair and #265's
`544f9b8` pair. It cannot identify the later helper source.

The original `hia_runtime_product_source_relation.json` remains byte-for-byte
unchanged: 5,936 bytes, SHA-256
`2b2976f8432aa2decaecf689c88102b8c7662da1510695cb4daf244447c1734f`.
Its reader-side identity and historical preimages remain unchanged.

The separate `hia_runtime_helper_source_relation.json` freezes all three
admission inputs at the exact #267 commit: `src/mcp/mod.rs`,
`src/mcp/runtime/jobs.rs` and `src/mcp/server.rs`. Its identity is 7,112 bytes,
SHA-256 `ad472a0143d7c0daaa145843f0728874cde7db2a7cf0015f64daa7a5aa32a772`,
Git blob `7aefa4f56afb15ea049efa5d713a33e92846a096`.

For every file, the document records complete current and historical byte
counts, SHA-256 hashes, Git blob identities, permission bits, and count-bound
forward/inverse edits. The reader authenticates both complete relation
documents before selecting exactly one complete source tuple. A helper
registration combined with the legacy pair is refused; changing a source and
its self-described map together is also refused. The selected receipt names
the actual source tuple and records its complete three-file identity.

Both current workflow path filters include the new relation. Their explicit
workflow projection restores the same original workflow identity: 33,371
bytes, Git blob `8f3fe74f12b87effdbaab768166c46093adf5477`. Original native
partitions, original recipes, process deadlines, control sets and artifact
paths are unchanged.

## Initial local validation

The following checks completed on the independent desktop candidate checkout:

- Git object and mode comparisons independently matched all three current
  files to #267 and all three historical preimages to `6a4b29a`.
- All 24 current preparation tests passed in 8.179 seconds. The original 17
  controls remain, with seven additional helper-source control groups.
- All 16 source transport tests passed in 1.609 seconds, including complete
  file/mode/empty-directory round trips, source drift, invocation binding,
  malformed archives, failed guards and unreaped owners.
- `git diff --check` passed. The old product relation and the complete
  product Rust source tree remain unchanged.

The initial local checkout inherited private 0600 permissions from its process
launcher, so the new reader correctly rejected its source modes. Restoring
the checkout's tracked modes from the Git index to 0644 resolved that setup
failure without changing the reader or declared modes.

This local checkout is sparse. The tests above exercise complete source-map
and transport controls on their declared fixtures; they are not a claim that
the omitted repository payload was locally materialized and qualified.

## Pending complete candidate acceptance

The candidate requires its own exact-head and prospective-merge Rust CI,
complete historical source custody, native preparation and all eleven native
partitions, eight complete original recipe groups, final evidence admission,
and shell gates. Source-only receipts keep current-product, current-workflow
and production-activation claims false. Historical failures retain their
original outcomes.

At the preceding #269 source, pull-request Native run `46647155689` timed
out its unchanged filesystem original evidence controls at 180 seconds.
The same source's push run `46647056716` completed all 42 controls and two
full relocated readers in 162.001693 seconds; the readers took 41.113674 and
41.177813 seconds. That result does not reclassify the failed run or qualify
this later candidate. Complete candidate evidence remains required before
final integration and service acceptance.


## Follow-up after the initial candidate CI

### Cancel the actual installed catalog owner

The full Rust run for #267 at fb1f7116dc3bb6ae1145d6d5fd02bbad54d51869
passed the supported resources request responsiveness assertion, but its
original catalog child was still alive at the unchanged two-second reaping
deadline. RMCP 3.9 delivers client cancellation through the request context
token without dropping the handler. The handler's bare catalog await did not
observe that token.

The ordinary child commit 9d6f0f2ffbe70753aa35a5961c0c0b37350f105c, with parent
ffeaf7984a43a19f897a53475fd1722d0f89b1ea, selects between the request's
cancellation token and the catalog future. Cancellation drops the retained
catalog future, allowing its existing owner to cancel and reap the original
helper process. The existing responsiveness, same-process identity,
two-second cleanup and replaced-installation assertions are unchanged.

That commit's complete source tree is 1bfa6bbfee052abefd4c37296583b1aa6c0fa323.
Its src/mcp/server.rs is 198,005 bytes, SHA-256
109cf2117aae4738752cf746197542ac604e29caad84268fd6e8cfa488c0b0cd,
Git blob bff55282a0fe51b3aa5456fc846f0b8b0511c7dc, mode 0644.
GitHub tree readback independently confirmed the unchanged mod.rs and
jobs.rs blobs and all three modes.

The current helper relation now freezes that explicit product commit:
7,546 bytes, SHA-256
6d0a611d4a43b20762509f9c68654d7342d6c81cd99dbbff258193517733ce17,
Git blob a0b04e5036de3061498d6b2a7504e903173b983b. Its complete
inverse restores the same 6a4b29a preimage and its forward replay restores
the full new server bytes. The original 5,936-byte legacy relation and its
reader-side pin are unchanged. This source relation does not itself claim
that the new product behavior is qualified.

### Allow the complete preparation work to finish

Initial candidate push Native run 46666311945 and PR Native run 46666727576
were both cancelled at the outer preparation job's 15-minute limit.
Their concurrency groups were distinct and both still referenced ffeaf79;
this was not cancellation by a newer candidate.

Complete historical source materialization took approximately 396 and 401
seconds. The retained historical reader itself ran 357.916 seconds in the
push run and returned zero, with complete cleanup and ECHILD. Its complete
source inventory was 14,213,400 bytes. For comparison, #269's successful
preparation run 46647056716 spent 503.764 seconds in the unchanged
cold/build/control/transport stage. Materialization plus that stage already
requires about 905 seconds before checkout and artifact retention.

Only the current preparation job envelope is therefore 20 minutes. Its
1,200 seconds leaves approximately 295 seconds for checkout, retention and
variation beyond those two observed stages. The original cold owner remains
180 seconds with three seconds of cleanup, every original recipe and
native partition keeps its limit, and the complete-evidence archive remains
120 seconds. No source file or control group is omitted. The explicit
workflow projection still restores the complete 33,371-byte original
workflow. The preparation test permits exactly this named outer job's
20-minute envelope and refuses both 20-to-21 and unrelated 15-to-16 changes.

### Retain the complete archive within its own deadline

The #269 push final job 142684812096 reached 405 passing checks across
81 recipes, then failed evidence retention. Its real archive receipt
recorded a 120.002-second tar timeout, exit -9, empty stderr and
19,041,740,800 bytes of partial tar. That workflow remains failed.

Artifact central-directory metadata shows 7,554,301,813 logical bytes in
the native bundle and 8,754,978,521 in the original batch shard alone.
A complete original filesystem transcript of 83,957,492 bytes contains
almost no zero bytes; plain pax tar and GNU tar's raw sparse detection both
produced 83,968,000-byte archives for it. Sparse encoding does not address
that evidence volume.

The current helper sends the complete pax tar stream through an explicitly
owned, lossless zstd compressor and retains failure-evidence.tar.zst.
Tar uses 1 MiB records to reduce small pipe writes and disk reads. The
compressor uses two threads and the measured fast level. Executable and
stream-owner source identities, exact argument lists, exit codes and stderr
streams are retained. All five stages are directly owned: tar producer,
compressor, stream copy, decoder and tar reader. The stream owner exclusively
creates the archive, hashes exactly the compressed bytes it writes and
forwards those same bytes to the decoder. The decoder and GNU tar reader
consume the complete frame through its checksum while production continues.
The reader uses C-quoted names and reads through tar end markers to decoder
EOF; a valid tar prefix cannot hide a truncated compressed frame.

After all stages exit cleanly, the parent reads and hashes the complete
actual archive and requires equality with the independently recorded stream
hash and byte count. Both whole-stream validation and the actual retained
file are therefore bound. The parent closes every extra pipe end and reaps
all stages on failure or cancellation. This pipeline, actual-file hashing
and executable terminal checks share the same 120-second deadline.

The original diagnostics are retained before archiving. Omitted sockets,
nonzero stages, checksum failure, incomplete streams and deadline expiry
remain failures; partial compressed bytes and their real receipt remain
available. Unix names, logical file bytes, modes, hard links, symbolic links
and FIFOs are preserved without following links or changing fixture modes.

### Follow-up controls

On the independent desktop candidate, the 24 preparation controls passed
in 8.646 seconds and the 16 transport controls in 1.599 seconds. Rustfmt
1.95.0 and git diff --check also passed. All eight archive controls passed
in 3.318 seconds. They cover complete logical byte/mode/name round trips,
sockets, closed compressor pipes, all-five-stage deadline reaping, a blocked
decoder, signal cancellation, truncated frames and an actual retained-file
mutation after successful stream verification. The round trip includes
sparse logical bytes, non-UTF-8 names, newlines, quotes, hard links, external
symbolic links and FIFOs, without changing the source fixture's modes.

### Complete-volume archive measurement

A separate desktop fixture exercises 25,206,485,400 logical file bytes in
100,400 regular files and 101 directories. It combines repeated copies of
one complete 83,957,492-byte original filesystem transcript with an explicitly
labelled 41,943,040-byte prefix from an incomplete network download of a
batch artifact, plus 100,000 small files. The prefix is only benchmark input;
it is not presented as a complete historical artifact. The process group
was limited to two CPUs. Fixture creation is outside the archive measurement.

The final archive pipeline completed in 117.503862828 seconds under the
unchanged shared 120-second limit. All five stages returned zero with empty
stderr. Its full retained archive is 1,407,360,806 bytes, SHA-256
3e07b02c8852b32974a1fde33236dbcf3671853d20bb5c8be5281c9d667dc9f9.
The complete stream reader counted all 100,501 members, and the actual
retained file matched the independently recorded stream hash and byte count.

A second, independent Python tarfile reader then decoded that physical file
and checked every regular member's full SHA-256, size, mode and name, every
directory's mode and name, and equality of both complete member sets. This
additional verification passed in 144.721175464 seconds. It is separate
from the helper's 117.504-second pipeline measurement and is not included
in, or substituted for, the original 120-second bound.

The preceding benchmark attempts remain failed: small-record plain/stream
variants timed out; a 1 MiB producer completed in 106.169 seconds but its
sequential readback exceeded the shared deadline; concurrent Python tar
parsing saturated the two-CPU budget and also timed out. The final pipeline
overlaps compression and full stream validation using the native tar reader.
Those earlier outcomes and the failed original workflow are not relabelled.

This complete-volume exercise validates archive preservation and the
performance correction on the declared fixture. It does not qualify the
candidate's original runtime recipes or replace exact-candidate CI.
The machine-readable receipt is retained alongside this document in
`hia-runtime-archive-benchmark-20261201.json`.

## System partition evidence window

On exact source `27f5642e3f700cfc4a424435399b11e0367e0c28`, PR native run
`46686883230`, system job `142794235329` started at
2026-12-01T16:20:25.6285543Z. Setup, full prepared-source admission and downloads
finished before the unchanged shard started at 16:21:45.3751308Z. All 56 declared
checks passed at 16:35:19.2759501Z, after 813.901 seconds. The original 900-second
job envelope left about 6 seconds for the complete 6,243-file evidence upload;
it cancelled that upload at 16:35:25.0989944Z after 25,165,824 bytes. That job and
its missing retained artifact remain **CANCELLED**, and its downstream gates
remain skipped. The successful shard message alone is not workflow admission.

The system matrix row now receives a 1,200-second outer job envelope, preserving
all other rows at 900 seconds. The observed setup plus execution consumed
893.647 seconds, leaving about 306 seconds for the complete upload, cleanup and
the existing 120-second failure-archive owner where needed. No inner suite,
stream, child-process, cold compiler or archive deadline is changed, and all
56 suites and every retained evidence file remain required. This scheduling
change requires a fresh complete workflow result; it transfers no prior pass.
The exact inverse workflow mapping still reconstructs the complete original
33,371-byte input, and controls reject an extra minute or applying this
allowance to another partition.

## Complete native collection evidence window

The push run `46686860043` collection job `142802383267` started at
2026-12-01T16:31:34.0950823Z. It admitted all 11 shard artifacts, completed all
226 native checks at 16:39:43.7138365Z and sealed all 81 original recipes as
`ORIGINAL_NATIVE_READY` at 16:45:39.4054736Z. The complete 87,316-file upload
started next and reached 436,207,616 bytes before the original 900-second job
container cancelled it at 16:46:33.6784672Z. This remained a **CANCELLED**
collection with every original comparison job skipped; neither intermediate
status is promoted to an end-to-end pass.

The existing collection job now has a 1,200-second outer envelope. Its observed
setup, complete admission and original-input seal consumed 845.310 seconds,
leaving approximately 355 seconds for retaining every evidence file and cleanup.
The already retained build and 11 partition ZIPs total 834,821,313 bytes; the
interrupted aggregate upload had transferred roughly 10 MB/s after enumeration.
This supports a complete upload window without removing members or controls.
All inner native checks, original recipes and the 120-second failure-archive
owner retain their original limits. The fixed historical workflow pin is
unchanged and the source mapping rejects any further budget or partition edit.
