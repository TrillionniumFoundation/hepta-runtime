# Integrated helper and runtime gate candidate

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

## Separate helper source freeze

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

## Local validation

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
