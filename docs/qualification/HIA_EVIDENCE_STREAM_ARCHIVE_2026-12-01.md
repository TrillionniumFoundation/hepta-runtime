# Complete evidence archive transport

The native workflow at `5816391b2cbc133296eb1a8016a056bd355fc6c8`
completed all 11 native partitions, all eight original groups, the final
405-check/81-recipe collector, and its subsequent filesystem and regex controls.
Its final job `142643665801` nevertheless failed while retaining the complete
evidence. The retained tar process receipt records its original 120 second
deadline, exit `-9` at 120.002149889 seconds, empty stderr and an incomplete
19,447,777,280 byte tar. This failed workflow and its original archive are not
reclassified as passing.

The exact retained artifact is `15492357385`, with ZIP SHA-256
`7d2d346ce9098d40d7bbb7ccfbd47a60eaa78c3fc333e11ca13f201d3fb929a6`.
A separate read-only diagnostic workflow verified all original ZIP bytes before
exporting its unmodified diagnostic files and ZIP member metadata. It executed
no native or Rust code and did not replay the failed gate.

## Current transport

The new current packager runs GNU tar in its original PAX format and streams it
directly through `/usr/bin/zstd -1 -T2 --quiet --check`. It writes
`failure-evidence.tar.zst`, avoiding an intermediate uncompressed tar. No file,
directory, diagnostic, link or special-member category is removed. Existing
fixture permissions and link targets are unchanged; source links are not
dereferenced. Any tar warning, including an omitted Unix socket, leaves the
archive incomplete.

Tar creation retains its original 120 second deadline. The current pidfd
subreaper owns tar and the compressor, including separate sessions, and bounds
cleanup to three seconds. A separate reader consumes the whole compressed
frame and tar stream without extracting members. This new reader has its own
120 second bound and three-second cleanup; the workflow's original 60 minute
job deadline is unchanged. This is a bound on a newly explicit readback stage,
not an extension of tar's creation allowance. Both compressed bytes and tool
and script identities are checked again after reading.

The original diagnostic-copy implementation is loaded from its verified bytes,
with complete SHA-256
`02b015f79de0f7ef258546e40a9153c98f26642d6b025056593e17d788c9f57f`.
That historical script, its uncompressed interface and all historical archive
readers remain unchanged. The current format has an explicit
`hepta.runtime.native-evidence-zstd.v1` manifest; consumers must decode zstd
before reading the contained tar. `COMPLETE` describes archive retention only.
The manifest explicitly keeps `original_failure_reclassified_as_pass=false`
and `source_snapshot_guaranteed=false`.

The final aggregate's successful and failure packaging steps select this new
packager. No native compiler, original source, recipe, assertion or execution
deadline is changed. The workflow source relation still reconstructs the exact
historical admission bytes and leaves their complete historical hash unchanged.

## Validation boundary

Local real-process controls exercised complete Unix-member and payload
roundtrip, a three-GiB logical file with a nonempty final payload, truncated
frame rejection and timeout cleanup of separate child sessions. The local
executor denies Unix socket creation; that control is explicitly skipped
locally and required in CI through `HIA_ARCHIVE_REQUIRE_SOCKET=1`. The original
17 preparation controls and seven Shell ownership controls also passed after
adding optional environment/cwd arguments to `Owner.launch`.

These actual archive controls have their own five-minute job, independent of
the longer native partitions. The final aggregate requires its success. This
keeps archive refusal and cleanup controls observable even when an earlier
native partition fails; it does not allow a failed native partition to reach
the final aggregate.

These component checks do not prove that the full aggregate will archive within
120 seconds. A new complete workflow execution is required. The distinct
180-second filesystem-original evidence-control timeout observed at
`34f8cce5a82147b6eb8ae8c8d50c4d01873c59a9` is also unresolved by this
archive-only change. No whole-runtime replacement or production activation is
claimed.
