# Exact rebuild of the retained installed macOS image

The original 519-file source manifest now reproduces the complete installed
17,036,512-byte image. The fresh build and a separate whole-file comparison
both match SHA-256
`1fa85d79460cdd926562f731ea8dfb949d8639fad40a1f872bd8bedffac7a3fc`.
Both images also pass `codesign --verify --strict`.

The source snapshot is commit
`53b9490c7a5be4e6997db16d77ddd0411ba68157`, preserving the actual installed
source delta over `09464736e815940ee4c5bf91d36f6c84a3faee2c`. The manifest
contains 519 files and 8,805,859 bytes. A separate post-build reader checks
all 519 source hashes again.

## Exact observed build conditions

The build ran on the original source directory, with a newly created empty
private Cargo target directory. It did not reuse the original target. It ran
`cargo +1.98.0 build --offline --locked --all-features --release --bin hepta-runtime`
with two build jobs and the original macOS SDK environment. The absolute target
path is 80 ASCII bytes long, matching the original target path length. The full
source path, target path, toolchain versions, SDK, environment, command and
source hashes are preserved in the V4 report. The command completed in
280.883636500 seconds. Its diagnostic timeout is not an original qualification
budget and is not evidence of a full release gate.

A pass-through linker observer captures the actual pre-strip output and link
arguments without changing them. Neither UUID bytes nor signatures are
normalized or edited. The build's full byte comparison is independently
confirmed with `/usr/bin/cmp -s`, complete SHA-256 reads and signature validation.
The installed image, original build target and all retained source bytes remain
unchanged.

## Why the preceding rebuilds differed

The earlier V2 and V3 reports remain unchanged, including their 48 differing
bytes: 16 bytes in `LC_UUID` and 32 bytes in one code-signature page hash.
The V7 small C control found that equal-length object-path changes preserve
the stripped image. The V8 control uses the same object bytes at unequal-length
paths and observes different linker UUIDs. `-Wl,-reproducible` does not remove
that difference in this control; linking with `-Wl,-S` does.

V4 tests the path-length explanation in the actual retained Runtime build,
using the original link flags and an equal-length private target path. Its
complete image matches. This establishes one clean reproduction under the
recorded conditions. It does not establish reproducibility for arbitrary
source or target paths or identify every possible linker input dependency.

## Retained evidence and scope

- [Actual clean rebuild](HIA_RETAINED_MACOS_ORIGINAL_PATH_REBUILD_V4.json)
- [Actual linker observation](HIA_RETAINED_MACOS_LINK_OBSERVER_V4.json)
- [Independent full-image and source readback](HIA_RETAINED_MACOS_INDEPENDENT_READBACK_V4.json)
- [Unequal-path linker control](HIA_RETAINED_MACOS_LINKER_PATH_LENGTH_V8.json)

This closes the byte reproduction observation for the currently installed
historical image. It does not qualify the current `491884` lifecycle consumer,
the observability or audit followups, their future merged source, or a native
Worker installation. No production activation or old-stack removal occurred.
