# GNU locale data intern for all archive categories

This component preserves the complete existing LC_CTYPE reader and adds the
remaining eleven GNU locale archive categories. The runtime implementation is
HIA. Python authors, the pinned original C observer and the native test driver
are build and qualification tools; none supplies locale results to the HIA
program.

## Original authority and retained source

The original authority is glibc commit
04e750e75b73957cf1c791535a3f4319534a52fc. The reference author retains the complete
four original functions and category tables from loadlocale.c and categories.def.
The actual 64-bit little-endian structure profile is recorded in
authoring/host_observation/locale_all_intern_profile.json. The twelve category
count/type tables agree when the original reference is compiled with the pinned
GNU headers and with the observed host headers.

The prior HIA source is native/host_observation_locale_intern.hepta, 115128 bytes,
SHA256 012d9e2b83cf422d45a5e62eafd2477e466352cef12003200a68b8e267a890e2.
The normal author imports all nineteen functions and reconstructs the entire
original source byte for byte. Both HLMVQ001 and HLMVQ002 request domains remain
unchanged. The new source uses the existing strict d3 compiler and its original
function, block, operation, parameter and SSA budgets.

## Explicit mapped-input request

The read-only input buffer contains the complete accessible mapping. A private
control block in workspace starts at offset 4096; its byte length is stored at
offset 4088. The new control is exactly 64 bytes:

| Offset | u64 value |
| --- | --- |
| 0 | HLMVQ003 |
| 8 | Version 1 |
| 16 | Operation 4 |
| 24 | Category data offset in the mapping |
| 32 | Original logical category extent |
| 40 | GNU category index |
| 48, 56 | Zero |

Accepted category indexes are 0 through 12 excluding 6 (LC_ALL).
The complete accessible mapping and the logical category extent are distinct.
This distinction preserves original word and pointer reads that may reach bytes
following the logical category record, and preserves their original ordering.

The entry returns raw code 64 and an HLMVRS01 header followed by a complete
HLAIRS01 payload. The payload has a 96-byte header and a 16-byte type/value pair
for every original item. The complete response extent is 160 + 16 * item_count.
The result includes the original allocation size, complete normalized item
values, category identity, and every private cache byte for LC_CTYPE.
Other categories do not acquire an LC_CTYPE cache.

Result status 0 means original success. Status 1 means the original EINVAL
path. Status 2 identifies an original read outside the supplied accessible
mapping; that unsafe original domain is recorded separately and is not relabeled
as an ordinary GNU error. Malformed private requests and insufficient output
capacity preserve the existing INVALID and SHORT behavior. The pure reader
does not modify its input or workspace.

## Reproducible construction and actual controls

Run the normal build from a frozen complete Runtime tree:

    python3 -I -B authoring/host_observation/build_gnu_locale_all_intern_native.py \
      --runtime RUNTIME --hepta STRICT_D3_CHECKOUT --output NEW_OUTPUT

It normally reconstructs all 38 predecessor modules, checks every author output,
compiles the new HIA module, and checks source bytes, modes, inodes and mtimes
before returning a 39-module receipt. The source tree is not changed.

The new complete original-function gate executes 4860 native cases and 9720
complete input/output/workspace replays. It includes all twelve actual category
files, 276 actual archive category records, all normalized type/value pairs,
private cache bytes, original EINVAL order, original unsafe mappings, short
outputs and private protocol controls. The complete prior 1757-case LC_CTYPE
gate also passes without changes on the same new HIA image. All mutable buffers
and guards are compared; successful scalar values alone are insufficient.

These controls cover the original allocation-success domain. They qualify the
data-intern operation. They do not qualify archive opening, archive-name lookup,
mapping-cache lifetime, full findlocale, gconv selection, complete Python startup
or any public Host tool. Those owners require their own original-function and
actual filesystem/process controls.
