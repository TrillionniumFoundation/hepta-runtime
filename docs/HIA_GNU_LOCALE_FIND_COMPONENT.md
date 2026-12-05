# GNU LC_CTYPE finder and remove policy

This component translates the complete control flow of GNU libc _nl_find_locale and _nl_remove_locale, using the original persistent filename graph. It is an independently qualified internal component. It does not activate a public Runtime tool or assert a complete operating-system locale resolver.

The source authority is bminor/glibc commit 04e750e75b73957cf1c791535a3f4319534a52fc. The reference author includes the complete original locale/findlocale.c, intl/l10nflist.c, intl/explodename.c and iconv/gconv_charset.h, with their original bodies unchanged. Explicit callbacks supply data-load, alias, archive, gconv comparison and unload results; every callback request and response is compared. The original allocation-success domain is explicit. Actual filesystem, archive mapping, alias database and charset-conversion children require their own complete integration and qualification.

## Preserved source and behavior

The full 27-function host_observation_locale_graph.hepta source is imported and exactly reconstructed by the author. Its source, tests, budgets and private graph interface remain unchanged. The finder covers environment precedence, C/POSIX, validation before alias expansion, archive retry and pointer-name changes, all filename fallback nodes, failed-load caching and promotion, codeset comparison and errno precedence, derived names, transliteration, reference-count saturation, decrement and unload. A second codeset failure uses the existing cache and still reports the original ENOENT.

The new 64-function source uses 1,141 blocks and 4,860 operations under the original strict d3 compiler budgets. No compiler limit is increased.

The full original-function gate compares 2,389 calls in 97 persistent sessions, all return bytes and errno, every graph node/edge and every data record, plus all child observations. It executes 55,537 complete three-buffer replays, 26,697 growths, 11,235 child actions, 3,262 retained-response copy retries and 1,147 private controls. Its narrower smoke campaign is separately labeled. The complete retained graph gate remains a separate unchanged test.

## Input and output

All integers are unsigned little-endian 64-bit values. The six-buffer native ABI is unchanged. HGFIRQ01 has a 128-byte header:

| Offset | Field |
| --- | --- |
| 0 | HGFIRQ01 |
| 8 | Version 1 |
| 16 | Operation 1 find, or 2 remove |
| 24 | Requested locale-name length |
| 32 | Locale-path present, 0 or 1 |
| 40 | Locale-path argz length |
| 48, 56, 64 | LC_ALL, LC_CTYPE, LANG lengths |
| 72 | Initial errno, unsigned 32-bit domain |
| 80 | Owned data token for remove |
| 88 through 120 | Zero |

Find payloads are name, locale-path argz, LC_ALL, LC_CTYPE and LANG in that order. Absent environment values are empty. Name/environment spans contain no NUL. A present path is nonempty argz ending in NUL; an absent path has zero length and selects the original /usr/lib/locale default. Remove has an exact 128-byte input with only the operation, errno and token populated. Tokens identify this component's owned data records; they are not pointers or file descriptors.

The complete normal response is HGFIRS01/96 followed by public name, data name and codeset. Header fields are magic, version, operation, token or zero, errno, public-name length, usage, transliteration, allocation kind, name-present, data-name length and codeset length. Raw return is the complete response length.

The original HGLGRQ01 graph requests retain their entire domain. HGLGSQ01/24 with version 1 and reserved zero requests the whole graph snapshot in a separate persistent graph workspace. HGFISQ01/24 requests the whole root data-record snapshot. Neither snapshot manufactures or discards a graph entry.

## Child continuation and ownership

The root workspace and the persistent graph-child workspace are distinct. Initial root storage is 8,320 bytes and grows by the original explicit grow-work response. Permanent data records and temporary request/response spans use owned offsets; relocation preserves all temporary spans. Normal output growth uses the existing explicit grow-output response.

A pending return is 0xfffffff0. The 128-byte HGFIA001 action at workspace offset 256 contains magic, monotonically increasing sequence, child kind, absolute request offset and length, response offset and capacity, and a reserved zero. Child kinds are 1 graph, 2 load, 3 alias, 4 archive, 5 gconv compare, 6 unload. The 64-byte acknowledgement at offset 320 contains sequence, raw return, error, complete extent and four zeros.

If a completed child response exceeds the offered capacity, acknowledgement error is 75, raw return is zero, and extent is the complete required length. The caller retains that exact completed response. The root republishes the same sequence and identical request after growth; the caller only copies the retained response. It must not repeat a filesystem load, archive lookup, graph mutation or unload. Normal acknowledgements have error zero and carry the exact complete response.

Each child frame has a distinct magic. Alias uses HGFARQ01/24 and HGFARS01/32; archive and load return the complete HGFDRS01/96 record and strings; gconv comparison uses HGFCRQ01/32 and HGFCRS01/32; unload uses HGFURQ01/32 and HGFURS01/32. Their definitions and byte-for-byte independent oracle are in the test and reference-author sources. All returned strings are NUL-free owned spans.

Successful load records retain their allocation until the original reference count reaches zero. Unload invalidates exactly the original first matching filename entry for non-archive data. The qualification observes freed records without dereferencing freed native storage.

## Normal reconstruction and remaining integration

Run authoring/host_observation/build_gnu_locale_find_native.py --runtime R --hepta H --output NEW. It normally rebuilds the complete 36-module predecessor, regenerates the finder source and composition byte-for-byte, compiles a fresh image, checks the original budgets, and verifies all Runtime source bytes, modes, inodes and mtimes remain unchanged.

The production loader, alias-file cache, archive cache and gconv resolver must be connected through these explicit child interfaces before a complete GNU locale startup claim is justified. This package does not replace that integration with test callbacks, change any public route, or remove retained historical evidence.
