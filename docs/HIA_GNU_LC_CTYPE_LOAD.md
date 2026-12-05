# GNU LC_CTYPE loading component

This additive component implements the complete retained GNU _nl_load_locale
and LC_CTYPE _nl_intern_locale_data bodies in native HIA. It has not been
connected as a replacement for the complete Python startup, setlocale,
_nl_find_locale, archive selection, gconv, or public Host tool.

The source authority is the whole pinned loadlocale.c (10,283 bytes,
SHA256 d870b2d7064be7813f88faac4996ede36ebc6ebf12c564d4f8d9818d74a110af)
and its complete structures and category table. The upstream master source pin
is a separate authority from the installed glibc 2.43 header and actual
C.utf8/LC_CTYPE used in physical qualification. Neither identity is silently
substituted for the other.

## Loading and ownership

The private HLODRQ01 request contains a 64-byte header followed by the complete
filename bytes. It preserves initial errno and decided. The returned HOBLRS01
container holds the complete HLODRS01 result, errno, last successful fstat size,
allocation kind, owned mapping token, read counts, directory fallback state,
and complete normalized LC_CTYPE values and 24-byte private digit cache.

HIA performs one open and fstat, uses the original /SYS_LC_CTYPE directory
fallback once, and maps the original exact file length. Only ENOSYS selects the
read fallback. Open and read EINTR are not retried. The close-nostatus behavior,
saved errno, partial reads, EOF, and failed-intern unmap remain in HIA. The
mechanical carrier owns mappings and retains them on failed release. A successful
mapping remains owned until the enclosing context is destroyed.

The complete previous mapped reader and all HLMVQ001 behavior remain present.
HLMVQ002 selects complete GNU intern metadata. The word index table and digit
cache use all original fields, including byte-sized string-length reduction.
Allocator success is the qualified observer domain; the component does not
claim equivalence of allocator failure or every possible unsafe C input.

## Explicit final-page profile

HGLMVC01/version 1/exact 256 bytes is a new factory over the complete retained
HPCMVC01 helper. Every original descriptor field and function remains. Only
this factory marks context word 13240. Effects 43 and 44 remain the only mapping
effects; no file-policy operation is added to assembly.

The kernel mmap length and stored logical length remain exactly the HIA request.
On Linux x86_64, the new fixed reader receives the complete mapped final page:
ceil(logical_length / 4096) * 4096. The control retains the logical file size.
This permits the original GNU word and digit-string reads into readable EOF
zero padding. The original HLOMVC01 and HPCMVC01 factories still expose their
exact logical extent and reject the same beyond-extent read controls.

Reads outside the available mapped pages are recorded as separate status 2
qualification observations, rather than being called an original EINVAL.
The malloc/read fallback keeps its exact allocated extent and does not inherit
the mapped-page rule. Concurrent truncation, memory allocation failure, and
complete locale conversion remain separate unfinished domains.

## Reproduction

Run authoring/host_observation/build_gnu_locale_load_native.py with --runtime R,
--hepta H and --output NEW, where H is the original strict compiler checkout.
The builder normally rebuilds the entire 33-module helper predecessor and the
two new HIA modules, verifies all complete author outputs, and rebuilds the
mechanical carrier. The original compiler, function, block, operation, SSA,
and buffer profile limits remain unchanged. Source files are checked before
and after, including byte identity, mode, inode and modification time.

The qualification scripts retain complete whole-source inverses of their
predecessors. They compare the complete original C result and effect sequence,
real files and process-local syscall failures, all three native buffers and
guards, late acknowledgement rejection, old factory domains, and the original
seven inherited effect/command/service gates. No Python observer implements
the production loading policy.
