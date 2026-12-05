# Native locale mapping boundary

This component adds an owned read-only file mapping primitive and one pure HIA reader. It does not yet implement GNU locale search, the complete file-load state machine, locale caches, or complete Python startup.

The author preserves all 84,353 bytes of the frozen capture carrier through an exact inverse. All ten functions and the complete 54,318-byte preceding locale-data program are also retained. The new archive and normalization functions carry separate exact whole-source inverses; initial locale-name validation belongs to the calling HIA policy, so aliases expanded by that policy are not silently restricted to its initial-name limit.

## Construction

The new factory is `host_observation_locale_mapping_create(descriptor, 256)`. `HLOMVC01`, version 1, extends the complete 208-byte `HOLSVC01` descriptor. Fields 16 through 207 have the same meanings; offsets 176 and 184 remain zero. The fixed entry addresses at offsets 208, 216, 224, 232, 240 and 248 are roles 13 JSON, 14 repr, 15 exception, 16 codec registry, 17 glob and 18 mapped reader. Every entry must be nonzero.

The fixed table is stored at context offsets 13000 through 13040 and its profile tag at 13048. This component binds the six entries but enables only role 18 through effect 44. Effect 37 keeps its complete original 1..12 domain; effect 42 remains an explicit rejection. Existing 128, 144, 192 and 208-byte factories remain available. The caller binds the other role images through its own source-bound component inventory.

All five public mechanical entry points use the same existing create/invoke/output/release/destroy lifetime. Context capacity stays 16384 bytes. Mapping fields occupy 13200..13232 and are private to this profile.

## Effects

The action frame is the existing complete 128-byte `HJAUA001` action with sequence, opcode, five arguments, and eight cleared acknowledgement words. Existing sequence, context, process and exclusive-call checks remain intact.

Effect 43, suboperation 1, takes an owned FD token, extent, offset and zero. It makes exactly one `mmap(PROT_READ, MAP_PRIVATE)` request and returns an opaque mapping token or the original kernel errno. It does not impose a new semantic file-size or mapping-count limit. Suboperation 2 takes an opaque mapping token and three zeros. Successful unmap retires that mapping; failed unmap keeps it owned. The HIA caller decides whether to retry. Record storage uses separate guarded mappings; failed record cleanup also remains owned for destroy.

Effect 44 takes a mapping token, control offset, control length, reply offset and reply capacity, all from the existing parent's bounded workspace. It copies the complete control into private workspace before calling the fixed reader on the exact mapped read buffer. A normal raw reader return of 64 is validated as a complete `HLMVRS01` header and payload; ACK72 receives the full extent. Original `INVALID=0xffffffff` and `SHORT=0xfffffffe` are passed through. No file read, format fallback or syscall retry is performed in assembly.

Destroy attempts every retained mapping and cell. A failed unmap keeps the process-owned context available for cleanup retry; it is not falsely reported as released. Mappings survive closing their original FD and replacing the original pathname. This is ordinary read-only file mapping behavior, not a claim that a mutable file is sealed or that concurrent truncation cannot cause the original kernel SIGBUS behavior.

## Pure reader

Its read buffer is the bounded mapping. Private workspace word 4088 holds control length; the complete control starts at 4096. `HLMVQ001` is a 64-byte header containing version 1, kind, span offset, span extent, name length and two zeros, followed by the name. Kind 0 copies a bounded raw span; kind 1 applies the retained LC_CTYPE reader; kind 2 applies the retained archive algorithm with the caller-owned expanded name.

`HLMVRS01` is a 64-byte header: magic, status, payload length, selected absolute mapping offset, selected extent, MB_CUR_MAX and two zeros, followed by complete payload bytes. The raw return is 64. Normalization scratch follows the complete input name; a large valid name cannot overwrite the control. Buffer insufficiency returns SHORT without a hidden fixed name limit.

## Qualification and limits

The complete old 786-case locale gate remains unchanged. New entry comparisons bind actual libc queries and full original locale files; they compare entire output and workspace buffers. Separate actual kernel controls cover persistent mappings, pathname replacement, read-only protection, more mappings than the old FD-registry size, descriptor admission, stale tokens and explicit capacity errors. The fault observer changes one real syscall result per process and checks data/cell munmap retention, retry, ENOSYS, EINTR and ENOMEM ownership.

These kernel controls use an explicitly labelled qualification callback parent. The reader is actual HIA and every observed call is independently replayed over all three complete buffers. They do not substitute for a future actual HIA GNU file-load policy, full locale filesystem resolver, codec conversion, or public Host route qualification.

Normal production component construction is `authoring/host_observation/build_locale_mapping_native.py --runtime R --hepta H --build CACHE --output NEW`. The strict original compiler and its budgets remain unchanged. The builder regenerates both complete authors, compiles the new reader, assembles the fixed mechanical carrier, and records the source/image/export identities. Other fixed role images remain responsibilities of the embedding complete component.
