# Pure Failure factories: HREFCQ01 / HREFCR01

Status: the independent pure factories are native-qualified by 443 original requests, 457 observations, 96 controls and the complete mandatory 19,707-frame readback. Public routing, whole Runtime and a complete NativeBuild remain false. Full evidence is in qualification/rea_failure_factory/native-v1.
The separately qualified Failure::wire formatter was actually exercised with the generated values; its historical proof and failures remain unchanged.

This component implements the complete original rea_contract::Failure::output, Failure::cancelled, their partial method, and rea_elf_notes::parser_failure.
It produces the original Failure.0 JSON value, not an MCP response. Its bytes must be decoded by the actual owned Value decoder and then passed to the independently bound Failure::wire component.
No host JSON builder supplies runtime failure semantics.

## Ownership and six-argument entry

entry(arena: readbuf, reply: mutbuf, workspace: mutbuf) -> u32 uses the existing six machine arguments.
The optional arena is an actual completed, sorted, exclusively retained HRAVDW01 Value. Its phase is 4, pending RawValue depth zero, root +336, used bytes +312.
The selected worker failure and optional partial observation belong to that same retained arena. A partial observation from another owner first needs an explicit genuine owned-Value transfer/edit; arbitrary addresses or public JSON offsets cannot serve as descriptors.
If neither a worker failure nor partial observation is needed, arena may have zero length and its root/used request words must be zero.

Operation, reason, and Input.path may originate from different genuine retained owners. Their complete UTF-8 bytes are copied mechanically into the caller-owned parameter region before the first call. The region, arena, code, and context remain alive and immutable for the entire call sequence.
The caller never formats or interprets these texts. The HIA component validates their UTF-8 and performs all quoting, default selection, decimal formatting, key selection, and error construction.
These are private owner invariants; this is not an admission API for arbitrary mutable arena trees or forged context state.

## Request words, workspace 0..255

| Offset | Meaning |
|---:|---|
| 0 | HREFCQ01 |
| 8 | 1 start; 2 continue after output or growth |
| 16 | Sequence 1 initially, then exactly prior + 1 |
| 24 | 1 output; 2 parser_failure; 3 cancelled |
| 32 | Actual arena root, or zero for the absent arena |
| 40 | Worker failure node for mode 2; zero otherwise |
| 48 | Actual arena used extent, or zero |
| 56 | Operation UTF-8 byte length |
| 64 | Reason UTF-8 byte length |
| 72 | Input.path UTF-8 byte length |
| 80 | Input.max_file_bytes u64 in mode 2; zero otherwise |
| 88 | Input.max_entries u32 in mode 2; zero otherwise |
| 96 | Partial observation node; zero means absent, while a real null node means Some(null) |
| 104 | align8(4096 + the three text lengths), the actual private traversal-stack base |
| 112..255 | All zero |

The raw text region begins at 4096: operation, reason, path consecutively, then zero padding to +104.
Mode 1 uses operation and reason only. Mode 2 uses path only and fixes operation to inspect_elf_notes. Mode 3 uses operation only.
Empty strings and embedded NUL remain valid UTF-8 String inputs where the original helper accepted them; no path or text normalization occurs here.

The initial workspace includes the entire region through the stack base. State 256..1023 and the closed constructor recipe at 1024..4095 must be privately owned; start requires state magic at +256 to be zero.
The 96 recipe slots are an internal bound on these fixed constructor definitions, not a bound on a string, value, array, object, request queue, or output.
Arbitrary nested partial Value traversal grows by explicit 64-byte frames after the parameter region. The caller extends by appending zero bytes and preserves every existing byte. No shared registry or descriptor table is involved.
Continuation compares all bound request descriptor words and the exact sequence. The caller preserves the entire UTF-8 parameter region, just as it preserves the immutable arena; no content authentication of arbitrary external mutable memory is claimed.

## Reply: 128 bytes followed by at most 65,536 bytes

| Offset | Meaning |
|---:|---|
| 0 | HREFCR01 |
| 8 | 0 final; 2 workspace growth; 3 continuation |
| 16 | Accepted sequence |
| 24 | Requested constructor mode |
| 32 | Selected flavor: 1 output, 2 cancelled, 3 input-format, 4 unsupported, 5 entry-budget, 6 text-budget, 7 section-names-budget |
| 40 | Payload bytes after the header |
| 48 | Required physical workspace extent |
| 56 | Prior output offset in the complete Failure.0 JSON |
| 64 | Actual retained arena root |
| 72 | Actual retained arena used extent |
| 80 | Optional partial node |
| 88..127 | Zero |

The return is 128 + payload length. 0xffffffff rejects the private frame/state; 0xfffffffe indicates insufficient minimum/request buffers.
Phase 2 can carry already completed bytes before a growth request. All payloads are accumulated exactly once; publication is forbidden until phase 0. There is no total output truncation.
No numeric child is needed to construct Failure.0: actual retained Number nodes already contain the exact serde token, and Input limits are their original u64/u32 types. The later Failure::wire's ordered JavaScript-number conversion remains its real bound continuation.

## Original parser behavior

The worker's message is used only when it is a String; otherwise the default is "ELF note parser failed.".
format builds the original input issue. unsupported includes the original path. entry_budget preserves the >= 256 remediation branch. text_budget preserves the original fixed allowance text.
section_names_budget accepts only the original string minimum_required_bytes, defaults to "0", and uses the Rust parse::<u128>().is_ok_and(n <= 536870912) predicate.
The HIA predicate allows the original leading plus and leading zero forms, rejects whitespace, signs other than plus, empty/no-digit input, and non-ASCII digits. It can return false immediately when the value already exceeds the original maximum because overflow or a later invalid digit cannot make that predicate true. The complete original minimum text is retained in the failure.
All other kinds use Failure::output with the original fixed unknown-representation reason.
The original max_entries u32 domain is preserved even when this helper is exercised outside Input::parse; the public input validator remains a separate already-qualified component.

Optional partial observation is attached to the generated details as the original Value, including null, scalar, array, unknown object members, nested RawValue aliases, and exact Number tokens. Existing details are retained.
Every fixed message and helper source is captured whole under authoring/rea_failure_factory_v1/originals. Seventeen reused pointer/span/JSON-escaping helper function texts are byte-identical to the existing captured formatter source.
The complete actual original Rust outputs, 457 native observations, 96 frame/sequence/growth/output/UTF-8/partial controls, two independent pinned B3 constructions, and mandatory complete readback have passed. Full original source, registry/cache, target and all failed preparations are retained in qualification/rea_failure_factory/native-v1. Historical source-only composition and intermediate receipts retain their original false or pending flags.
