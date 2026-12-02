# Readonly response writer

The component has passed its fixed 682-case differential on the complete F
Rust reference successor and actual HIA writer on AI395. The test compared
699 producer observations, 180 complete success CallToolResult serializations,
17 structured Value serializations and 54 refusal controls. The independent
unaltered reader reconstructed all 138,594 frames and compared all 896 complete
payloads. This qualifies the readonly writer component. Default dispatch,
response admission, shared Session policy and whole Runtime remain separate.

## Inputs and lifetime

The six-argument HIA entry receives a real completed Value arena as readonly
input, a caller output buffer and an independent mutable workspace. The actual
Value or ValueRef count remains held throughout every call and child
continuation. Neither the writer nor its order/number children may modify the
arena. Its length, root at arena+336, used extent at arena+312, phase=4 at +40,
and absent RawValue parsing context at +416 are held fixed across the sequence.

This component serializes an already admitted response. The caller must first
perform the original complete response measurement, including both text and
structured content and the original UTF-16 single-string limit. A component
success does not replace that admission. On a record-order error, the emitted
partial producer text and the error position remain observable as in the
original generator.

Three private modes are defined:

| Mode | Output |
| --- | --- |
| 1 | Producer JSON text using actual RecordOrder and JavaScript number children |
| 2 | serde Value JSON using the completed arena's retained UTF-8 object order and number tokens |
| 3 | Complete success CallToolResult JSON with producer text escaped inside content, followed by structuredContent |

Mode 3 has separate metadata and resultType-presence flags. Actual rmcp 3.9
success output uses resultType=complete. The flag must remain enabled for the
current public transport; the legacy variant is retained only as an explicit
private input domain. Metadata presence follows the original operation.
The serializer does not retain records, select origins, check cancellation or
construct error CallToolResult values.

## Request workspace

The first 128 bytes are the request. Writer-owned continuation state starts at
128. The caller preserves the entire workspace on growth. The reply ACK region
starts at 246784; caller-declared ACK capacity is at least 128 and aligned to 8.
Normal qualification used a 262144-byte workspace and a 256-byte ACK region.
Additional traversal frames can require a larger workspace.

| Offset | u64 field |
| --- | --- |
| 0 | ASCII HREWQ001 |
| 8 | operation: 1 begin, 2 drive, 3 order ACK, 4 JavaScript number ACK |
| 16 | sequence, beginning at 1 |
| 24 | real arena root |
| 32 | real arena used extent |
| 40 | zero |
| 48 | mode 1..3 |
| 56 | mode-3 metadata flag, otherwise zero |
| 64 | mode-3 resultType flag, otherwise zero |
| 72 | drive work budget 1..65536; zero on begin/ACK |
| 80 | ACK byte count; zero on begin/drive |
| 88 | fixed ACK-region capacity |
| 96 | drive output payload capacity 1..65536; zero on begin/ACK |
| 104,112,120 | zero |

Begin requires sequence 1, clear writer state, and zero work budget, ACK length
and output payload capacity. A drive call has output capacity at least
256+requested payload capacity. A terminal sequence cannot be replayed.
Native return 0xffffffff means invalid private input; 0xfffffffe means short
entry capacity. Neither is a semantic wire response.

## Reply and continuation

Every accepted call returns 256+payload bytes beginning with HREWR001.

| Offset | u64 field |
| --- | --- |
| 0 | ASCII HREWR001 |
| 8 | status |
| 16 | actual accepted sequence |
| 24 | payload length |
| 32 | cumulative emitted bytes |
| 40 | original generator part count |
| 48 | wire stage |
| 56 | original arena capacity |
| 64,72 | actual root and used extent |
| 80 | pending object node |
| 88,96 | pending number span offset and length |
| 104 | private traversal-frame offset |
| 112 | diagnostic |
| 120 | required workspace capacity |
| 128 | queued bytes remaining |
| 136 | private writer phase |
| 144..255 | zero |

Status 0 requests another bounded drive; 1 requests an actual order reply;
2 requests actual JavaScript number normalization; 3 is complete; 4 is a
semantic generator failure; 5 requests a larger private workspace.

An order child returns HREOR001 with the actual object node, root, used extent
and the writer's current sequence, followed by all actual child offsets in
the admitted order. The writer checks that every object child occurs exactly
once and that integer-index property enumeration is valid. The next request
uses operation 3 and sequence current+1. If accepting that ACK first requires
workspace growth, the reply still carries the prior sequence; after copying
the complete workspace the caller retries the unchanged ACK. Otherwise the
next drive advances from the returned sequence.

A number child must be the qualified HRJSCQ01/HRJSCR01 JavaScript number
component, using its actual numeric parse/format ACKs. The writer receives the
complete 128-byte done reply, with finite original f64 bits, normalized token
length 1..32, zero reserved bytes and zero unused token bytes. It never
substitutes an integer-only conversion or a host number formatter.

The full state machine preserves the original 8192 UTF-16-unit long-string
chunks, generator flush at the original complete-value boundary, partial
error output and double escaping for the embedded text. Bounded output may
split an escape across calls; continuation state retains the remaining bytes.

## Actual construction and fixed source

The semantic HIA source is native/rea_response_writer.hepta:
135380 bytes, SHA-256
d42a07fb86b7a6805c367114a39e372220932188eec832166cec90a90131bc02.
Its fixed d3e2/B3 base is 198106 bytes,
9a086548ced4d423895508413fadffd01ce891751cba8d191cd0b2f329aba824.

native/rea_response_writer_word_lowering.hepta is a separately emitted HIA
constructor. It binds the complete source/IR/base image and only replaces the
private u64 load and put helpers. All short, aliased and overflowing views
execute the original prologue and continuation. The full original image and
the 288 embedded rule bytes are reconstructed and checked after construction.
The actual resulting image is 198394 bytes,
a4bd5bcc97a8603b46f4faec1f00c10c8be9f71aca3d77384be067977f345528.

The qualified constructor is preserved unchanged at
authoring/rea_response_writer_word_x64_v1/construct.py with its original input
layout and full receipts. It is an explicit lowering stage, not a direct B3
module or a substitute for the eventual complete Runtime NativeBuild.

Private lowering qualification compared 406 pairs / 812 native calls,
including 143 original SIGILL cases, and 17 constructor controls. The complete
writer behavior gate retained the two earlier Desktop 120-second failures,
the incomplete old-W artifact closure, and the Mac manifest-order extraction
failure. None is relabelled as a passing execution. The later AI gate used the
complete independently verified F source/cache/target closure; its original
682-result stdout was byte-identical to the old reference.
