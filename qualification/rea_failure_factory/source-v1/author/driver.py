from pathlib import Path
import ast,hashlib,json,os,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-factory-source-preparation-v1"
H=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/pinned-hepta-d3e2")
ROOT=Path("/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/original/src/mcp")
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
started=time.monotonic();result={}
def write(p,raw):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 assert p.read_bytes()==raw
def save(p,value):write(p,(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode())

CORE=r'''# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Pure original Failure construction; no filesystem, process, network or descriptors.

def entry(i:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(w) < 4096 or length(o) < 256:
        return CAPACITY
    if get(w, 0) != REQUEST or get(w, 8) < 1 or get(w, 8) > 2:
        return INVALID
    mode = get(w, 24)
    if mode < 1 or mode > 3 or get(w, 88) > 4294967295:
        return INVALID
    n = get(w, 56)
    if n > length(w) - 4096 or get(w, 64) > length(w) - 4096 - n:
        return CAPACITY
    n = n + get(w, 64)
    if get(w, 72) > length(w) - 4096 - n:
        return CAPACITY
    n = n + get(w, 72)
    base = 4096 + n
    if base > 18446744073709551608:
        return INVALID
    base = (base + 7) & 18446744073709551608
    if get(w, 104) != base or base > length(w):
        return CAPACITY
    at = 112
    while at < 256:
        if byte(w, at) != 0:
            return INVALID
        at = at + 1
    at = 4096 + n
    while at < base:
        if byte(w, at) != 0:
            return INVALID
        at = at + 1
    if length(i) == 0:
        if mode == 2 or get(w, 32) != 0 or get(w, 40) != 0 or get(w, 48) != 0 or get(w, 96) != 0:
            return INVALID
    else:
        if length(i) < 77920 or load(i, 0) != ARENA_STATE or load(i, 40) != 4 or load(i, 416) != 0:
            return INVALID
        if get(w, 32) != load(i, 336) or get(w, 48) != load(i, 312) or get(w, 48) < 77920 or get(w, 48) > length(i):
            return INVALID
    if mode == 1:
        if get(w, 40) != 0 or get(w, 72) != 0 or get(w, 80) != 0 or get(w, 88) != 0:
            return INVALID
    elif mode == 2:
        if get(w, 40) == 0 or get(w, 56) != 0 or get(w, 64) != 0:
            return INVALID
    elif get(w, 40) != 0 or get(w, 64) != 0 or get(w, 72) != 0 or get(w, 80) != 0 or get(w, 88) != 0:
        return INVALID
    if get(w, 8) == 1:
        if get(w, 16) != 1 or get(w, 256) != 0:
            return INVALID
        if utf8(w, 4096, get(w, 56)) == 0 or utf8(w, 4096 + get(w, 56), get(w, 64)) == 0:
            return INVALID
        if utf8(w, 4096 + get(w, 56) + get(w, 64), get(w, 72)) == 0:
            return INVALID
        fill_range(w, 256, 3840, 0)
        put(w, 256, CONTEXT)
        put(w, 264, 1)
        put(w, 288, get(w, 32))
        put(w, 296, get(w, 40))
        put(w, 304, get(w, 48))
        put(w, 496, base)
        at = 24
        while at <= 104:
            put(w, 704 + at - 24, get(w, at))
            at = at + 8
        if get(w, 40) != 0 and resolve(i, w, get(w, 40)) == 0:
            return INVALID
        if get(w, 96) != 0 and resolve(i, w, get(w, 96)) == 0:
            return INVALID
        select_failure(i, w)
        seed_failure(w)
    else:
        if get(w, 256) != CONTEXT or get(w, 264) == 18446744073709551615 or get(w, 16) != get(w, 264) + 1:
            return INVALID
        if get(w, 272) == 3 or get(w, 328) != 0:
            return INVALID
        at = 24
        while at <= 104:
            if get(w, at) != get(w, 704 + at - 24):
                return INVALID
            at = at + 8
        put(w, 264, get(w, 16))
    if get(w, 328) != 0:
        return INVALID
    if length(w) < get(w, 496):
        put(w, 272, 2)
        return reply(o, w, 2, 0)
    if get(w, 272) == 2:
        put(w, 272, 0)
    return render(i, o, w)

def utf8(w:mutbuf, at:u64, size:u64) -> u64:
    end = at + size
    while at < end:
        c = byte(w, at)
        if c < 128:
            at = at + 1
        else:
            count = 0
            minimum = 0
            value = 0
            if c >= 194 and c <= 223:
                count = 1
                minimum = 128
                value = c & 31
            elif c >= 224 and c <= 239:
                count = 2
                minimum = 2048
                value = c & 15
            elif c >= 240 and c <= 244:
                count = 3
                minimum = 65536
                value = c & 7
            else:
                return 0
            if count >= end - at:
                return 0
            at = at + 1
            while count != 0:
                c = byte(w, at)
                if c < 128 or c > 191:
                    return 0
                value = (value << 6) | (c & 63)
                at = at + 1
                count = count - 1
            if value < minimum or value > 1114111 or (value >= 55296 and value <= 57343):
                return 0
    return 1

def select_failure(i:readbuf, w:mutbuf) -> u64:
    mode = get(w, 24)
    if mode == 1:
        put(w, 432, 1)
        return 0
    if mode == 3:
        put(w, 432, 2)
        return 0
    root = get(w, 296)
    message = field(i, w, root, L_MESSAGE)
    if message != 0 and load(i, message) == 4:
        put(w, 408, message)
    k = field(i, w, root, L_KIND)
    flavor = 1
    if equals(i, w, k, L_FORMAT) != 0:
        flavor = 3
    elif equals(i, w, k, L_UNSUPPORTED) != 0:
        flavor = 4
    elif equals(i, w, k, L_ENTRY_BUDGET) != 0:
        flavor = 5
    elif equals(i, w, k, L_TEXT_BUDGET) != 0:
        flavor = 6
    elif equals(i, w, k, L_SECTION_NAMES_BUDGET) != 0:
        flavor = 7
        minimum = field(i, w, root, L_MINIMUM_REQUIRED_BYTES)
        if minimum != 0 and load(i, minimum) == 4:
            put(w, 416, minimum)
        put(w, 800, minimum_within_maximum(i, w))
    put(w, 432, flavor)
    return 0

def minimum_within_maximum(i:readbuf, w:mutbuf) -> u64:
    node = get(w, 416)
    if node == 0:
        return 1
    at = load(i, node + 56)
    size = load(i, node + 64)
    if span(i, w, at, size) == 0 or size == 0:
        return 0
    end = at + size
    if byte(i, at) == 43:
        at = at + 1
    if at == end:
        return 0
    value = 0
    while at < end:
        digit = byte(i, at)
        if digit < 48 or digit > 57:
            return 0
        digit = digit - 48
        if value > 53687091 or (value == 53687091 and digit > 2):
            return 0
        value = value * 10 + digit
        at = at + 1
    return 1

def add(w:mutbuf, k:u64, x:u64, y:u64, escape:u64) -> u64:
    count = get(w, 440)
    if count >= 96:
        return bad(w)
    at = 1024 + count * 32
    put(w, at, k)
    put(w, at + 8, x)
    put(w, at + 16, y)
    put(w, at + 24, escape)
    put(w, 440, count + 1)
    return 0

def add_literal(w:mutbuf, name:u64) -> u64:
    return add(w, 1, name, 0, 0)

def add_argument(w:mutbuf, which:u64) -> u64:
    at = 4096
    size = get(w, 56)
    if which == 2:
        at = at + size
        size = get(w, 64)
    elif which == 3:
        at = at + size + get(w, 64)
        size = get(w, 72)
    return add(w, 2, at, size, 1)

def add_message(w:mutbuf) -> u64:
    node = get(w, 408)
    if node == 0:
        return add(w, 1, L_PARSER_DEFAULT, 0, 1)
    return add(w, 3, node, 0, 1)

def add_minimum(w:mutbuf) -> u64:
    node = get(w, 416)
    if node == 0:
        return add(w, 1, L_ZERO, 0, 1)
    return add(w, 3, node, 0, 1)

def add_partial(w:mutbuf) -> u64:
    if get(w, 96) != 0:
        add_literal(w, L_PARTIAL_FIELD)
        add(w, 5, get(w, 96), 0, 0)
    return 0

def add_unsigned(w:mutbuf, value:u64) -> u64:
    return add(w, 4, value, 0, 0)

def queue_workspace(w:mutbuf, at:u64, size:u64, escape:u64) -> u64:
    if at > length(w) or size > length(w) - at:
        return bad(w)
    put(w, 552, 3)
    put(w, 560, at)
    put(w, 576, size)
    put(w, 584, escape)
    put(w, 592, 0)
    return 1

def queue_unsigned(w:mutbuf, value:u64) -> u64:
    end = 916
    at = end
    if value == 0:
        at = at - 1
        store(w, at, 48)
    else:
        while value != 0:
            at = at - 1
            store(w, at, 48 + value % 10)
            value = value // 10
    return queue_workspace(w, at, end - at, 0)

def push(i:readbuf, w:mutbuf, node:u64) -> u64:
    depth = get(w, 480)
    base = get(w, 104)
    if base > 18446744073709551551 or depth > ((18446744073709551615 - base - 64) >> 6):
        return bad(w)
    required = base + (depth + 1) * 64
    if required > length(w):
        put(w, 496, required)
        put(w, 272, 2)
        return 0
    resolved = resolve(i, w, node)
    if resolved == 0 or load(i, resolved) > 6:
        return bad(w)
    at = base + depth * 64
    fill_range(w, at, 64, 0)
    put(w, at, node)
    put(w, at + 8, resolved)
    put(w, at + 48, load(i, resolved))
    put(w, 480, depth + 1)
    return 1

def scalar_piece(i:readbuf, w:mutbuf, at:u64) -> u64:
    node = get(w, at + 8)
    k = get(w, at + 48)
    stage = get(w, at + 24)
    if k < 3:
        pop(w)
        name = L_NULL
        if k == 1:
            name = L_FALSE
        if k == 2:
            name = L_TRUE
        return queue_literal(w, name, 0)
    if k == 3:
        pop(w)
        return queue_span(i, w, load(i, node + 56), load(i, node + 64), 0)
    if stage == 0:
        put(w, at + 24, 1)
        return queue_literal(w, L_QUOTE, 0)
    if stage == 1:
        put(w, at + 24, 2)
        return queue_span(i, w, load(i, node + 56), load(i, node + 64), 1)
    pop(w)
    return queue_literal(w, L_QUOTE, 0)

def object_piece(i:readbuf, w:mutbuf, at:u64) -> u64:
    stage = get(w, at + 24)
    if stage == 0:
        put(w, at + 24, 10)
        put(w, at + 32, load(i, get(w, at + 8) + 24))
        return queue_literal(w, L_OBJECT_OPEN, 0)
    if stage == 10:
        child = get(w, at + 32)
        if child == 0:
            pop(w)
            return queue_literal(w, L_OBJECT_CLOSE, 0)
        if node_ok(i, w, child) == 0:
            return 0
        put(w, at + 32, load(i, child + 16))
        put(w, at + 40, child)
        if get(w, at + 56) != 0:
            put(w, at + 24, 11)
            return queue_literal(w, L_COMMA, 0)
        put(w, at + 24, 12)
        return queue_literal(w, L_QUOTE, 0)
    if stage == 11:
        put(w, at + 24, 12)
        return queue_literal(w, L_QUOTE, 0)
    child = get(w, at + 40)
    if stage == 12:
        put(w, at + 24, 13)
        return queue_span(i, w, load(i, child + 40), load(i, child + 48), 1)
    if stage == 13:
        put(w, at + 24, 14)
        return queue_literal(w, L_QUOTE_COLON, 0)
    if push(i, w, child) == 0:
        return 0
    put(w, at + 24, 10)
    put(w, at + 56, 1)
    return 0

def array_piece(i:readbuf, w:mutbuf, at:u64) -> u64:
    stage = get(w, at + 24)
    if stage == 0:
        put(w, at + 24, 20)
        put(w, at + 32, load(i, get(w, at + 8) + 24))
        return queue_literal(w, L_ARRAY_OPEN, 0)
    child = get(w, at + 32)
    if child == 0:
        pop(w)
        return queue_literal(w, L_ARRAY_CLOSE, 0)
    if node_ok(i, w, child) == 0:
        return 0
    if stage == 20 and get(w, at + 56) != 0:
        put(w, at + 24, 21)
        return queue_literal(w, L_COMMA, 0)
    if push(i, w, child) == 0:
        return 0
    put(w, at + 24, 20)
    put(w, at + 32, load(i, child + 16))
    put(w, at + 56, 1)
    return 0

def walk_piece(i:readbuf, w:mutbuf) -> u64:
    at = get(w, 104) + (get(w, 480) - 1) * 64
    k = get(w, at + 48)
    if k < 5:
        return scalar_piece(i, w, at)
    if k == 5:
        return array_piece(i, w, at)
    return object_piece(i, w, at)

def next_piece(i:readbuf, w:mutbuf) -> u64:
    steps = 0
    while steps < 4096 and get(w, 272) == 0 and get(w, 328) == 0:
        cursor = get(w, 448)
        if cursor == get(w, 440):
            put(w, 272, 3)
            return 0
        at = 1024 + cursor * 32
        k = get(w, at)
        x = get(w, at + 8)
        y = get(w, at + 16)
        escape = get(w, at + 24)
        if k == 5:
            if get(w, 824) == 0:
                if push(i, w, x) == 0:
                    return 0
                put(w, 824, 1)
            if get(w, 480) != 0:
                if walk_piece(i, w) != 0:
                    return 1
            else:
                put(w, 824, 0)
                put(w, 448, cursor + 1)
        else:
            put(w, 448, cursor + 1)
            if k == 1:
                return queue_literal(w, x, escape)
            if k == 2:
                return queue_workspace(w, x, y, escape)
            if k == 3:
                return queue_span(i, w, load(i, x + 56), load(i, x + 64), escape)
            if k == 4:
                return queue_unsigned(w, x)
            return bad(w)
        steps = steps + 1
    return 0

def reply(o:mutbuf, w:mutbuf, phase:u64, amount:u64) -> u32:
    fill_range(o, 0, 128, 0)
    put(o, 0, RESPONSE)
    put(o, 8, phase)
    put(o, 16, get(w, 264))
    put(o, 24, get(w, 24))
    put(o, 32, get(w, 432))
    put(o, 40, amount)
    put(o, 48, get(w, 496))
    put(o, 56, get(w, 424))
    put(o, 64, get(w, 288))
    put(o, 72, get(w, 304))
    put(o, 80, get(w, 96))
    return 128 + amount

def render(i:readbuf, o:mutbuf, w:mutbuf) -> u32:
    capacity = length(o) - 128
    if capacity > 65536:
        capacity = 65536
    put(w, 960, 0)
    running = 1
    while running != 0 and get(w, 328) == 0 and get(w, 272) == 0 and capacity - get(w, 960) >= 7:
        if get(w, 552) == 0:
            if next_piece(i, w) == 0:
                running = 0
        if running != 0:
            if emit_piece(i, o, w, capacity) == 0:
                running = 0
    if get(w, 328) != 0:
        return INVALID
    amount = get(w, 960)
    phase = 3
    if get(w, 272) == 2:
        phase = 2
    if get(w, 272) == 3:
        phase = 0
    result = reply(o, w, phase, amount)
    put(w, 424, get(w, 424) + amount)
    return result
'''
ABI=r'''# Pure Failure factories: HREFCQ01 / HREFCR01

Status: source author candidate only. Native, public, and whole-runtime qualification are false.
The independent completed Failure::wire formatter is a separate component; its proof does not qualify these constructors.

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
Original Rust expected outputs, full frame/sequence/growth/output/UTF-8/partial lifecycle controls, and native execution remain pending.
'''

try:
 originals=S/"authoring/rea_failure_factory_v1/originals";originals.mkdir(mode=0o700,parents=True,exist_ok=False)
 source_files=[("rea_contract.rs.txt",ROOT/"rea_contract.rs",23365,"9c8a0d503d6c90b281f6667a52fca7349b01fb1f8dc5eab281a7f65750fd319b"),
 ("rea_elf_notes.rs.txt",ROOT/"rea_elf_notes.rs",15039,"dcc7e9f77be41e21f8df34952d656d121a74a7e6e433e0b5455484d6a6a6b86b"),
 ("failure_wire_helpers.py.txt",S/"scripts/rea_failure_wire_source.py.txt",21906,"51b251222ad556ed14131fa7179fd4661dc38cd11b15964ecea8aa81b8f9065f")]
 declared=[];captured={}
 for name,path,size,digest in source_files:
  raw=path.read_bytes();assert len(raw)==size and SHA(raw)==digest;captured[str(path)]=raw;write(originals/name,raw)
  declared.append({"path":str((originals/name).relative_to(S)),"bytes":size,"sha256":digest})
 base=captured[str(S/"scripts/rea_failure_wire_source.py.txt")].decode()
 fns={n.name:ast.get_source_segment(base,n)for n in ast.parse(base).body if isinstance(n,ast.FunctionDef)}
 helpers=["load","get","put","bad","node_ok","span","resolve","key_name","member","field","equals",
 "queue_literal","queue_span","escaped_byte","emit_piece","hex_digit","pop"]
 pieces=[fns[n]for n in helpers]
 save(originals/"helper-relations.json",{"whole_original_helper_source_sha256":SHA(base.encode()),
  "functions":{n:SHA(fns[n].encode())for n in helpers},"complete_function_text_unchanged":True,"native_execution":False})
 literals={"L_MESSAGE":"message","L_KIND":"kind","L_FORMAT":"format","L_UNSUPPORTED":"unsupported",
 "L_ENTRY_BUDGET":"entry_budget","L_TEXT_BUDGET":"text_budget","L_SECTION_NAMES_BUDGET":"section_names_budget",
 "L_MINIMUM_REQUIRED_BYTES":"minimum_required_bytes","L_PARSER_DEFAULT":"ELF note parser failed.",
 "L_ZERO":"0","L_PARTIAL_FIELD":',"partial_observation":',"L_NULL":"null","L_FALSE":"false","L_TRUE":"true",
 "L_QUOTE":'"',"L_OBJECT_OPEN":"{","L_OBJECT_CLOSE":"}","L_ARRAY_OPEN":"[","L_ARRAY_CLOSE":"]",
 "L_COMMA":",","L_QUOTE_COLON":'":'}
 index=0
 def literal(text):
  global index
  for name,value in literals.items():
   if value==text:return name
  index+=1;name="L_FIXED_"+str(index);literals[name]=text;return name
 def line(text):return "    add_literal(w, "+literal(text)+")\n"
 def call(name):return "    "+name+"\n"
 def begin(name):return "def "+name+"(w:mutbuf) -> u64:\n"
 OP="inspect_elf_notes"
 output_message="Analysis returned an unreadable result. Run "+chr(96)+"rea doctor"+chr(96)+" and review the reported details; repeating the unchanged request is not expected to succeed."
 cancelled_message="Analysis was cancelled. Start it again when ready."
 invalid_message="Analysis input is invalid. Check the arguments and try again."
 input_remediation="Read the declared input schema or CLI usage for inspect_elf_notes; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call."
 unsupported_remediation="Select a target supported by this operation or choose an operation supporting the reported target format."
 text_remediation="The ELF note text, hash, and scan budget fixed by the admitted image length plus decoded section names is a fixed allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Select another complete input within the allowance when that preserves the needed observation. Repeating the unchanged request fails the same way."
 # Static original literal binding: every fixed message is present in the captured Rust.
 contract=captured[str(ROOT/"rea_contract.rs")].decode();notes=captured[str(ROOT/"rea_elf_notes.rs")].decode()
 for text in(output_message,cancelled_message,invalid_message,unsupported_remediation):assert text in contract
 assert text_remediation in notes
 recipes=begin("seed_output")+line('{"category":"execution_failure","code":"unreadable_output","details":{"operation":"')
 recipes+='    if get(w, 24) == 1:\n        add_argument(w, 1)\n    else:\n        add_literal(w, '+literal(OP)+')\n'
 recipes+=line('"')+call("add_partial(w)")+line(',"reason":"')
 recipes+='    if get(w, 24) == 1:\n        add_argument(w, 2)\n    else:\n        add_literal(w, '+literal("ELF worker returned an unknown failure representation.")+')\n'
 recipes+=line('"},"message":'+json.dumps(output_message)+',"remediation":{"action":'+json.dumps(output_message)+'},"retryable":false}')+'    return 0\n\n'
 recipes+=begin("seed_cancelled")+line('{"category":"cancelled","code":"cancelled","details":{"cleanup":"complete","operation":"')+call("add_argument(w, 1)")+line('"')+call("add_partial(w)")
 recipes+=line('},"message":'+json.dumps(cancelled_message)+',"remediation":{"action":'+json.dumps(cancelled_message)+'},"retryable":true}')+'    return 0\n\n'
 recipes+=begin("seed_format")+line('{"category":"invalid_input","code":"invalid_request","details":{"issues":[{"message":"')+call("add_message(w)")
 recipes+=line('","path":["path"],"reason":"invalid_format"}],"operation":"inspect_elf_notes"')+call("add_partial(w)")
 recipes+=line('},"message":'+json.dumps(invalid_message)+',"recovery":{"kind":"inspect_input_contract","operation":"inspect_elf_notes"},"remediation":{"action":'+json.dumps(input_remediation)+'},"retryable":false}')+'    return 0\n\n'
 recipes+=begin("seed_unsupported")+line('{"category":"unsupported_target","code":"unsupported_target","details":{"operation":"inspect_elf_notes"')+call("add_partial(w)")
 recipes+=line(',"path":"')+call("add_argument(w, 3)")+line('","reason":"')+call("add_message(w)")
 recipes+=line('"},"message":"Unsupported target for inspect_elf_notes at ')+call("add_argument(w, 3)")+line(': ')+call("add_message(w)")
 recipes+=line('","remediation":{"action":'+json.dumps(unsupported_remediation)+'},"retryable":false}')+'    return 0\n\n'
 recipes+=begin("seed_resource")+line('{"category":"resource_constraint","code":"resource_constraint","details":{"operation":"inspect_elf_notes"')+call("add_partial(w)")
 recipes+=line(',"reason":"')+call("add_message(w)")+line('","reported_limits":')
 recipes+='    if get(w, 432) == 7:\n'
 for line_text in(line('{"max_file_bytes":')+call("add_unsigned(w, get(w, 80))")+line(',"minimum_required_bytes":"')+call("add_minimum(w)")+line('"}')).splitlines():recipes+="    "+line_text+"\n"
 recipes+='    else:\n'
 for line_text in(line('{"max_entries":')+call("add_unsigned(w, get(w, 88))")+line(',"max_file_bytes":')+call("add_unsigned(w, get(w, 80))")+line('}')).splitlines():recipes+="    "+line_text+"\n"
 recipes+=line(',"resource":"')
 recipes+='    if get(w, 432) == 5:\n        add_literal(w, '+literal("capacity")+')\n    else:\n        add_literal(w, '+literal("memory")+')\n'
 recipes+=line('"},"message":"')+call("add_message(w)")+line('","remediation":{"action":"')
 recipes+='    if get(w, 432) == 5:\n        if get(w, 88) >= 256:\n            add_literal(w, '+literal("The image exceeds the 256-entry note-table ceiling this operation accepts; select a smaller artifact.")+')\n        else:\n'
 seq=line("Raise max_entries above ")+call("add_unsigned(w, get(w, 88))")+line(" or select a smaller artifact; the limit is the caller-selected note entry budget.")
 for line_text in seq.splitlines():recipes+="        "+line_text+"\n"
 recipes+='    elif get(w, 432) == 6:\n        add_literal(w, '+literal(text_remediation)+')\n    elif get(w, 800) != 0:\n'
 seq=line("Raise max_file_bytes to at least ")+call("add_minimum(w)")+line(" bytes to admit the source and decoded ELF section names.")
 for line_text in seq.splitlines():recipes+="    "+line_text+"\n"
 recipes+='    else:\n'
 seq=line("The source and decoded ELF section names require ")+call("add_minimum(w)")+line(" bytes, above this operation's 536870912-byte maximum; select an image with a smaller section-name table.")
 for line_text in seq.splitlines():recipes+="    "+line_text+"\n"
 recipes+=line('"},"retryable":false}')+'    return 0\n\n'
 recipes+=begin("seed_failure")
 recipes+='    flavor = get(w, 432)\n    if flavor == 1:\n        return seed_output(w)\n    if flavor == 2:\n        return seed_cancelled(w)\n    if flavor == 3:\n        return seed_format(w)\n    if flavor == 4:\n        return seed_unsupported(w)\n    return seed_resource(w)\n'
 source=CORE+"\n\n"+recipes+"\n\n"+"\n\n".join(pieces)+"\n"
 ast.parse(source);write(S/"scripts/rea_failure_factory_source.py.txt",source.encode())
 save(S/"scripts/rea_failure_factory_literals.json",literals)
 author=(S/"scripts/author_rea_failure_wire.py").read_bytes()
 assert SHA(author)=="5021079fa420139edcf1b90c6ef14008236ae677be46a75bbe1fbb566c2964f1"
 text=author.decode().replace("rea_failure_wire","rea_failure_factory").replace("rea-failure-wire","rea-failure-factory")
 text=text.replace("HREFWQ01","HREFCQ01").replace("HREFWR01","HREFCR01").replace("HREFWW01","HREFCW01")
 text=text.replace("Development author for original Failure::wire semantics; no native execution.","Development author for original pure Failure factories; no native execution.")
 text=text.replace("Failure::wire only; four original order profiles, complete serde fallback, string exceptions and target metadata","Failure.0 construction only: original output/parser_failure/cancelled/partial; immutable Value plus retained UTF-8 parameter block; no effects")
 ast.parse(text);write(S/"scripts/author_rea_failure_factory.py",text.encode())
 save(originals/"source-manifest.json",{"schema":"hepta.runtime.rea-failure-factory-originals.v1","files":declared,
 "numeric_dependency_sha256":None,"source_only":True,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False})
 write(S/"native/rea_failure_factory_abi.md",ABI.encode())
 argv=["/opt/homebrew/bin/python3.14","-I","-B",str(S/"scripts/author_rea_failure_factory.py"),"--hepta",str(H),"--runtime",str(S),"--output",str(Q/"author")]
 with(Q/"author.stdout").open("xb")as out,(Q/"author.stderr").open("xb")as err:
  p=subprocess.run(argv,stdout=out,stderr=err,timeout=60)
 assert p.returncode==0
 for path,raw in captured.items():assert Path(path).read_bytes()==raw
 receipt=json.loads((Q/"author/terminal.json").read_bytes())
 result={"state":"PASS_SOURCE_AUTHOR_ONLY","author":receipt,"source_bytes":len(source),"source_sha256":SHA(source.encode()),
 "helper_functions":len(helpers),"literal_records":len(literals),"native_execution":False,"native_hia_qualified":False,
 "public_worker_qualified":False,"whole_runtime_qualified":False,"paused_btree_v3_included":False,"elapsed":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"native_execution":False,"elapsed":time.monotonic()-started}
 raise
finally:
 save(Q/"terminal.json",result);print(json.dumps(result),flush=True)
