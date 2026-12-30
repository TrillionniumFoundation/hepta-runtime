# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Render the fixed read-only adapter using Hepta's HIA source author."""
import ast
from pathlib import Path
import sys

CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
LEDGER = {"image_sha256": "c91d34c14ee556599cc777d66bd15f1b70e0279fc36e32ab0e9ad13bd5938b98",
          "manifest_sha256": "4eb35f59ca0e08b6d7dfc8fb18e017b871315afb86d319866bef12629870e981",
          "source_sha256": "fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9"}
PREFIX = '{"catalog_sha256":"' + CATALOG + '","request_key":"'
MIDDLE = '","target_slot":"'
TEXT = {
    "digest": CATALOG,
    "head": '{"arguments":',
    "binding": ',"catalog_sha256":"' + CATALOG + '","ledger_identity":{"image_sha256":"'
               + LEDGER['image_sha256'] + '","manifest_sha256":"' + LEDGER['manifest_sha256']
               + '","source_sha256":"' + LEDGER['source_sha256'] + '"},"ledger_receipt":"',
    "absent": '","present":false,"snapshot":{"active_artifact":null,"context":null,'
              '"current":{"epoch":"0","generation":"0"},"in_flight_leases":0',
    "present": '","present":true,"snapshot":{"active_artifact":',
    "context": ',"context":"',
    "epoch": '","current":{"epoch":"',
    "generation": '","generation":"',
    "leases": '"},"in_flight_leases":',
    "target": ',"snapshot_is_adoption_authority":false,"target_slot":"',
    "close": '"}}',
    "begin": '{"contract_version":"hepta.hia.agent-native.v1","request_id":"slot-local","result":',
    "end": ',"status":"completed"}',
}

# Work bytes 8..167 hold the native SDK projection. The same private buffer
# keeps the argument bytes and target span across the one read transaction.
PROGRAM = """
def frame(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) > 4096 or length(o) < 65536 or length(w) != 4096:
        return 0
    step = load_word(w,0)
    if step == 1:
        return project(s,o,w)
    if step == 2:
        store_word(o,0,12)
        return digest(o,8)
    if step == 3:
        return target_name(s,o,w)
    if step == 4:
        return ledger(s,o)
    if step == 5:
        return render(s,o,w)
    if step == 6:
        at = begin(o,0)
        at = copy(s,o,0,length(s),at)
        return end(o,at)
    return 0

def project(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if load_word(w,8) != @SDK@ or load_word(w,16) != 1 or load_word(w,24) != 5:
        return 0
    if load_word(w,64) != 15 or load_word(w,72) != 1 or load_word(w,80) != 1:
        return 0
    span = load_word(w,56)
    first = span & 16777215
    last = (span >> 24) & 16777215
    if first == 0 or first > last or last > length(s) or span >> 48 != 0:
        return 0
    return copy(s,o,first - 1,last - first + 1,0)

def atom(s:readbuf, start:u64) -> u64:
    at = start
    while at < length(s):
        value = byte(s,at)
        if value == 34:
            return at
        if value != 45 and value != 46 and value != 47 and value != 58 and value != 95 and (value < 48 or value > 57) and (value < 65 or value > 90) and (value < 97 or value > 122):
            return 0
        at = at + 1
    return 0

def target_name(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if length(s) > 1024 or prefix(s,0) == 0:
        return 0
    key_end = atom(s,@START@)
    if key_end <= @START@ or middle(s,key_end) == 0:
        return 0
    start = key_end + @MIDDLE@
    finish = atom(s,start)
    if finish <= start or finish + 2 != length(s) or byte(s,finish + 1) != 125:
        return 0
    store_word(w,168,length(s))
    store_word(w,176,start + 256)
    store_word(w,184,finish - start)
    copy(s,w,0,length(s),256)
    return copy(s,o,start,finish - start,0)

def ledger(s:readbuf, o:mutbuf) -> u64:
    fill_range(o,0,160,0)
    store_word(o,0,@REQUEST@)
    store_word(o,8,2)
    if length(s) == 0:
        return 128
    if length(s) < 40 or length(s) > 3800:
        return 0
    store_word(o,16,4)
    store_word(o,24,1)
    store_word(o,32,load_word(s,0))
    i = 0
    cursor = 40
    at = 160
    while i < 4:
        n = load_word(s,8 + i * 8)
        if n == 0 or n > length(s) - cursor:
            return 0
        tag = choose(i < 3,1,0)
        store_word(o,128 + i * 8,n + tag)
        if tag == 1:
            store(o,at,83)
        at = copy(s,o,cursor,n,at + tag)
        cursor = cursor + n
        i = i + 1
    if cursor != length(s):
        return 0
    return at

def render(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if length(s) < 64 or load_word(s,0) != @RECEIPT@ or load_word(s,8) != 0 or load_word(s,56) != 2:
        return 0
    if load_word(w,168) > 1024 or load_word(w,176) > 1280 or load_word(w,184) > 192:
        return 0
    at = head(o,0)
    at = saved(w,o,256,load_word(w,168),at)
    at = binding(o,at)
    i = 0
    while i < length(s):
        value = byte(s,i)
        store(o,at,hex_char(value >> 4))
        store(o,at + 1,hex_char(value & 15))
        at = at + 2
        i = i + 1
    if load_word(s,16) == 0:
        if length(s) != 64:
            return 0
        at = absent(o,at)
    else:
        at = active(s,o,at)
        if at == 0:
            return 0
    at = target(o,at)
    at = saved(w,o,load_word(w,176),load_word(w,184),at)
    return close(o,at)

def active(s:readbuf, o:mutbuf, at:u64) -> u64:
    if length(s) < 96 or load_word(s,16) != 1 or load_word(s,24) != 4:
        return 0
    n0 = load_word(s,64)
    n1 = load_word(s,72)
    n2 = load_word(s,80)
    n3 = load_word(s,88)
    if n0 > 128 or n1 > 128 or n2 > 192 or n3 > 4096 or n3 == 0:
        return 0
    if 96 + n0 + n1 + n2 + n3 != length(s):
        return 0
    if valid_text(s,96,n0) == 0 or valid_text(s,96 + n0,n1) == 0 or valid_text(s,96 + n0 + n1,n2) == 0:
        return 0
    at = present(o,at)
    at = copy(s,o,96 + n0 + n1 + n2,n3,at)
    at = context(o,at)
    at = copy(s,o,97 + n0 + n1,n2 - 1,at)
    at = epoch(o,at)
    at = copy(s,o,97 + n0,n1 - 1,at)
    at = generation(o,at)
    at = copy(s,o,97,n0 - 1,at)
    at = leases(o,at)
    return decimal(o,at,load_word(s,32))

def valid_text(s:readbuf, at:u64, n:u64) -> u64:
    if n < 2 or byte(s,at) != 83:
        return 0
    i = 1
    while i < n:
        c = byte(s,at + i)
        if c < 32 or c > 126 or c == 34 or c == 92:
            return 0
        i = i + 1
    return 1

def decimal(o:mutbuf, at:u64, value:u64) -> u64:
    count = 20
    started = 0
    while count > 0:
        power = 1
        i = 1
        while i < count:
            power = power * 10
            i = i + 1
        digit = 0
        while value >= power:
            value = value - power
            digit = digit + 1
        if digit != 0 or started != 0 or count == 1:
            store(o,at,48 + digit)
            started = 1
            at = at + 1
        count = count - 1
    return at

def hex_char(value:u64) -> u64:
    return choose(value < 10,48 + value,87 + value)

def copy(s:readbuf, o:mutbuf, start:u64, n:u64, at:u64) -> u64:
    i = 0
    while i < n:
        store(o,at + i,byte(s,start + i))
        i = i + 1
    return at + n

def saved(w:mutbuf, o:mutbuf, start:u64, n:u64, at:u64) -> u64:
    i = 0
    while i < n:
        store(o,at + i,byte(w,start + i))
        i = i + 1
    return at + n
"""


def literal(name, value, match=False):
    raw = value.encode("ascii")
    if match:
        lines = [f"def {name}(s:readbuf, at:u64) -> u64:",
                 f"    if at > length(s) or length(s) - at < {len(raw)}:", "        return 0"]
    else:
        lines = [f"def {name}(o:mutbuf, at:u64) -> u64:"]
    for i in range(0, len(raw), 8):
        part = raw[i:i+8]
        for j in range(1 if len(part) == 8 else len(part)):
            word = len(part) == 8
            number = int.from_bytes(part, "little") if word else part[j]
            if match:
                lines.extend([f"    if {'load_word' if word else 'byte'}(s,at+{i+j}) != {number}:",
                              "        return 0"])
            else:
                lines.append(f"    {'store_word' if word else 'store'}(o,at+{i+j},{number})")
    lines.append("    return 1" if match else f"    return at + {len(raw)}")
    return "\n".join(lines) + "\n"


def generate(root):
    sys.path.insert(0, str(root))
    from tools.generate_hia_selfhost import Builder, total_scalar_functions, compact_authoring_cfg
    from hepta.hia_agent_assembly import render_assembly, assemble_program
    values = {"SDK": b"HIASDK01", "REQUEST": b"HIASLRQ1", "RECEIPT": b"HIASLRS1"}
    source = PROGRAM.replace("@START@",str(len(PREFIX))).replace("@MIDDLE@",str(len(MIDDLE)))
    for key, value in values.items():
        source = source.replace("@" + key + "@", str(int.from_bytes(value,"little")))
    source += literal("prefix", PREFIX, True) + literal("middle", MIDDLE, True)
    source += "".join(literal(k, v) for k,v in TEXT.items())
    nodes = ast.parse(source).body
    names = {node.name: "f" + str(i) for i,node in enumerate(nodes)}
    signatures = {n.name: ([a.annotation.id for a in n.args.args], n.returns.id) for n in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node,names,signatures,total)
        builder.statements(node.body)
        functions.append({"name": names[node.name],"params": [builder.param(v) for v in builder.params],
                          "returns": [builder.returns],"effects": ["read","write","trap"],
                          "entry": "b0","blocks": builder.blocks})
    doc = compact_authoring_cfg({"schema":"hepta.hia.program.v9","module":"slot_frame","functions":functions})
    raw = render_assembly(doc).encode()
    if assemble_program(raw).as_dict() != doc:
        raise ValueError("adapter source round trip differs")
    return raw


if __name__ == "__main__":
    sys.stdout.buffer.write(generate(Path(sys.argv[1]).resolve(strict=True)))
