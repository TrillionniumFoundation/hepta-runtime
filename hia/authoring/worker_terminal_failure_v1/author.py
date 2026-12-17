#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author an experimental, explicitly selected non-success terminal HIA policy.

Python is authoring machinery only. The emitted HIA owns every disposition.
The existing successful terminal consumer and default routes stay separate.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

SOURCE = r'''
def terminal_main(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) != 3008 or length(o) < 256 or length(w) != 64:
        return 4294967293
    code = shape(s)
    if code == 0:
        code = binding(s)
    if code == 0:
        code = terminal_facts(s)
    if code == 0:
        code = log_facts(s)
    kind = domain_outcome(s)
    if code == 0 and kind == 0:
        code = 5
    if code == 0:
        code = kernel_facts(s)
    if code == 0:
        code = evidence(s)
    if code == 0:
        code = retention(s, kind)
    if code != 0:
        return answer(s, o, code, 0, 0)
    return answer(s, o, 0, word(s, 16), kind)

def shape(s:readbuf) -> u64:
    if word(s, 0) != @REQUEST_MAGIC@ or word(s, 8) != 1:
        return 1
    op = word(s, 16)
    if op != 1 and op != 2:
        return 1
    if word(s, 24) != 1 or word(s, 32) != 1:
        return 1
    if word(s, 240) != 1 or word(s, 248) != 0:
        return 1
    if nonzero(s, 1984, 64) != 0:
        return 1
    return 0

def binding(s:readbuf) -> u64:
    if equal(s, 256, 704, 448) == 0 or equal(s, 256, 2304, 448) == 0:
        return 2
    i = 0
    while i < 224:
        if nonzero(s, 256 + i, 32) == 0:
            return 2
        i = i + 32
    i = 224
    while i < 272:
        if nonzero(s, 256 + i, 16) == 0:
            return 2
        i = i + 16
    i = 320
    while i < 448:
        if nonzero(s, 256 + i, 32) == 0:
            return 2
        i = i + 32
    if word(s, 528) == 0 or word(s, 536) == 0 or word(s, 544) == 0:
        return 2
    if word(s, 552) < 2 or word(s, 552) > 2147483647 or word(s, 560) == 0:
        return 2
    return 0

def terminal_facts(s:readbuf) -> u64:
    if word(s, 40) != 1 or word(s, 48) != 1 or word(s, 56) != 1:
        return 3
    if word(s, 80) != 0 or word(s, 88) != 0 or word(s, 216) != 10:
        return 3
    return 0

def log_facts(s:readbuf) -> u64:
    if word(s, 64) != 1 or word(s, 72) != 1:
        return 4
    if word(s, 128) != word(s, 136) or word(s, 136) != word(s, 144):
        return 4
    if word(s, 160) != word(s, 168) or word(s, 168) != word(s, 176):
        return 4
    if word(s, 152) != 1 or word(s, 184) != 1:
        return 4
    if word(s, 192) != 0 or word(s, 200) != 0 or word(s, 208) != 0:
        return 4
    if equal(s, 2752, 2784, 32) == 0 or equal(s, 2816, 2848, 32) == 0:
        return 4
    return 0

def domain_outcome(s:readbuf) -> u64:
    timeout = word(s, 96)
    cancelled = word(s, 104)
    code = word(s, 112)
    child = word(s, 120)
    if timeout > 1 or cancelled > 1 or (timeout == 1 and cancelled == 1):
        return 0
    if code > 255 and code < 18446744073709551552:
        return 0
    if child > 255 and child < 18446744073709551552:
        return 0
    if timeout == 1:
        if code != 124:
            return 0
        return 3
    if code != child:
        return 0
    if cancelled == 1:
        return 2
    if code == 0:
        return 0
    return 1

def kernel_facts(s:readbuf) -> u64:
    if equal(s, 1152, 1408, 256) == 0 or equal(s, 2880, 2944, 64) == 0:
        return 6
    code = kernel_one(s, 1152)
    if code != 0:
        return code
    before = word(s, 224)
    after = word(s, 232)
    if before == 0 or after < before or after - before > 15000000000:
        return 11
    return 0

def kernel_one(s:readbuf, k:u64) -> u64:
    if equal(s, k, 512, 16) == 0 or equal(s, k + 40, 496, 16) == 0:
        return 6
    if word(s, k + 16) != word(s, 528) or word(s, k + 24) != word(s, 536):
        return 6
    if word(s, k + 32) != word(s, 544) or word(s, k + 56) != word(s, 552):
        return 6
    if equal(s, k + 160, 576, 32) == 0 or equal(s, k + 224, 640, 32) == 0:
        return 6
    if word(s, k + 72) != 1 or word(s, k + 88) != 1 or word(s, k + 96) != 1:
        return 7
    if word(s, k + 104) != 1 or word(s, k + 112) != 0 or word(s, k + 120) != 1:
        return 7
    if word(s, k + 128) != 1 or word(s, k + 136) != 1 or word(s, k + 144) != 0:
        return 7
    if word(s, 2880) != 1 or word(s, 2920) != 1 or word(s, 2928) != 1 or word(s, 2936) != 1:
        return 12
    event_error = word(s, 2888)
    process_error = word(s, 2896)
    member_error = word(s, 2904)
    path_error = word(s, 2912)
    mode = 0
    if event_error == 0 and process_error == 0 and member_error == 0 and path_error == 0:
        mode = 1
    if event_error == 19 and process_error == 19 and member_error == 2 and path_error == 2:
        mode = 2
    if mode == 0:
        return 12
    if word(s, 16) == 1:
        if mode != 1:
            return 12
        if word(s, k + 64) != word(s, 552) or word(s, k + 80) != 1:
            return 7
        if equal(s, k + 192, 608, 32) == 0:
            return 6
        if word(s, k + 152) != 1:
            return 8
        return 0
    if word(s, k + 64) != 0 or word(s, k + 80) != 2:
        return 7
    if mode == 1:
        if equal(s, k + 192, 608, 32) == 0:
            return 6
        if word(s, k + 152) != 0:
            return 8
        return 0
    if word(s, k + 152) != 9223372036854775808:
        return 12
    if word(s, k + 192) != 1449310910991872227 or word(s, k + 200) != 2646268962349054874:
        return 6
    if word(s, k + 208) != 5517924826087534119 or word(s, k + 216) != 6176777564751238564:
        return 6
    return 0

def evidence(s:readbuf) -> u64:
    if equal(s, 1664, 1696, 32) == 0 or equal(s, 1664, 1728, 32) == 0:
        return 9
    if equal(s, 1792, 672, 32) == 0 or equal(s, 1824, 288, 32) == 0:
        return 9
    if equal(s, 1888, 1920, 32) == 0 or equal(s, 1920, 1952, 32) == 0:
        return 9
    i = 1664
    while i < 1984:
        if nonzero(s, i, 32) == 0:
            return 9
        i = i + 32
    return 0

def retention(s:readbuf, kind:u64) -> u64:
    if word(s, 16) == 1:
        if nonzero(s, 2048, 256) != 0:
            return 10
        return 0
    if word(s, 2048) != @RESULT_MAGIC@ or word(s, 2056) != 1 or word(s, 2064) != 0:
        return 10
    if word(s, 2072) != 1 or word(s, 2080) != kind or word(s, 2088) != 1:
        return 10
    if word(s, 2096) != 0 or word(s, 2104) != 0:
        return 10
    if equal(s, 2112, 256, 32) == 0 or equal(s, 2144, 1664, 32) == 0:
        return 10
    if equal(s, 2176, 1856, 32) == 0 or equal(s, 2208, 1888, 32) == 0:
        return 10
    if equal(s, 2240, 320, 32) == 0 or equal(s, 2272, 384, 32) == 0:
        return 10
    return 0

def answer(s:readbuf, o:mutbuf, status:u64, action:u64, kind:u64) -> u32:
    i = 0
    while i < 256:
        store(o, i, 0)
        i = i + 1
    put(o, 0, @RESULT_MAGIC@)
    put(o, 8, 1)
    put(o, 16, status)
    put(o, 24, action)
    put(o, 32, kind)
    put(o, 40, word(s, 16))
    if status == 0:
        copy(s, o, 256, 64, 32)
        copy(s, o, 1664, 96, 32)
        copy(s, o, 1856, 128, 32)
        copy(s, o, 1888, 160, 32)
        copy(s, o, 320, 192, 32)
        copy(s, o, 384, 224, 32)
    return 256

def equal(s:readbuf, a:u64, b:u64, size:u64) -> u64:
    i = 0
    while i < size:
        if byte(s, a + i) != byte(s, b + i):
            return 0
        i = i + 1
    return 1

def nonzero(s:readbuf, at:u64, size:u64) -> u64:
    i = 0
    value = 0
    while i < size:
        value = value | byte(s, at + i)
        i = i + 1
    if value == 0:
        return 0
    return 1

def word(s:readbuf, at:u64) -> u64:
    i = 0
    value = 0
    while i < 8:
        value = value | (byte(s, at + i) << (i * 8))
        i = i + 1
    return value

def put(o:mutbuf, at:u64, value:u64) -> u64:
    i = 0
    while i < 8:
        store(o, at + i, value >> (i * 8))
        i = i + 1
    return value

def copy(s:readbuf, o:mutbuf, source:u64, destination:u64, size:u64) -> u64:
    i = 0
    while i < size:
        store(o, destination + i, byte(s, source + i))
        i = i + 1
    return size
'''

def source_program():
    return SOURCE.replace("@REQUEST_MAGIC@", str(int.from_bytes(b"HHTFRQ01", "little"))).replace(
        "@RESULT_MAGIC@", str(int.from_bytes(b"HHTFRS01", "little")))

def generate(hepta):
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    nodes = ast.parse(source_program()).body
    names = {node.name: "f"+str(i) for i,node in enumerate(nodes)}
    signatures = {node.name: ([a.annotation.id for a in node.args.args],node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node,names,signatures,total)
        builder.statements(node.body)
        functions.append({"name":names[node.name],"params":[builder.param(v) for v in builder.params],
            "returns":[builder.returns],"effects":["read","write","trap"],"entry":"b0","blocks":builder.blocks})
    document = compact_authoring_cfg({"schema":"hepta.hia.program.v8",
        "module":"worker_terminal_failure_policy_v1","functions":functions})
    return render_assembly(document).encode()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    raw=generate(args.hepta.resolve(strict=True))
    args.output.write_bytes(raw)
    print(json.dumps({"path":str(args.output),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}))

if __name__=="__main__":
    main()
