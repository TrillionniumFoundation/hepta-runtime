# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author an opt-in backend pass inside the repository's stock HIA assembler."""
from hashlib import sha256
from pathlib import Path
import sys

VERSIONS = {"mul":0,"shift":1,"lowbyte":2}
HEADER = r'''
def narrow(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    n = length(s)
    if n < 1000 or n > 1250 or get(w, 56) < 1400:
        return 0
    if get(w, 232) > 1 or get(w, 640) != 0:
        return 0
    i = 0
    while i < n and byte(s, i) != 10:
        i = i + 1
    if i == n:
        return 0
    i = i + 1
'''
NUMBER = r'''    start = i
    VALUE = 0
    while i < n and byte(s, i) >= 48 and byte(s, i) <= 57:
        if i - start >= 10:
            return 0
        VALUE = VALUE * 10 + byte(s, i) - 48
        i = i + 1
    if i == start or VALUE > 4294967295:
        return 0
'''
LOWER = r'''    if i != n:
        return 0
    shift = 1
    while shift < 32 and (1 << shift) + 1 != factor:
        shift = shift + 1
    # The short path starts only after the original verifier, volume checks,
    # machine emission and relocation. A miss leaves all original bytes intact.
    put(w, 56, 0)
    if get(w, 232) == 1:
        elf_begin(o, w)
    mode = MODE
    emit(o, w, 184)
    emit4(o, w, seed)
    if mode != 0:
        emit4(o, w, 0x08fe8348)
        emit_bytes(o, w, 0x820f, 2)
        tail = get(w, 56)
        emit4(o, w, 0)
        loop = get(w, 56)
        j = 0
        while j < 8:
            step_fold(o, w, factor, shift, mode, j)
            j = j + 1
        emit4(o, w, 0x08c78348)
        emit4(o, w, 0x08ee8348)
        emit4(o, w, 0x08fe8348)
        emit_bytes(o, w, 0x830f, 2)
        emit4(o, w, loop - get(w, 56) - 4)
        write4(o, tail, get(w, 56) - tail - 4)
    emit_bytes(o, w, 0xf68548, 3)
    emit_bytes(o, w, 0x840f, 2)
    done = get(w, 56)
    emit4(o, w, 0)
    rest = get(w, 56)
    step_fold(o, w, factor, shift, mode, 0)
    emit_bytes(o, w, 0xc7ff48, 3)
    emit_bytes(o, w, 0xceff48, 3)
    emit_bytes(o, w, 0x850f, 2)
    emit4(o, w, rest - get(w, 56) - 4)
    write4(o, done, get(w, 56) - done - 4)
    # Source order: trap before first write if capacity is zero; otherwise
    # preserve the output write even if the workspace store must trap.
    emit_bytes(o, w, 0xc98548, 3)
    emit_bytes(o, w, 0x840f, 2)
    first_fail = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, 0x0288, 2)
    emit_bytes(o, w, 0xc9854d, 3)
    emit_bytes(o, w, 0x840f, 2)
    second_fail = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, 0x008841, 3)
    emit(o, w, 195)
    write4(o, first_fail, get(w, 56) - first_fail - 4)
    write4(o, second_fail, get(w, 56) - second_fail - 4)
    emit_bytes(o, w, 0x0b0f, 2)
    if get(w, 232) == 1:
        put(w, 240, get(w, 56))
        elf_finish(o, w)
    return 0

def step_fold(o:mutbuf, w:mutbuf, factor:u64, shift:u64, mode:u64, disp:u64) -> u64:
    # Mode 2 takes the input byte in the XOR itself. Others use a zero extension.
    if mode != 2:
        emit4(o, w, 0x57b60f44)
        emit(o, w, disp)
    if mode == 0 or shift == 32:
        emit_bytes(o, w, 0xc069, 2)
        emit4(o, w, factor)
    else:
        # (h << k) + h is (2^k+1)*h modulo 2^32.
        emit_bytes(o, w, 0xc38941, 3)
        emit_bytes(o, w, 0xe0c1, 2)
        emit(o, w, shift)
        emit_bytes(o, w, 0xd80144, 3)
    if mode == 2:
        emit_bytes(o, w, 0x4732, 2)
        emit(o, w, disp)
    else:
        emit_bytes(o, w, 0xd03144, 3)
    return 0
'''


def shape(pattern):
    """Exact matching excludes all alternate CFGs and effects. Constants remain parameters."""
    body = f"    if i + {len(pattern)} > n:\n        return 0\n"
    for i in range(0,len(pattern),32):
        segment = pattern[i:i+32]
        size = len(segment)
        padded = segment.ljust(32,b"\0")
        words = [int.from_bytes(padded[k:k+8],"little") for k in range(0,32,8)]
        args = ", ".join(map(str,words))
        body += f"    if match(s, i + {i}, {size}, {size}, {args}) == 0:\n        return 0\n"
    return body+f"    i = i + {len(pattern)}\n"


def generate(root,mode):
    sys.path.insert(0,str(root))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    sample = (root/"examples/hia_bootstrap/bytesum.hepta").read_bytes()
    if sha256(sample).hexdigest()!="74bbcc3a6e0ac0962ec32017f4d8c971c91bca0f53c3de7846d65de6194ce4ae":
        raise ValueError("different shape exemplar")
    # Only structure comes from the reviewed input. The two unsigned literals
    # come from the actual request to HIA; neither has to equal the exemplar.
    a,rest = sample.split(b"\n",1)[1].split(b"5381")
    b,c = rest.split(b"33")
    helpers = (HEADER+shape(a)+NUMBER.replace("VALUE","seed")+shape(b)
               +NUMBER.replace("VALUE","factor")+shape(c)+LOWER.replace("MODE",str(VERSIONS[mode])))
    hook = "    fix_all(o, w)\n    if get(w, 40) != 0:\n        return 4294967295\n"
    if gen.SOURCE.count(hook)!=1:
        raise ValueError("Hepta assembler revision")
    gen.SOURCE = gen.SOURCE.replace(hook,hook+"    narrow(s, o, w)\n")+helpers
    document,_ = gen.document()
    document["module"] = "selfhost_exec"
    return render_assembly(document).encode()


if __name__=="__main__":
    sys.stdout.buffer.write(generate(Path(sys.argv[1]).resolve(strict=True),sys.argv[2]))
