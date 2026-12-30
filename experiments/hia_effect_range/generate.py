# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author two generic x86-64 HIA backend variants. No source names or workload fingerprints."""
from pathlib import Path
import sys

# At this point HIA has proved distinct active loans, checked both ranges and
# skipped zero length. The move-within, fill, ownership and trap paths stay intact.
# CLD; CMP RCX,64; JB short; REP MOVSB; JMP done; short: exact-width fragments.
SHORT = r'''
def fragmented_copy(o:mutbuf, w:mutbuf) -> u64:
    emit_bytes(o, w, 0x40f98348fc, 5)
    emit_bytes(o, w, 0x0772, 2)
    emit_bytes(o, w, 0xa4f3, 2)
    emit(o, w, 233)
    exit_disp = get(w, 56)
    emit4(o, w, 0)
    # Width 32: two non-overlapping unaligned SSE2 moves, then advance.
    emit_bytes(o, w, 0x1a7420c1f6, 5)
    emit4(o, w, 0x066f0ff3)
    emit4(o, w, 0x077f0ff3)
    emit_bytes(o, w, 0x10466f0ff3, 5)
    emit_bytes(o, w, 0x10477f0ff3, 5)
    emit4(o, w, 0x20c68348)
    emit4(o, w, 0x20c78348)
    # Width 16. No over-read at a buffer boundary.
    emit_bytes(o, w, 0x107410c1f6, 5)
    emit4(o, w, 0x066f0ff3)
    emit4(o, w, 0x077f0ff3)
    emit4(o, w, 0x10c68348)
    emit4(o, w, 0x10c78348)
    # Remaining bits select non-repeating MOVSQ, MOVSD, MOVSW and MOVSB.
    emit_bytes(o, w, 0xa548027408c1f6, 7)
    emit_bytes(o, w, 0xa5017404c1f6, 6)
    emit_bytes(o, w, 0xa566027402c1f6, 7)
    emit_bytes(o, w, 0xa4017401c1f6, 6)
    if get(w, 48) == 2:
        write4(o, exit_disp, get(w, 56) - exit_disp - 4)
    return 0
'''


def once(text,needle,new):
    if text.count(needle)!=1:
        raise ValueError("unexpected backend revision: "+needle)
    return text.replace(needle,new)


def generate(root,mode):
    sys.path.insert(0,str(root))
    from tools import generate_hia_selfhost as g
    from hepta.hia_agent_assembly import render_assembly
    # Use [rax+rcx] only after the same validation, narrowing and bounds branches.
    word = once(g.WORD_MEMORY_SOURCE,"    emit_bytes(o, w, 0xc80148, 3)\n","")
    for old,new in (("0x008b48, 3","0x08048b48, 4"),("0x108948, 3","0x08148948, 4"),
                    ("0x00b60f, 3","0x0804b60f, 4"),("0x1088, 2","0x081488, 3")):
        word = once(word,old,new)
    g.SOURCE = once(g.SOURCE,g.WORD_MEMORY_SOURCE,word)
    if mode=="hybrid":
        g.SOURCE = once(g.SOURCE,"            emit_bytes(o, w, 10810364, 3)",
                       "            fragmented_copy(o, w)")+SHORT
    elif mode!="indexed":
        raise ValueError("choose indexed or hybrid")
    doc,_ = g.document()
    doc["module"] = "selfhost_exec"
    return render_assembly(doc).encode()


if __name__=="__main__":
    sys.stdout.buffer.write(generate(Path(sys.argv[1]).resolve(strict=True),sys.argv[2]))
