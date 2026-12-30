# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the reviewed raw source recognizer of hia_effect_wide."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
ew,he,rt = (Path(p).resolve(strict=True) for p in sys.argv[1:4])
kind = sys.argv[4]
sys.path.insert(0,str(ew))
import author
with TemporaryDirectory() as directory:
    plan = (here/"plan.hia.in").read_text()
    if kind=="duet":
        marker = "    bind(w, 30)"
        author.require(plan.count(marker)==1,"duet placement")
        plan = plan.replace(marker,(here/"duet.hia.in").read_text()+marker)
    if kind=="short":
        # Move three invariant broadcasts before count's first chunk.
        count = plan.index("    bind(w, 1)")
        old = plan.index("    broadcast(o, w, 4, 250)")
        rest = plan.index("    emit_bytes(o, w, 0xdc45e4e1c4")
        plan = plan[:count]+"""    emit_bytes(o, w, 0xd23145, 3)
    broadcast(o, w, 4, 250)
    broadcast(o, w, 5, 8)
    broadcast(o, w, 6, 10)
"""+plan[count:old]+"""    emit_bytes(o, w, 0xf8db485df162, 6)
    emit_bytes(o, w, 0xdd744845f162, 6)
    emit_bytes(o, w, 0xe674487df162, 6)
"""+plan[rest:]
        marker = "    emit4(o, w, 0x80048d45)"
        plan = plan.replace(marker,"    emit_bytes(o, w, 0xc20941, 3)\n"+marker)
        marker = "    bind(w, 13)\n"
        plan = plan.replace("jump(o, w, 0, 13)","jump(o, w, 0, 44)")
        plan = plan.replace(marker,marker+(here/"short.hia.in").read_text())
        marker = "    bind(w, 22)\n"
        plan = plan.replace(marker,"    bind(w, 45)\n"+4*(
            "    emit8(o, w, 0)\n    emit8(o, w, 0x7266006e7462)\n")+marker)
    author.HERE = Path(directory)
    (author.HERE/"plan.hia.in").write_text(plan)
    config = {"duet":"move","gather":"move","lane":"wide","short":"wide"}
    sys.stdout.buffer.write(author.generate(he,rt,config[kind]))
