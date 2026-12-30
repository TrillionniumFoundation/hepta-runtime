# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze new samples before measuring. The third series consists of actual Runtime bytes."""
import json
import random
import sys
import os
from pathlib import Path
from hashlib import sha256

SPLITS = {
    "train":(0x11b365,(909,3896,7011)),
    "K":(0x57f4ab,(1463,5553,9013)),
    "L":(0x91ed52,(1536,6144,10145)),
}
NAMES = ("process_list_page_render_v1","process_list_page_wire_v1","text_result_constructor",
         "public_process_list_rows_v1","host_processes_wire","public_read_wire",
         "public_multi_read_result","text_budget")
WAVE = int(os.environ.get("HIA_TUNE_WAVE","2"))
if WAVE==2:
    SPLITS = {
        "train":(0x7cbf10,(956,3701,7050)),
        "M":(0xa50d65,(1531,5111,8250)),
        "N":(0xfe1594,(2013,5001,10657)),
    }
    NAMES = ("host_health_command","text_editor_local_body","request_record_io_packer",
             "atomic_write_packer","host_processes_result","request_context",
             "workdir_render","extract_body_adapter")
elif WAVE!=1:
    raise ValueError("wave")
PROFILES = ("dense","sparse","source")
ALIGN = ((0,0),(1,3),(31,59),(63,5))
LAYOUT = ("normal","reverse")
ROUNDS = 17
MODES = ("rotating","full")
OLD = "0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a"
TEXT = "785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58"


def digest(data):
    return sha256(data).hexdigest()


def frames(root):
    texts = [(v,(root/"hia/native"/(v+".hepta")).read_bytes()) for v in NAMES]
    pos2 = 0
    for split,(seed,lengths) in SPLITS.items():
        rng = random.Random(seed)
        clean = bytes(i for i in range(32,127) if i not in (34,92))
        escapes = b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
        for shape in PROFILES:
            for n in lengths:
                for j,(name,raw) in enumerate(texts):
                    key = f"{split}_{shape}_{n}_{j}"
                    if shape=="source":
                        if n>len(raw):
                            raise ValueError(name)
                        pos = rng.randrange(len(raw)-n+1) if WAVE==1 else pos2
                        if pos+n>len(raw):
                            raise ValueError(name)
                        src = raw[pos:pos+n]
                        origin = dict(module=name,offset=pos,parent=digest(raw))
                    else:
                        src = bytearray(rng.choices(clean,k=n))
                        for p in rng.sample(range(n),n//(128 if shape=="sparse" else 4)):
                            src[p] = rng.choice(escapes)
                        src,origin = bytes(src),None
                    count = sum(x<32 or x in (34,92) for x in src)
                    yield key,src,dict(origin=origin,n=n,escapes=count,sha256=digest(src))
                if WAVE==2 and shape=="source":
                    pos2 += n+37


def snapshot(root):
    rows = {k:meta for k,raw,meta in frames(root)}
    return dict(alignments=list(map(list,ALIGN)),modes=list(MODES),layouts=list(LAYOUT),rounds=ROUNDS,
                gate="strictly above 1.04 and 13 wins out of 17 in every alignment and layout",
                select="minimize training geometric mean separately per profile and mode",samples=rows)


if __name__=="__main__":
    packet = (json.dumps(snapshot(Path(sys.argv[1])),sort_keys=True,indent=2)+"\n").encode()
    path = Path(sys.argv[2])
    if not path.exists():
        path.write_bytes(packet)
    if path.read_bytes()!=packet:
        raise ValueError("workload drift")
    print(digest(packet))
