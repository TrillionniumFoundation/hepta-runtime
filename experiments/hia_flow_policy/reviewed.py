# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recreate only the two pinned, reviewed saturation objects and check their linked .text."""
import json
import struct
import subprocess
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
EXPECTED = ["3d138acfd2ac2d4e895ca7cb2c96ae7e3f1efa9020a42b266d8cfd68ba0293e3",
            "f6efda4ef198cb9ef3edc79f13a59de38faa0afbbe4b3dc29ffefef68eeea672"]


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify():
    binary = Path("profile").read_bytes()
    off = struct.unpack_from("<Q",binary,32)[0]
    num = struct.unpack_from("<H",binary,56)[0]
    segments = [struct.unpack_from("<IIQQQQQQ",binary,off+i*56) for i in range(num)]
    symbols = subprocess.check_output(["nm","-S","--defined-only","profile"],text=True)
    for i, symbol in enumerate(("flow_saturate","hia_select")):
        obj = Path(str(i)+".o").read_bytes()
        require(sha256(obj).hexdigest()==EXPECTED[i], "object")
        table = struct.unpack_from("<Q",obj,40)[0]
        size = struct.unpack_from("<Q",obj,table+64+32)[0]
        target = obj[64:64+size]
        line, = [row.split() for row in symbols.splitlines() if row.endswith(" T "+symbol)]
        start = int(line[0],16) - (len(target)-int(line[1],16))
        segment, = [s for s in segments if s[0]==1 and s[1]==5 and s[3]<=start and
                    start+size<=s[3]+s[5]]
        pos = start-segment[3]+segment[2]
        require(binary[pos:pos+size]==target,(symbol,"text changed"))
        print(symbol,"linked bytes",len(target),sha256(target).hexdigest())


def main():
    sys.path.insert(0, str(HERE))
    from choose import paths, plan
    home,args = paths()
    from session import Editor
    from run import Guide, Client
    from policy import Proofs
    from flow_core import Flow
    data = (HERE/"job.json").read_bytes()
    require(sha256(data).hexdigest()=="3cba97f1fe25765cc12501be64b203b510c264b6706fe1374b78d35dbd145a55","job")
    job = json.loads(data)
    with Client(home) as client:
        editor = Editor(Guide(client.rpc))
        result = plan(editor,job,Proofs(False))
        require(result["selected"]["name"]=="flatten", "unexpected ranking")
        for i,src in enumerate([job["source"],result["selected_source"]]):
            obj,_ = editor.pair(src,Flow(src).verified)
            require(sha256(obj).hexdigest()==EXPECTED[i],"reviewed object only")
            with Path(str(i)+".o").open("xb") as f:
                f.write(obj)
        print("MCP requests",client.count)


if __name__=="__main__":
    if sys.argv[1:]==["--verify"]:
        verify()
    else:
        main()
