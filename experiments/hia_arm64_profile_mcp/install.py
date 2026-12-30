# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add seven shift and logic operations to a verified register kit in a fresh directory. No changes to the input."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_arm64_standalone"
PARENT = "446a6dfc2a36f38ec5e434b971a1b4cf275ca0ff63a77bf92d2b56c6cc5053c6"


def digest(data):
    return sha256(data).hexdigest()


def pin(path,key):
    data = path.read_bytes()
    if path.is_symlink() or digest(data)!=key:
        raise ValueError(path)
    return data


def change(text,before,after):
    if text.count(before)!=1:
        raise ValueError(before)
    return text.replace(before,after)


def install(root,parent,out):
    ledger = pin(parent/"SHA256SUMS",PARENT)
    data = {}
    for line in ledger.decode().splitlines():
        stamp,name = line.split()
        data[name] = pin(parent/name,stamp)
    del data["server.py"],data["client.py"]
    sys.path.insert(0,str(HERE))
    import evidence
    ctx,_ = evidence.pack()
    data["contexts.json"] = (json.dumps(ctx,sort_keys=True,separators=(",",":"))+"\n").encode()
    data["primary.jsonl"] = (evidence.NEW/"paired.jsonl").read_bytes()
    data["fresh.jsonl"] = (HERE/"paired.jsonl").read_bytes()
    if [digest(data[k]) for k in ("primary.jsonl","fresh.jsonl")]!=ctx["records"]:
        raise ValueError("timing receipts")
    data["policy.py"] = pin(HERE/"policy.py","e90712ed670686f2d5f14c232b0dfa518fcfce55fde8da9785214a90dc48482e")
    data["choices.py"] = (HERE/"choices.py").read_bytes()
    stamps = {k:digest(data[k]) for k in sorted(data)}
    server = pin(BASE/"server.py","c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    server = change(server,"import backend as b","import choices as b")
    server = change(server,"hia-arm64-standalone","hia-arm64-profile")
    server = change(server,"        if name == b.COMPARE:",
                    "        if name == b.LEAF:\n            item = self.host.propose(args)\n"
                    "        elif name == b.COMPARE:")
    server = change(server,"        if name == b.LEAF:",
                    "        if name == b.PROFILE:\n            item = self.host.choose(args)\n"
                    "        elif name == b.LEAF:")
    data["server.py"] = change(server,"EXPECTED = {}","EXPECTED = "+repr(stamps)).encode()
    client = pin(BASE/"client.py","9a13d7e0f50732e4ed93e5f4528f268a02db22ae365f3d7d97f003a5e4eb6edb").decode()
    client = change(client,'NAMES = {','NAMES = {"profile":"hia_arm64_profile_choice","leaf":"hia_arm64_compare_leaf",')
    client = change(client,"build | bind | compare","build | bind | compare | leaf | profile")
    data["client.py"] = change(client,"SERVER_PIN",digest(data["server.py"])).encode()
    data["SHA256SUMS"] = "".join(f"{digest(d)}  {p}\n" for p,d in sorted(data.items())).encode()
    out.mkdir(mode=0o700)
    for name,raw in data.items():
        dest = out/name
        with dest.open("xb") as f:
            f.write(raw)
        dest.chmod(0o500 if name.startswith("hia-") else 0o400)
    print(digest(data["SHA256SUMS"]))


if __name__=="__main__":
    os.umask(0o077)
    h,out = Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).absolute()
    if len(sys.argv)==4:
        install(h,Path(sys.argv[3]).resolve(strict=True),out)
    elif len(sys.argv)==3:
        with TemporaryDirectory(dir=out.parent) as path:
            parent = Path(path)/"standalone"
            pin(HERE.parent/"hia_arm64_shift_mcp/install.py","34084805965baf5003ca0565754ac60dd698dc9b5bd9e954f29f1861ad86dbeb")
            p = subprocess.check_output([sys.executable,"-ISB",HERE.parent/"hia_arm64_shift_mcp/install.py",h,parent],timeout=420)
            if p.decode().strip()!=PARENT:
                raise ValueError("parent")
            install(h,parent,out)
    else:
        raise SystemExit("install.py HEPTA OUTPUT [SHIFT_KIT]")
