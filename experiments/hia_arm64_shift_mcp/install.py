# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add seven shift and logic operations to a verified register kit in a fresh directory. No changes to the input."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_arm64_standalone"
PARENT = "5177ef64d62457a0678af8dbe4c93b65c80a7cdac32d69f3498666184317a780"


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
    exp = root/"experiments/hia_arm64_leaf_shift"
    pin(exp/"extend.py","96f471102532692a61fea2d92cd37fc6ed2ce843bc1a8677118bbc50cb69ec5d")
    sys.path.insert(0,str(exp))
    import extend
    texts = extend.extended(root/"experiments/hia_arm64_leaf")
    for name,expected in (("leaf.py","5fd7faad554355d19873288c98b9fa0f0f2d26c210eadb51c2e8c41df5a7db2f"),
                          ("values.py","2d73913a0f41efd1b3776175406d90795a78b93b00d9783a8a5ac18a3b6e42b9")):
        data[name] = texts[name].encode()
        if digest(data[name])!=expected:
            raise ValueError(name)
    source = pin(exp/"shift.hepta.inc",extend.SOURCE)
    image = subprocess.check_output(["/usr/bin/qemu-aarch64",parent/"hia-target"],
                                    input=b"cli\n"+source,timeout=30)
    if digest(image)!=extend.IMAGE:
        raise ValueError("leaf assembler")
    data["hia-leaf"] = image
    ops = '"bic|orn|eon d x y","lslv|lsrv|asrv|rorv d x y (low five bits of y)",'
    data["plugin.py"] = change(data["plugin.py"].decode(),'operations=[','operations=['+ops).encode()
    stamps = {k:digest(data[k]) for k in sorted(data)}
    server = pin(BASE/"server.py","c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    server = change(server,"import backend as b","import plugin as b")
    server = change(server,"hia-arm64-standalone","hia-arm64-shift-leaf")
    server = change(server,"        if name == b.COMPARE:",
                    "        if name == b.LEAF:\n            item = self.host.propose(args)\n"
                    "        elif name == b.COMPARE:")
    data["server.py"] = change(server,"EXPECTED = {}","EXPECTED = "+repr(stamps)).encode()
    client = pin(BASE/"client.py","9a13d7e0f50732e4ed93e5f4528f268a02db22ae365f3d7d97f003a5e4eb6edb").decode()
    client = change(client,'NAMES = {','NAMES = {"leaf":"hia_arm64_compare_leaf",')
    client = change(client,"build | bind | compare","build | bind | compare | leaf")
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
            pin(HERE.parent/"hia_arm64_leaf_mcp/install.py","27557edf7480bc5d6f620d388bc5396d469d338d2f3b3a0d7b00a95d4fe70d7e")
            p = subprocess.check_output([sys.executable,"-ISB",HERE.parent/"hia_arm64_leaf_mcp/install.py",h,parent],timeout=300)
            if p.decode().strip()!=PARENT:
                raise ValueError("parent")
            install(h,parent,out)
    else:
        raise SystemExit("install.py HEPTA OUTPUT [REGISTER_KIT]")
