# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend a verified standalone kit in a fresh directory. No changes to the input."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_arm64_standalone"
PARENT = "3d7ef38ef0f94d63d27a6dc79c4d4986a7add75c16e3c5c9e35af38181d1ed17"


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
    exp = root/"experiments/hia_arm64_leaf"
    data["leaf.py"] = pin(exp/"leaf.py","af56c2e7033683fa903a114ef26c226e5ed523323fb358f7c6aaaf943fdbf7ca")
    data["values.py"] = pin(exp/"values.py","d82502138c9c5e2eee319b4d2c5a699318c75b955390663806a41d44848a0541")
    source = pin(exp/"leaf.hepta.inc","8335876c722482106cc1ae7b41e8350c871e3ad478c0fd684422146d3b60db8d")
    image = subprocess.check_output(["/usr/bin/qemu-aarch64",parent/"hia-target"],
                                    input=b"cli\n"+source,timeout=30)
    if digest(image)!="aba57e2b0f6991e563999158cb726a168882142b699ba2b6f9177a3552db4ed0":
        raise ValueError("leaf assembler")
    data["hia-leaf"] = image
    for name in ("leaf_worker.py","plugin.py"):
        data[name] = (HERE/name).read_bytes()
    stamps = {k:digest(data[k]) for k in sorted(data)}
    server = pin(BASE/"server.py","c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    server = change(server,"import backend as b","import plugin as b")
    server = change(server,"hia-arm64-standalone","hia-arm64-register-leaf")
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
            pin(BASE/"install.py","238e21961792277aa4447f93a485db9b32fa3e6f1ad7a5d6446c1335e12ff2cf")
            p = subprocess.check_output([sys.executable,"-ISB",BASE/"install.py",h,parent],timeout=180)
            if p.decode().strip()!=PARENT:
                raise ValueError("parent")
            install(h,parent,out)
    else:
        raise SystemExit("install.py HEPTA OUTPUT [STANDALONE_KIT]")
