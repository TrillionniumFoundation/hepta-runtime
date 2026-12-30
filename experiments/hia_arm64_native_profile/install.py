# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a pinned HIA timing checker from HIA source and a verified eight-tool profile kit."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_arm64_standalone"
PARENT = "945f5b70b326225e0dfd53de025537fe345c2f0a35db8b47133e92330d8db775"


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
    src = pin(root/"experiments/hia_arm64_trial_gate/gate.hepta.inc",
              "2c298494ecfad0d8198cc567777c29535f7915c3b8709a203739ae71fba766e9")
    image = subprocess.run(["/usr/bin/qemu-aarch64",parent/"hia-target"],
                           input=b"cli\n"+src,capture_output=True,timeout=30,check=True)
    if image.stderr or digest(image.stdout)!="9a644fbe4fb831740720695e2c134e2e64946b7a45b94d213b9d4b7fc5d79005":
        raise ValueError("checker")
    data["hia-trial"] = image.stdout
    data["native.py"] = (HERE/"native.py").read_bytes()
    stamps = {k:digest(data[k]) for k in sorted(data)}
    server = pin(BASE/"server.py","c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    server = change(server,"import backend as b","import native as b")
    server = change(server,"hia-arm64-standalone","hia-arm64-native-profile")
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
            pin(HERE.parent/"hia_arm64_profile_mcp/install.py","d9c38047f6670323f398a09640a29bba90b4573d4be2fc7693d04102d42d6cb4")
            p = subprocess.check_output([sys.executable,"-ISB",HERE.parent/"hia_arm64_profile_mcp/install.py",h,parent],timeout=540)
            if p.decode().strip()!=PARENT:
                raise ValueError("parent")
            install(h,parent,out)
    else:
        raise SystemExit("install.py HEPTA OUTPUT [PROFILE_KIT]")
