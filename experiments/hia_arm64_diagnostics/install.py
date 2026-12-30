# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend a pinned eight-tool kit with HIAREG02 diagnosis and instruction readback."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_arm64_standalone"
PARENT = "a4782e421d672567a6a2b9be53eb2e1cfdf0ca9eb85858ecaf7404fe2ad44b0d"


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
    src = pin(root/"experiments/hia_arm64_reg_diagnostics/diagnose.hepta.inc",
              "dcd4a849029f4a3509236616ada82078b09f4e152d8e24d4348062f7c9e0e9fd")
    image = subprocess.run(["/usr/bin/qemu-aarch64",parent/"hia-target"],
                           input=b"cli\n"+src,capture_output=True,timeout=30,check=True)
    if image.stderr or digest(image.stdout)!="d9910c9651e9fa8dd3950f1a81790197b3e5cebf15e3b3aeaa622209482bbc43":
        raise ValueError("checker")
    data["hia-explain"] = image.stdout
    data["explain.py"] = (HERE/"explain.py").read_bytes()
    stamps = {k:digest(data[k]) for k in sorted(data)}
    server = pin(BASE/"server.py","c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    server = change(server,"import backend as b","import explain as b")
    server = change(server,"hia-arm64-standalone","hia-arm64-explain")
    server = change(server,"        if name == b.COMPARE:",
                    "        if name == b.LEAF:\n            item = self.host.propose(args)\n"
                    "        elif name == b.COMPARE:")
    server = change(server,"        if name == b.LEAF:",
                    "        if name == b.PROFILE:\n            item = self.host.choose(args)\n"
                    "        elif name == b.LEAF:")
    server = change(server,"build = name not in (b.DESCRIBE,b.READ)","build = name not in (b.DESCRIBE,b.READ,b.EXPLAIN)")
    server = change(server,"        if name == b.PROFILE:",
                    "        if name == b.EXPLAIN:\n            return self.host.explain(args)\n"
                    "        if name == b.PROFILE:")
    data["server.py"] = change(server,"EXPECTED = {}","EXPECTED = "+repr(stamps)).encode()
    client = pin(BASE/"client.py","9a13d7e0f50732e4ed93e5f4528f268a02db22ae365f3d7d97f003a5e4eb6edb").decode()
    client = change(client,'NAMES = {','NAMES = {"explain":"hia_arm64_explain_plan","profile":"hia_arm64_profile_choice","leaf":"hia_arm64_compare_leaf",')
    client = change(client,"build | bind | compare","build | bind | compare | leaf | profile | explain")
    client = change(client,'name!="describe" and sys.argv[2]','name not in ("describe","explain") and sys.argv[2]')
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
            pin(HERE.parent/"hia_arm64_native_profile/install.py","4b79017b82f219356b887bf3880ae811386c21bfa903e1fcd40227b0d7c565a3")
            p = subprocess.check_output([sys.executable,"-ISB",HERE.parent/"hia_arm64_native_profile/install.py",h,parent],timeout=540)
            if p.decode().strip()!=PARENT:
                raise ValueError("parent")
            install(h,parent,out)
    else:
        raise SystemExit("install.py HEPTA OUTPUT [NATIVE_PROFILE_KIT]")
