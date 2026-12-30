# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install a private, relocatable stdio bridge from fixed inputs. Local operator only."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
IMAGE = "157b4221e22b411d0df81b7f4ab3eddfadf8fad10c9379257bdabfd001b5493e"
TUTOR = "f6feb63c45dd73710841e3bff42a7e17e40c535c1607cd0af1e834a2ca6e1a62"
HELPER = "73342b8f9002ef8cc87c6023470bb5dd677207c2453e9e3d484009f05d085f81"
LIMITS = "f44e1ad2bca8dc41041061dc075e94f9d4421b20d329438b5b9df031eb6d0c26"
AGENT = "fac461c3c1c7ddb29be51e45eaf6147a9f94661962e4efae51fe9c100c2eddf8"
TRANSPORT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
PATCHES = {
    "server.py": ("fb340b9740e70dd454f0431f7b3fc4ec64597104ec595f11719b5c33a24b5ac1",
                  "6e952da595aa827badec2bbcad0e2c4d31417ab8f333e098c68172d5c8aa1dc6",
                  "3035a50b52bff9ca6677fb05d617f9678e85270e0935116c6bd9d74911358932"),
    "client.py": ("8a7c90317076e7f172c04908e02506cb70118875e528cd48e21e33f61ef2f965",
                  "0232397e9a508596cd20c4baacf33195daa1c597415e3f2961657ba041a4b58c",
                  "d9a95ce7a3a75b8804dd3d9946e7822ce877d64b83952ee94aff16d28426a93b"),
}


def pinned(path, expected):
    if not path.is_file() or path.is_symlink():
        raise SystemExit("expected regular file "+path.name)
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=expected:
        raise SystemExit("unexpected digest for "+path.name)
    return raw


def install(args):
    os.umask(0o077)
    out=args.out.absolute()
    if out.exists() or out.is_symlink():
        raise SystemExit("fresh output directory required")
    if not (sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site):
        raise SystemExit("run with python3 -IBS")
    with tempfile.TemporaryDirectory(dir=out.parent) as parent:
        stage=Path(parent)/"stage"
        stage.mkdir(mode=0o700)
        for name,src,expected in (
                ("hia-dispatch",args.assembler,IMAGE),
                ("agent.py",HERE/"agent.py",AGENT),
                ("limits.py",args.root/"experiments/hia_x64_allocator/limits.py",LIMITS),
                ("tutorial.py",HERE/"tutorial.py",HELPER),
                ("teach.sha256",HERE/"teach.sha256",TUTOR),
                ("tools/hia_agent_native_transport.py",args.root/"tools/hia_agent_native_transport.py",TRANSPORT)):
            target=stage/name
            target.parent.mkdir(exist_ok=True,mode=0o700)
            target.write_bytes(pinned(src,expected))
        (stage/"hia-dispatch").chmod(0o500)
        for line in (stage/"teach.sha256").read_text(encoding="ascii").splitlines():
            expected,name=line.split("  ")
            target=stage/name
            target.parent.mkdir(exist_ok=True,parents=True,mode=0o700)
            target.write_bytes(pinned(args.root/name,expected))
        for name,(base,change,result) in PATCHES.items():
            (stage/"base").write_bytes(pinned(args.bridge/name,base))
            subprocess.run(["/usr/bin/patch","--batch","--quiet","--fuzz=0","-o",name,"base"],
                           cwd=stage,input=pinned(HERE/(name+".patch"),change),
                           env={"PATH":"/usr/bin:/bin","TMPDIR":str(stage),"LC_ALL":"C"},
                           check=True,timeout=10)
            (stage/"base").unlink()
            pinned(stage/name,result)
        for file in stage.rglob("*.py"):
            compile(file.read_bytes(),file.name,"exec")
            file.chmod(0o400)
        (stage/"teach.sha256").chmod(0o400)
        subprocess.run([sys.executable,"-IBS",stage/"server.py"],input=b"",cwd=stage,
                       env={"PATH":"","LC_ALL":"C"},timeout=15,check=True)
        stage.rename(out)
    print(json.dumps({"mcpServers":{"hia-teach-local":{"command":sys.executable,
                       "args":["-IBS",str(out/"server.py")]}}},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("root","bridge","assembler","out"):
        p.add_argument("--"+name,type=Path,required=True)
    install(p.parse_args())
