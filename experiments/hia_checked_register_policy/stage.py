# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stage the checked variant of the existing local policy in a new private directory."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ORIGINAL = {
    "client.py": "24fad4d972a596834313169aade67fc996e2bea77f2441c706f0547319e81d32",
    "job.json": "b44891c7f9b935277a47997aeabb2e56c33e5f77d900983b243c34aee4604c17",
    "mcp.json": "2fa35848a93ee760932154a4982626880fbb0cec57cb50f0e4f5e764d15f3c59",
    "observed.json": "a21963487e7c5e09965c33fff3959608c87fca4ce29e2cfc49c72eeafe71fbe0",
    "plan.py": "fc5780446215820caba1e981945b80ac8b73eead9815641764d915df17bfcc87",
    "replay.py": "97783283f068f36a3ee7fd72e8e539beecb1ebd2b20a13276cbc60f713b8f4a5",
    "schedules.py": "1a938195e872c459bebe23e3252fec2af31b7f6b6946d8fac5205d1b61e2abbf",
    "server.py": "c3e739e62890e6d2fd86edaaaa57a0c6b17036e78c7b3804a905cb453e848e87"
}
CHANGES = {
    "plan.patch":"8fc7afe39711f9b5b0cbccc808917373f17d920ed1ba8c75345401f2dbfec42f",
    "server.patch":"bf0340ee267d6b4bd90a429e0463c8d188efaab8119da7c43b3efb28dc55c1e1"}
STAGED = {
    "plan.py":"77c086795aeec66d15ba5e7e1a9e93fe8792c8b48f2059a4950d0bbb1b15af07",
    "server.py":"8b24f6fa16ab8ed998dd968c151ad97b082651ec9e48c4ee1310c10d13747288",
    "native_gate.py":"c7fefb5b9c15f688d68dd74da43197aacb32540a10212d4ab93c422e22baac9b",
    "hia-reg-check":"5da8f3ba469cc3e9d0cb2d29795a207b1e561a92cf830b2a98cc73e6fa92c955"}


def need(test,detail):
    if not test:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def read(path,pin):
    need(path.is_file() and not path.is_symlink(),path.name)
    raw = path.read_bytes()
    need(digest(raw)==pin,"different "+path.name)
    return raw


def checked(directory):
    for name,pin in (ORIGINAL | STAGED).items():
        read(directory/name,pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("policy","checker","out"):
        parser.add_argument("--"+flag,type=Path,required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use python3 -IB")
    payloads = {name:read(args.policy/name,pin) for name,pin in ORIGINAL.items()}
    deltas = {name:read(HERE/name,pin) for name,pin in CHANGES.items()}
    payloads["native_gate.py"] = read(HERE/"native_gate.py",STAGED["native_gate.py"])
    native = read(args.checker,STAGED["hia-reg-check"])
    os.umask(0o077)
    work = args.out.resolve()
    need(not any(path.resolve() in work.parents for path in (args.policy,HERE)),"separate output")
    work.mkdir(mode=0o700)
    for name,data in payloads.items():
        (work/name).write_bytes(data)
    for file,patch in deltas.items():
        name = Path(file).stem+".py"
        subprocess.run(["/usr/bin/patch","--batch","--fuzz=0","--quiet",name],
                       input=patch,cwd=work,check=True,timeout=15,env={"LC_ALL":"C","PATH":"/usr/bin:/bin",
                                                                    "TMPDIR":str(work)})
        read(work/name,STAGED[name])
    executable = work/"hia-reg-check"
    executable.write_bytes(native)
    checked(work)
    for name in payloads:
        (work/name).chmod(0o400)
    executable.chmod(0o500)
    print(json.dumps(STAGED,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
