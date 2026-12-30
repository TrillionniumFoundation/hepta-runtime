# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend an exact previous MCP kit without changing the installed copy."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

BASE = "7ffd0f60c626544b001691f0fa0386248ac94fc68c10afb322540b53ab15c76f"
PRIOR = "546204ab1e9fbf7b5de595aa82f6ba0e28785c60a0dca564bafe13d729bb0e02"
IMAGE = "b10549c9e963ed4b03b514d6da76cb6024a6b234018d34fa391d7f58ccb4d910"
LEDGER = "ded3dab02a31689924cc2c9dac07c697f7faf59093cdc461469a680cbb73eae9"


def digest(raw):
    return sha256(raw).hexdigest()


def pin(path, expected):
    data = path.read_bytes()
    if path.is_symlink() or digest(data) != expected:
        raise ValueError(path)
    return data


def once(code, old, new):
    if code.count(old) != 1:
        raise ValueError(old)
    return code.replace(old,new)


def prepare(kit, binary, ledger, out):
    listing = pin(kit/"SHA256SUMS",BASE).decode()
    data = {}
    for line in listing.splitlines():
        stamp,name = line.split()
        data[name] = pin(kit/name,stamp)
    data["hia-as"] = pin(binary,IMAGE)
    data["guidance.py"] = Path(__file__).with_name("guidance.py").read_bytes()
    entries = list(map(json.loads,pin(ledger,LEDGER).splitlines()))
    index = {}
    for row in entries:
        if "object" in row:
            entry = [row["object"],row["check"]]
            if index.setdefault(row["source"],entry) != entry:
                raise ValueError("inconsistent duplicate")
    data["evidence.json"] = (json.dumps(index,sort_keys=True,separators=(",",":"))+"\n").encode()
    original = data["server.py"]
    old = data["typed.py"]
    src = once(old.decode(), PRIOR, IMAGE)
    src = once(src, "Preserve the ABI.", "Ask hia_cross_describe for ABI, FP64 research and allocation limits.")
    src = once(src, "    return obj, data",
               "    import guidance\n    data['contract'] = guidance.contract(raw,digest(obj),public)\n    return obj, data")
    data["typed.py"] = src.encode()
    server = once(original.decode(), digest(old), digest(data["typed.py"]))
    server = once(server, "EXTENSION = {", "EXTENSION = {'guidance.py': " + repr(digest(data["guidance.py"])) + ", 'evidence.json': " + repr(digest(data["evidence.json"])) + ", ")
    server = once(server, '"hia-agent-proof","version":"1.2.0"', '"hia-agent-proof","version":"1.3.0"')
    server = once(server, 'host="Linux x86-64 + QEMU AArch64")', '''host="Linux x86-64 + QEMU AArch64")
                import guidance
                value["arm64"]["contracts"] = guidance.describe()''')
    data["server.py"] = server.encode()
    data["client.py"] = once(data["client.py"].decode(),digest(original),digest(data["server.py"])).encode()
    out.mkdir(mode=0o700)
    (out/"tools").mkdir(mode=0o700)
    files = "".join(f"{digest(b)}  {n}\n" for n,b in sorted(data.items()))
    data["SHA256SUMS"] = files.encode()
    for name,raw in data.items():
        dest = out/name
        with dest.open("xb") as f:
            f.write(raw)
        dest.chmod(0o400 if "." in name or name == "SHA256SUMS" else 0o500)
    print(digest(data["SHA256SUMS"]))


if __name__ == "__main__":
    os.umask(0o077)
    prepare(*(Path(p).absolute() for p in sys.argv[1:]))
