# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install the expanded five-target tool alongside the existing Linux entry tool."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

BASE = "051ce8ca87bac794cb06f869aa6036bb7fa8c8884306ca403b6c24cae85948f3"
IMAGE = "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"
REFERENCE = "af9922f5edd48a6bab1f73a0a390e6fa376b0183c5963633a68a01dc44ee5d1e"
OLD = "40dd4391884e37d09d44bce0b0c804d95b06c3ec7e81fa0e4fd154a99da6becf"
REGISTRY = {"hepta":"e002d4b9803731a735f962b4e4e77e247708eddf9c9c24bb056de64c0319c85e",
            "runtime":"9f6032ea5a4a2f01d22feaae050e218c36cb0d1418fcf1add5b9e622300daa1a"}


def digest(b):
    return sha256(b).hexdigest()


def pin(path,stamp):
    data = path.read_bytes()
    if path.is_symlink() or digest(data) != stamp:
        raise ValueError(path)
    return data


def once(raw,old,new):
    if raw.count(old) != 1:
        raise ValueError(old)
    return raw.replace(old,new)


def prepare(kit,src,products,platform_tool,out):
    listing = pin(kit/"SHA256SUMS",BASE).decode().splitlines()
    data = {name:pin(kit/name,key) for key,name in (line.split() for line in listing)}
    for name in ("hia-as","hia-bind"):
        pin(products/name,digest(data[name]))
    pin(products/"hia-target",REFERENCE)
    data["hia-target"] = pin(platform_tool,IMAGE)
    # The source digest is the only lookup key. Shared sources must agree on all objects.
    index = {}
    for group,stamp in REGISTRY.items():
        rows = pin(src/(group+".jsonl"),stamp)
        for row in map(json.loads,rows.splitlines()):
            ref = index.setdefault(row["source"],[row["objects"],{}])
            if ref[0] != row["objects"] or len(ref[0]) != 5:
                raise ValueError("object conflict")
            ref[1][group] = stamp
    if len(index) != 1145:
        raise ValueError("union")
    for group,name in (("hepta","targets.json"),("runtime","evidence.json")):
        old = json.loads(data[name])
        for source,(obj,groups) in index.items():
            if group in groups and old[source][0] != obj[0]:
                raise ValueError("Linux identity")
    data["platforms.json"] = (json.dumps(index,sort_keys=True,separators=(",",":"))+"\n").encode()
    prev = data["five.py"]
    newer = once(prev.decode(),OLD,IMAGE)
    newer = once(newer,'LEDGER = "06e6243f04d90c57a214a480450266ca708f79fd634cb483d79b5baf206d5130"',
                 "REGISTRY = "+repr(REGISTRY))
    newer = once(newer,"image=IMAGE, ledger=LEDGER","image=IMAGE, ledgers=REGISTRY")
    newer = once(newer,'ROOT/"targets.json"','ROOT/"platforms.json"')
    newer = once(newer,"row[index] == digest(obj)","row[0][index] == digest(obj)")
    newer = once(newer,"ledger=LEDGER if row else None","ledgers=row[1] if row else {}")
    newer = once(newer,'limits="Restricted assembly and JSON profiles. The separate Linux tool handles wider "\n'
                 '                       "interfaces, ownership and research FP64. A unit with no exports stays private.",',
                 '''limits="Fixed assembly and JSON profiles, up to 128 u32 arguments in the wide profile. "
                       "Two incomplete sources need assembly with their helpers first. Check exports, "
                       "stack, allocation and platform ABI separately. No automatic aliasing.",''')
    data["five.py"] = newer.encode()
    original = data["server.py"]
    code = once(original.decode(),digest(prev),digest(data["five.py"]))
    code = once(code,"EXTENSION = {","EXTENSION = {'platforms.json': '"+digest(data["platforms.json"])+"', ")
    code = once(code,'"hia-agent-proof","version":"1.5.0"','"hia-agent-proof","version":"1.6.0"')
    data["server.py"] = code.encode()
    data["client.py"] = once(data["client.py"].decode(),digest(original),digest(data["server.py"])).encode()
    out.mkdir(mode=0o700)
    (out/"tools").mkdir(mode=0o700)
    data["SHA256SUMS"] = "".join(f"{digest(b)}  {n}\n" for n,b in sorted(data.items())).encode()
    for name,value in data.items():
        path = out/name
        with path.open("xb") as f:
            f.write(value)
        path.chmod(0o400 if "." in name or name == "SHA256SUMS" else 0o500)
    print(digest(data["SHA256SUMS"]))


if __name__ == "__main__":
    os.umask(0o077)
    prepare(*(Path(p).absolute() for p in sys.argv[1:]))
