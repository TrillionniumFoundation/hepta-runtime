# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend an exact previous MCP kit without changing the installed copy."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

BASE = "39dbd2089844f9c27dd697ffe5ab1143e0a616af67d902e2817c70878bed4e9c"
IMAGE = "40dd4391884e37d09d44bce0b0c804d95b06c3ec7e81fa0e4fd154a99da6becf"
LEDGER = "06e6243f04d90c57a214a480450266ca708f79fd634cb483d79b5baf206d5130"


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
    data["hia-target"] = pin(binary,IMAGE)
    data["five.py"] = Path(__file__).with_name("five.py").read_bytes()
    rows = list(map(json.loads,pin(ledger,LEDGER).splitlines()))
    index = {}
    for row in rows:
        if index.setdefault(row["source"],row["objects"]) != row["objects"]:
            raise ValueError("duplicate disagreement")
    data["targets.json"] = (json.dumps(index,sort_keys=True,separators=(",",":"))+"\n").encode()
    original = data["server.py"]
    extra = {n:digest(data[n]) for n in ("five.py","targets.json")}
    server = once(original.decode(), "EXTENSION = {", "EXTENSION = {"+repr(extra)[1:-1]+", ")
    server = once(server, 'global typed', 'global typed, five')
    server = once(server, '"hia-agent-proof","version":"1.3.0"', '"hia-agent-proof","version":"1.4.0"')
    server = once(server, '    import typed\n', '    import typed, five\n    TOOLS.append(five.catalog(sys.modules[__name__]))\n')
    server = once(server, 'READ, typed.OBJECT, typed.COMPARE)', 'READ, typed.OBJECT, typed.COMPARE, five.NAME)')
    server = once(server, 'if name in (typed.OBJECT, typed.COMPARE):','if name in (typed.OBJECT, typed.COMPARE, five.NAME):')
    server = once(server, '            return typed.produce(', '''            if name == five.NAME:
                return five.produce(sys.modules[__name__], self, args)
            return typed.produce(''')
    server = once(server, '                value["arm64"]["contracts"] = guidance.describe()', '''                value["arm64"]["contracts"] = guidance.describe()
                value["arm64_platforms"] = five.describe(sys.modules[__name__])''')
    data["server.py"] = server.encode()
    client = once(data["client.py"].decode(),digest(original),digest(data["server.py"]))
    data["client.py"] = once(client, '"hia_arm64_verify_calls"}', '"hia_arm64_verify_calls", "hia_arm64_target_object"}').encode()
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
