# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend the nine-tool kit in an unoccupied directory, keeping its sources intact."""
from hashlib import sha256
import os
from pathlib import Path
import sys

BASE = "a1c931416f5b7d6ef465a067c5ac2d149cc5178e31dbcf7846f47daa28f02e66"
BINDER = "a0b0a1e5963e65c1946572588e9b9da3653bb52b8e1aafffc9fd7f781045a445"
SUPPORT = {
    "aapcs.py":"2e38bbb39084673165f99efc59dfb25e429cab784f5e8654b4c6d03c37b9641f",
    "binding.py":"5c8cc068abd20ec1a177da6b1a1af7a9a49adbfa95c7540e4206e03524468df6",
    "runtime_index.py":"d49de86caa94096d0cf1bc8a34ec977126e737b62ea01e40ecae0288987b5dd2",
    "probe.hepta.inc":"e2496e5b8704e2de18674c537dd0e1d9a8b599c273316da9b205e4153626db8a",
}


def digest(data):
    return sha256(data).hexdigest()


def pin(p,expected):
    raw = p.read_bytes()
    if p.is_symlink() or digest(raw) != expected:
        raise ValueError(p)
    return raw


def once(code,old,new):
    if code.count(old) != 1:
        raise ValueError(old)
    return code.replace(old,new)


def prepare(previous,support,binder,output):
    listing = pin(previous/"SHA256SUMS",BASE).decode().splitlines()
    data = {key:pin(previous/key,stamp) for stamp,key in (line.split() for line in listing)}
    extra = {key:pin(support/key,stamp) for key,stamp in SUPPORT.items()}
    extra["probe.txt"] = extra.pop("probe.hepta.inc")
    extra["entry.py"] = Path(__file__).with_name("entry.py").read_bytes()
    data.update(extra)
    data["hia-bind"] = pin(binder,BINDER)
    hashes = {key:digest(raw) for key,raw in sorted(extra.items())}
    original = data["server.py"]
    code = once(original.decode(),"EXTENSION = {","EXTENSION = {"+repr(hashes)[1:-1]+", ")
    code = once(code,'"hia-agent-proof","version":"1.4.0"','"hia-agent-proof","version":"1.5.0"')
    code = once(code,"global typed, five","global typed, five, entry")
    code = once(code,"    import typed, five\n",
                "    import typed, five, entry\n    TOOLS.append(entry.catalog(sys.modules[__name__]))\n")
    code = once(code,"READ, typed.OBJECT, typed.COMPARE, five.NAME)",
                "READ, typed.OBJECT, typed.COMPARE, five.NAME, entry.NAME)")
    code = once(code,"if name in (typed.OBJECT, typed.COMPARE, five.NAME):",
                "if name in (typed.OBJECT, typed.COMPARE, five.NAME, entry.NAME):")
    code = once(code,"            if name == five.NAME:", """            if name == entry.NAME:
                return entry.produce(sys.modules[__name__], self, args)
            if name == five.NAME:""")
    code = once(code,'                value["arm64_platforms"] =', '''                value["arm64_entry"] = entry.describe()
                value["arm64_platforms"] =''')
    data["server.py"] = code.encode()
    client = once(data["client.py"].decode(),digest(original),digest(data["server.py"]))
    data["client.py"] = once(client,'"hia_arm64_target_object"}',
                            '"hia_arm64_target_object", "hia_arm64_bind_entry"}').encode()
    output.mkdir(mode=0o700)
    (output/"tools").mkdir(mode=0o700)
    data["SHA256SUMS"] = "".join(f"{digest(v)}  {k}\n" for k,v in sorted(data.items())).encode()
    for key,raw in data.items():
        dest = output/key
        with dest.open("xb") as f:
            f.write(raw)
        dest.chmod(0o400 if "." in key or key == "SHA256SUMS" else 0o500)
    print(digest(data["SHA256SUMS"]))


if __name__ == "__main__":
    os.umask(0o077)
    prepare(*(Path(arg).absolute() for arg in sys.argv[1:]))
