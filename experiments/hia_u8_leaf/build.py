# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold-assemble the HIA leaf emitter. This step never executes a native image."""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "hia_simd_context"
M = 1 << 20


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def checked(path, expected):
    raw = path.read_bytes()
    check(not path.is_symlink() and sha256(raw).hexdigest() == expected, path.name)
    return raw


def build(root, out, split):
    checked(BASE/"build.py", "ebace165436b08d69c042c980ab073696d83be56b2fd635f543392e69898d15f")
    base = runpy.run_path(str(BASE/"build.py"))
    record = json.loads(checked(HERE/"compiler.json", "f6e100d7da3a3321eb34ced03e259614d1777a510c3ca82df376494fd638604c"))
    source = checked(HERE/"leaf.hepta", record["source"])
    seed, parts = base["inputs"](root, split)
    interpreter = base["evaluator"](seed)
    def stage(i, args, key):
        n = interpreter(parts[i])("f0", args)
        raw = bytes(args[1][:n])
        check([n, sha256(raw).hexdigest()] == record[key], key)
        return raw

    image = stage(0, [source, bytearray(M), bytearray(M)], "image")
    elf = stage(1, [source, bytearray(4*M), image], "elf")
    scratch = bytearray(4*M)
    scratch[0] = 3
    mac = stage(2, [elf, bytearray(4*M), scratch], "apple")
    text = image[8192:8192+record["body_bytes"]]
    check(sha256(text).hexdigest() == record["text"] and text == elf[64:64+len(text)], "text")
    trap = bytes.fromhex("c00a80d2c80b80d2010000d4")
    check(text.count(trap) == record["traps"], "trap count")
    check(text.replace(trap, bytes.fromhex("c00a20d4")*3) == mac[320:320+len(text)], "Mach-O tool")
    check(sha256(mac[320:320+len(text)]).hexdigest() == record["mac_text"], "f0 text")
    os.umask(0o077)
    out.mkdir(mode=0o700)
    for name, raw in (("leaf-linux", image), ("leaf.o", mac)):
        with os.fdopen(os.open(out/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                               0o700 if name == "leaf-linux" else 0o600), "wb") as f:
            f.write(raw)
        print(sha256(raw).hexdigest(), name)


if __name__ == "__main__":
    if len(sys.argv) != 3 and not (len(sys.argv) == 4 and sys.argv[3] == "--split"):
        raise SystemExit("build.py HEPTA_ROOT NEW_DIRECTORY | MODULES NEW_DIRECTORY --split")
    build(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(), len(sys.argv) == 4)
