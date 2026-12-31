# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold-assemble the AArch64 HIA emitter for x86-64 objects. This step never executes a native image."""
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
    record = json.loads(checked(HERE/"compiler.json", "2cea4386f9aefc80a1167337a81ed71bd5ab115c4f308059b261af0740864d57"))
    source = checked(HERE.parent/"hia_u8_x64_leaf/leaf.hepta", record["source"])
    seed, parts = base["inputs"](root, split)
    interpreter = base["evaluator"](seed)
    def stage(i, args, key):
        n = interpreter(parts[i])("f0", args)
        raw = bytes(args[1][:n])
        check([n, sha256(raw).hexdigest()] == record[key], key)
        return raw

    ordinary = interpreter(parts[0])
    def program(raw):
        data = bytearray(M)
        n = raw("f0", [source, data, bytearray(M)])
        check(n == 65536, "image size")
        return bytes(data[:n])
    legacy = program(ordinary)
    check(sha256(legacy).hexdigest() == record["ordinary"], "ordinary startup")
    # Apply the two startup-operand changes in hia_flag_native/standalone.mjs
    # to the builder's HIA source, never to an executable or the input under test.
    raw = parts[0]
    first, last = raw.index(b"\nfn f55("), raw.index(b"\nfn f56(")
    body = raw[first:last]
    for v, r in ((12, 25), (16, 26)):
        def line(n):
            return ('  v%d:u64 = const() {"value":%d}' % (v, 5*2**48 + r*2**32 + 65536+n)).encode()
        check(body.count(line(64)) == 1, "startup operand")
        body = body.replace(line(64), line(16))
    fresh = raw[:first] + body + raw[last:]
    check(sha256(fresh).hexdigest() == record["builder_source"], "specialized source")
    builder = interpreter(fresh)
    seed_image = bytearray(M)
    # The large builder compiling its own 260 KiB source needs a separate
    # offline allowance. The leaf assembly and object path retain 12M.
    marker = b"remaining = 12_000_000"
    check(seed.count(marker) == 1 and len(fresh) == 260746, "self-build budget scope")
    bootstrap = base["evaluator"](seed.replace(marker, b"remaining = 25_000_000"))(fresh)
    size = bootstrap("f0", [fresh, seed_image, bytearray(M)])
    check(size == 327680 and sha256(seed_image[:size]).hexdigest() == record["builder"],
          "self-assembled dedicated builder")
    image = program(builder)
    check(sha256(image).hexdigest() == record["sha256"], "single-command image")
    check([i for i, pair in enumerate(zip(legacy, image)) if pair[0] != pair[1]] == [1001, 1009],
          "all bytes outside the two startup operands")
    check(legacy[1001] == legacy[1009] == 8 and image[1001] == image[1009] == 2, "capacity")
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
