# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bootstrap on pinned HIA modules. Writes the two verified outputs and never launches them."""
from hashlib import sha256
from pathlib import Path
import json
import os
import runpy
import sys

HERE = Path(__file__).resolve().parent
SEED = "1803f8c4f58de534baa7380369a55f3c7ed494dd5f0e8a560e8c85d9dd100ebf"
PARTS = ["05f02eb68ce04219be587f8b08a178dbf827b54c8823d212e755744d3f841731","dec41508d8f3accc2d1c1bcd8656a0d9b3e2d4ae989d4400104de9e0515839c0","3c8d876ffde778b989da80f916df8550fb4e551d788b027e06388f976e8dee2c"]
M = 1 << 20


def digest(data):
    return sha256(data).hexdigest()


def check(test):
    if not test:
        raise ValueError("module or output identity")


def read(path, key):
    data = path.read_bytes()
    check(not path.is_symlink() and digest(data) == key)
    return data


def inputs(root, split):
    if split:
        seed = root/"seed.py"
        parts = [(root/(name+".inc")).read_bytes() for name in ("assembler", "writer", "driver")]
    else:
        seed = root/"experiments/hia_arm64_cold_start/seed.py"
        start = root/"experiments/hia_arm64_platform_boot/start.py"
        read(start, "2d0c0c5f5e0ec3146ecf9776edb8fc3e73f8cf3c9c27360056bf2426a7bb6a8a")
        read(seed, SEED)
        read(seed.with_name("source.py"), "b3c97028d13ac7fbe1c24a34735341468a8052ccd3d46dbebdee59bf7e85ca91")
        parts = runpy.run_path(str(start))["pieces"](root)[7:10]
    check(list(map(digest, parts)) == PARTS)
    return read(seed, SEED), parts


def evaluator(source):
    # Only the fixed reference interpreter receives a buffer.fill_range case.
    # The three HIA tools and the selector stay byte-identical.
    pattern = '                elif op == "buffer.store":\n'
    addition = '''                elif op == "buffer.fill_range":
                    buf,offset,count,value = v
                    need(type(buf) is bytearray and offset+count <= len(buf) and value <= 255,"fill")
                    buf[offset:offset+count] = bytes([value])*count
                    continue
'''
    source = source.decode("ascii")
    check(source.count(pattern) == 1)
    def same_length(a, b, strict):
        check(strict and len(a) == len(b))
        return zip(a, b)
    scope = {"__name__": "fixed_hia_seed", "zip": same_length}
    exec(compile(source.replace(pattern, addition+pattern), "seed.py", "exec"), scope)
    return lambda raw: scope["evaluator"](scope["parse"](raw))


def build(root, out, split):
    seed, parts = inputs(root, split)
    run = evaluator(seed)
    expected = json.loads(read(HERE/"build.json", "30e94ca8eb4c217e19d46ed5caf24f6a1c5bbe59fa1e5548013bbf89ca091d53"))
    raw = read(HERE/"select.hepta.inc", expected["source"])
    image = bytearray(M)
    n = run(parts[0])("f0", [raw, image, bytearray(M)])
    image = bytes(image[:n])
    check([n, digest(image)] == expected["image"])
    elf = bytearray(4*M)
    n = run(parts[1])("f0", [raw, elf, image])
    elf = bytes(elf[:n])
    check([n, digest(elf)] == expected["elf"])
    mac = bytearray(4*M)
    work = bytearray(4*M)
    work[0] = 3
    n = run(parts[2])("f0", [elf, mac, work])
    mac = bytes(mac[:n])
    check([n, digest(mac)] == expected["apple"])
    text = elf[64:64+expected["body_bytes"]]
    check(digest(text) == expected["text"] and image[8192:8192+len(text)] == text)
    traps = sum(text[i:i+12] == bytes.fromhex("c00a80d2c80b80d2010000d4") for i in range(0, len(text), 4))
    check(traps == expected["traps"])
    replaced = text.replace(bytes.fromhex("c00a80d2c80b80d2010000d4"), bytes.fromhex("c00a20d4")*3)
    check(replaced == mac[320:320+len(text)] and digest(replaced) == expected["mac_text"])
    os.umask(0o077)
    out.mkdir(mode=0o700)
    for name, data in [("gate-linux", image), ("gate.o", mac)]:
        with (out/name).open("xb") as output:
            output.write(data)
        print(digest(data), name)


if __name__ == "__main__":
    if len(sys.argv) != 3 and not (len(sys.argv) == 4 and sys.argv[3] == "--split"):
        raise SystemExit("build.py HEPTA_ROOT NEW_DIR | MODULE_DIR NEW_DIR --split")
    build(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]), len(sys.argv) == 4)
