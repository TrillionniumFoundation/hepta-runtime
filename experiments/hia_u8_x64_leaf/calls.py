# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Call frozen calc(u8) leaves using a native Linux or Windows C ABI."""
from hashlib import sha256
import json
from base64 import b64decode
from pathlib import Path
import platform
from struct import unpack_from
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE))
from verify import frozen, verify
from check import LINUX, WINDOWS, inspect_leaf, need
from experiments.hia_u8_leaf import check as arm
from experiments.hia_u8_leaf_cross import check as cross

# Ordinary code pointers are addresses on these specific platforms.
CALLER = """#include <stdint.h>
#include <string.h>
extern uint8_t calc(uint8_t);
static const uint8_t result[256] = {TABLE};
static const unsigned char body[] = {CODE};
int main(void) {
    uint8_t (*volatile call)(uint8_t) = calc;
    const void *loaded = (const void *)(uintptr_t)call;
    unsigned i;
    if (memcmp(loaded, body, sizeof(body)) != 0) return 2;
    for (i=0; i<256; ++i)
        if (call((uint8_t)i) != result[i]) return 1;
    return 0;
}
"""


def numbers(values):
    return ",".join(str(x) for x in values)


def cases(target):
    if target in (LINUX, WINDOWS):
        verify()
        for abi, obj, plan in frozen():
            if abi == target:
                info = inspect_leaf(target, obj, plan)
                yield obj, info["values"], info["text"]
        return

    def read(name, expected):
        data = (HERE.parent/name/"objects.json").read_bytes()
        need(sha256(data).hexdigest() == expected, "arm fixtures")
        return json.loads(data)

    leaves = read("hia_u8_leaf", "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270")
    extra = read("hia_u8_leaf_cross", "ebe1f940fd1b52cf8c6027d047e29cf4d134cdd5fb64243e3fb01132b35b20d3")
    for name, row in leaves.items():
        plan = row["proposal"]
        ref = b64decode(row["objects"][arm.TARGETS[0]], validate=True)
        if target == arm.TARGETS[0]:
            obj = ref
            info = arm.inspect_leaf(target, obj, plan)
        else:
            obj = b64decode(extra[name]["objects"][target], validate=True)
            info = cross.inspect_cross(target, obj, plan, ref)
        yield obj, info["values"], obj[64:64+info["text_bytes"]]


def main(target):
    win = target in (WINDOWS, cross.WINDOWS)
    a64 = target in (arm.TARGETS[0], cross.WINDOWS)
    need(a64 or target in (WINDOWS, LINUX), "ABI")
    need(sys.platform == ("win32" if win else "linux"), "native OS")
    if win:
        from ctypes import byref, c_ushort, c_void_p, windll
        proc, machine = c_ushort(), c_ushort()
        code_id = 0xaa64 if a64 else 0x8664
        need(windll.kernel32.IsWow64Process2(c_void_p(-1), byref(proc), byref(machine))
             and machine.value == code_id, "native Windows host")
    else:
        need(platform.machine() == ("aarch64" if a64 else "x86_64"), "native Linux host")
    digest = sha256()
    count = code = 0
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for obj, values, body in cases(target):
            source = CALLER.replace("TABLE", numbers(values)).replace("CODE", numbers(body))
            work = root / str(count)
            work.mkdir()
            (work/"caller.c").write_text(source, encoding="ascii")
            name = "leaf.obj" if win else "leaf.o"
            (work/name).write_bytes(obj)
            if win:
                args = ["cl.exe", "/nologo", "/O2", "caller.c", name, "/Fe:check.exe",
                        "/link", "/incremental:no", "/machine:arm64" if a64 else "/machine:x64"]
            else:
                args = ["cc", "-std=c11", "-O2", "caller.c", name, "-Wl,-z,noexecstack", "-o", "check.exe"]
            subprocess.run(args, cwd=work, check=True, timeout=45, stdout=subprocess.DEVNULL)
            path = work/"check.exe"
            image = path.read_bytes()
            if win:
                pe = unpack_from("<I", image, 60)[0]
                need(image[:2] == b"MZ" and image[pe:pe+4] == b"PE\0\0"
                     and unpack_from("<H", image, pe+4)[0] == code_id, "PE machine")
            else:
                need(image[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", image, 18)[0] ==
                     (183 if a64 else 62), "ELF machine")
            subprocess.run([str(path)], cwd=work, check=True, timeout=10)
            count += 1
            digest.update(values)
            code += len(body)
    need(count == (3 if a64 else 26), "objects")
    return dict(target=target, calls=count*256, objects=count, loadedTextBytes=code,
                expectedTables=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(main(*sys.argv[1:]), sort_keys=True))
