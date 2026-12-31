# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link only frozen arithmetic samples. No arbitrary paths or programs from MCP."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from struct import unpack_from
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test import ANDROID, WINDOWS, MACHINE, frozen, need, verified
from check import inspect_object

LINUX = "aarch64-unknown-linux-gnu"
CALLER = """#include <stdint.h>
extern uint8_t calc(uint8_t);
static const uint8_t expected[256] = {TABLE};
int main(void) {
    for (unsigned i = 0; i < 256; ++i)
        if (calc((uint8_t)i) != expected[i]) return 1;
    return 0;
}
"""


def check_output(image, target):
    if target == WINDOWS:
        need(image[:2] == b"MZ", "PE")
        pe = unpack_from("<I", image, 60)[0]
        need(image[pe:pe+6] == b"PE\0\0\x64\xaa", "ARM64")
    else:
        need(image[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", image, 18)[0] == 183, "AArch64")


def main(target):
    if target == ANDROID:
        need(sys.platform == "linux", "Linux NDK")
        ndk = Path(os.environ["ANDROID_HOME"]) / "ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin"
        cc = str(ndk/"aarch64-linux-android28-clang")
    elif target in (WINDOWS, LINUX):
        if target == WINDOWS:
            from ctypes import byref, c_ushort, c_void_p, windll
            current, native = c_ushort(), c_ushort()
            need(windll.kernel32.IsWow64Process2(c_void_p(-1), byref(current), byref(native))
                 and native.value == 0xaa64, "Windows ARM64 host required")
        else:
            need(platform.machine().lower() in ("arm64", "aarch64"), "native ARM64 required")
        need(sys.platform == ("win32" if target == WINDOWS else "linux"), "native host")
        cc = "cl.exe" if target == WINDOWS else "cc"
    else:
        raise ValueError("fixed target required")

    objects = verified()[0]
    linux = frozen(MACHINE/"fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
    linked = called = 0
    for key in objects[WINDOWS]:
        if target == LINUX:
            obj = b64decode(linux[key]["object"], validate=True)
            image = inspect_object(obj)
            values = image["values"]
            start, size = 64, image["text_bytes"]
            need(values == objects[WINDOWS][key][1], key)
        else:
            obj, values, info = objects[target][key]
            start, size = info["textOffset"], info["textBytes"]
            need(sha256(obj).hexdigest() == info["sha256"], key)

        with TemporaryDirectory(prefix="hia-fixed-") as tmp:
            work = Path(tmp)
            program = work/"fixed.exe"
            caller = CALLER.replace("TABLE", ",".join(map(str, values)))
            (work/"caller.c").write_text(caller, encoding="ascii")
            (work/"calc.obj").write_bytes(obj)
            if target == WINDOWS:
                cmd = [cc, "/nologo", "/O2", "/MT", "caller.c", "calc.obj", "/Fefixed.exe",
                       "/link", "/machine:arm64", "/incremental:no"]
            else:
                cmd = [cc, "-O2", "-Wl,-z,noexecstack", "caller.c", "calc.obj", "-o", str(program)]
            subprocess.run(cmd, cwd=tmp, check=True, timeout=60, stdin=subprocess.DEVNULL)
            data = program.read_bytes()
            check_output(data, target)
            need(data.count(obj[start:start+size]) == 1, "linked function " + key)
            linked += 1
            if target != ANDROID:
                result = subprocess.run([str(program)], cwd=tmp, stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=10, check=True)
                need(not result.stdout and not result.stderr, "unexpected output " + key)
                called += len(values)
    need(linked == 41 and called == (0 if target == ANDROID else 10496), "totals")
    print(json.dumps(dict(target=target, linked=linked, calls=called), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("calls.py TARGET")
    main(sys.argv[1])
