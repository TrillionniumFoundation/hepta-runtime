# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create a private, movable stdio kit from final-generation HIA tools."""
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import sys

HERE = Path(__file__).resolve().parent
PINS = {
    "platform": "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584",
    "check": "862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506",
    "h201": "afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5",
    "command": "19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277",
}


def digest(b):
    return sha256(b).hexdigest()


def read(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError("input type " + path.name)
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError("input identity " + path.name)
    return data


def main(source, output):
    if sys.platform != "linux" or platform.machine() not in ("aarch64", "x86_64"):
        raise SystemExit("Use Linux AArch64 or Linux x86-64 with qemu-user")
    parts = {name: read(source/name, stamp) for name, stamp in PINS.items()}
    parts["check.py"] = read(HERE.parent/"hia_u8_machine/check.py",
                             "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe")
    parts["backend.py"] = read(HERE/"backend.py",
                               "22d24398fd5c8b630fc2718e1b2ebf5df66687e5511341f018e8ca9c8148f7df")
    stub = read(HERE.parent/"hia_arm64_standalone/server.py",
                "c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1")
    expected = {k: digest(v) for k, v in sorted(parts.items())}
    server = stub.replace(b"EXPECTED = {}", b"EXPECTED = " + repr(expected).encode())
    parts["server.py"] = server.replace(b"hia-arm64-standalone", b"hia-u8-agent")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    for name, data in parts.items():
        path = output/name
        with path.open("xb") as f:
            f.write(data)
        path.chmod(0o500 if name in PINS else 0o400)
        if path.read_bytes() != data:
            raise OSError("kit readback " + name)
    print(json.dumps({k: digest(v) for k, v in parts.items()}, sort_keys=True, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("install.py FINAL_TOOLS NEW_DIRECTORY")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
