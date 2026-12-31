# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Assemble a checked stdio server without installing system components."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import sys

HERE = Path(__file__).resolve().parent
FILES = {
    "choose.hepta": [
        "hia_u8_policy/choose.hepta",
        "394b591e204a4dd7215f823ceb27a17a94624ba7b80db4e68c7897bf94fd5864"
    ],
    "policy.py": [
        "hia_u8_policy_proofs/policy.py",
        "5ecd2fc3bbd3c1d35e5347719797886012c3fc0084ac06de43729582dd52cea5"
    ],
    "Policy.lean.in": [
        "hia_u8_policy_proofs/Policy.lean.in",
        "17909dfeb248288e2c4b9d1d760cf010825f6ef3eaccc9c3569367725e8dd492"
    ],
    "experiments/hia_u8_x64_leaf/check.py": [
        "hia_u8_x64_leaf/check.py",
        "7a6c3f817588b34cd4e7a7fdc8d90d60dc6383b8b205554e2cff8c534e59ce83"
    ],
    "certify_x64.py": [
        "hia_u8_x64_proofs/certify_x64.py",
        "51de35463259cc1aa396860a6331716727a23218f33316b0bc6f799a9675d026"
    ],
    "X64Leaf.lean.inc": [
        "hia_u8_x64_proofs/X64Leaf.lean.inc",
        "256521a416d1ff07d39595ffbb5bea27fb6f47b8bd05445ca84fa1e90b0f4c0d"
    ],
    "experiments/hia_u8_leaf_cross/check.py": [
        "hia_u8_leaf_cross/check.py",
        "00b65f2b0fc0aefdd2e6219fa749d815f93396b31dac2e8e636b2db78a816a84"
    ],
    "certify_cross.py": [
        "hia_u8_leaf_cross_proofs/certify_cross.py",
        "2ef0a1748cfbd07379805cd21fedde4de7f4be2f5ca210cd9e128f11abb94a49"
    ],
    "Cross.lean.inc": [
        "hia_u8_leaf_cross_proofs/Cross.lean.inc",
        "9903f74a701ec7bf08023f37c4167b999694b1ccdb0914728e18c5124805c082"
    ],
    "backend.py": [
        "hia_u8_agent/backend.py",
        "22d24398fd5c8b630fc2718e1b2ebf5df66687e5511341f018e8ca9c8148f7df"
    ],
    "check.py": [
        "hia_u8_machine/check.py",
        "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe"
    ],
    "experiments/hia_u8_machine/check.py": [
        "hia_u8_machine/check.py",
        "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe"
    ],
    "experiments/hia_u8_apple/check.py": [
        "hia_u8_apple/check.py",
        "9d0a4e794cc3cf0555e6434c79d188db5bc0350bea64420da327029e5c195414"
    ],
    "certify.py": [
        "hia_u8_certify/certify.py",
        "5239e7948afdd4e8df096aaa4ae601133ab627de26524c58b536e26c3c47c36c"
    ],
    "ByteBlock.lean": [
        "hia_u8_proofs/ByteBlock.lean",
        "c02923fe79ef2ff8780eabaacdbec9ce49eeeba7ec39439f16a093a69bb09db6"
    ],
    "AppleFrame.lean.inc": [
        "hia_u8_apple_proofs/AppleFrame.lean.inc",
        "e65633045e05040eb7d155250c256283a01eae1ca7db2d4414148b42f8ac767c"
    ],
    "certify_apple.py": [
        "hia_u8_apple_proofs/certify_apple.py",
        "1cba9cb2412cd1b9a1bf768c4053f029816d3fc7c276c2951fafc4fae81759a5"
    ],
    "WindowsFrame.lean.inc": [
        "hia_u8_windows_proofs/WindowsFrame.lean.inc",
        "4e6c398cd1871a273f98766c2a835db30e18abe6bb973d3c4957ad3d304825b4"
    ],
    "certify_windows.py": [
        "hia_u8_windows_proofs/certify_windows.py",
        "5c654dfdcae1749301b3c6134eb5842d51f6106a496f4f3e2eb92ffa988908e7"
    ],
    "formats.py": [
        "hia_u8_portable/formats.py",
        "57d2750f3bf9d1d734c22488dd81629799f84a0b45e00dc2bcf63b1b0b0330c3"
    ],
    "checked.py": [
        "hia_u8_checked/checked.py",
        "faeee62179e4da3e6e8d3c1c461ae30d1ab5c4936cb8aae2931b9ebbbc7a895f"
    ],
    "decision.py": [
        "hia_u8_policy/decision.py",
        "03062d9b637b65ec4533b716cfd58e1fcc5875a579fbdd7e8a2ffd1408199209"
    ],
    "raw.csv": [
        "hia_u8_timing/raw.csv",
        "c63e844c472ae706b3027b003cb91076f2b009f3ca797e24436963f9c775adad"
    ],
    "experiments/hia_u8_leaf/check.py": [
        "hia_u8_leaf/check.py",
        "06e672e82e64ffac37fab66b345495743c5a5f37aa374c4841fdb1d9f3aaba1e"
    ],
    "certify_leaf.py": [
        "hia_u8_leaf_proofs/certify_leaf.py",
        "aaf7aa8b22848eabf4b440e94bfbf88e79d1aa1ed13a1d8cf0685d669397fe9d"
    ],
    "Leaf.lean.inc": [
        "hia_u8_leaf_proofs/Leaf.lean.inc",
        "f2b41a762e01ee1f41168913e63534e202f6f6b1ae8cd0527abb6d983bb490bc"
    ],
    "timing.json": [
        "hia_u8_checked/timing.json",
        "f406eee194f67ec7a7fae4ddf36de90e00d0f0525dc0f9040036e1f4758078fa"
    ]
}
TOOLS = {
    "check": "862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506",
    "command": "19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277",
    "h201": "afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5",
    "platform": "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584",
    "choose": "b814dee0153803ca85c6e8a906621f7acb731d0adcd60922e6dd1f0267b7210c",
    "leaf": "09ef121352cdd023cb5b18b546c9b43be2044d4f506dd93be48b0b9ebd2f3979",
    "cross": "0f8b850ecd6d1196c81427fb9d52ac0703430f0cc2588a1283eff9b3a43949fa",
    "x64": "4fb89dfac5932fd84c755146b7d88525152dd8ff03dc097b794eb9b50e386491"
}
SERVER = "c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1"


def digest(b):
    return sha256(b).hexdigest()


def read(p, expected):
    if p.is_symlink() or not p.is_file():
        raise ValueError(p.name)
    data = p.read_bytes()
    if digest(data) != expected:
        raise ValueError(p.name)
    return data


def install(source, destination):
    if sys.platform != "linux" or platform.machine() not in ("aarch64", "x86_64"):
        raise SystemExit("Use Linux AArch64 or x86-64 with qemu-user")
    parts = {name: read(source/name, pin) for name, pin in TOOLS.items()}
    for name, (rel, pin) in FILES.items():
        parts[name] = read(HERE.parent/rel, pin)
    expected = {name: digest(value) for name, value in sorted(parts.items())}
    stub = read(HERE.parent/"hia_arm64_standalone/server.py", SERVER)
    for old, replacement in (
            (b"EXPECTED = {}", b"EXPECTED = " + repr(expected).encode()),
            (b"hia-arm64-standalone", b"hia-u8-checked"),
            (b"import backend as b", b"import checked as b"),
            (b"if name == b.COMPARE:",
             b"if name == b.X64_EMIT:\n            item = self.host.emit_x64(args)\n"
             b"        elif name in (b.COMPARE,b.LEAF_COMPARE):"),
            (b"name == b.BIND:", b"name in (b.BIND,b.LEAF_SELECT):")):
        if stub.count(old) != 1:
            raise ValueError("transport version")
        stub = stub.replace(old, replacement)
    parts["server.py"] = stub
    os.umask(0o077)
    destination.mkdir(mode=0o700)
    for name, value in sorted(parts.items()):
        path = destination / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(value)
        path.chmod(0o500 if name in TOOLS else 0o400)
        read(path, digest(value))
    print(json.dumps({k: digest(v) for k, v in parts.items()}, sort_keys=True, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("install.py FINAL_TOOLS NEW_DIRECTORY")
    install(Path(sys.argv[1]), Path(sys.argv[2]))
