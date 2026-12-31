# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regenerate only the 45 pinned arithmetic examples. Outputs are never executed."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
MACHINE = HERE.parent/"hia_u8_machine"
COMPILER = "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"
TARGETS = ("aarch64-unknown-linux-gnu", "arm64-apple-macos13", "arm64-apple-ios16.0")


def need(ok):
    if not ok:
        raise ValueError("unexpected compiler, input or output")


def digest(data):
    return sha256(data).hexdigest()


def limits():
    for item, n in ((resource.RLIMIT_CPU, 45), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 268435456)):
        resource.setrlimit(item, (n, n))


def generate(tool, out):
    os.umask(0o077)
    need(tool.is_file() and tool.stat().st_size == 3145728 and digest(tool.read_bytes()) == COMPILER)
    script = MACHINE/"examples.py"
    need(digest(script.read_bytes()) == "5676cd7592ae2f68495ff9ea8dd960c2b7a27e54c65119a66bec3188b80da3a2")
    src = dict(runpy.run_path(str(script))["sources"]())
    archive = (MACHINE/"fixtures.json").read_bytes()
    need(digest(archive) == "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
    linux = json.loads(archive)
    need(len(linux) == 45 and set(src) == set(linux))
    out.mkdir(mode=0o700)
    apple = {"macos": {}, "ios": {}}
    for name, body in src.items():
        need(digest(body) == linux[name]["source"])
        for key, target in zip(("linux", "macos", "ios"), TARGETS):
            p = subprocess.run(["/usr/bin/qemu-aarch64", str(tool)],
                               input=target.encode("ascii")+b"\n"+body, cwd=out, env={},
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=60, preexec_fn=limits, check=True)
            need(not p.stderr and 320 <= len(p.stdout) <= 2048)
            if key == "linux":
                need(p.stdout == b64decode(linux[name]["object"], validate=True))
            else:
                apple[key][name] = b64encode(p.stdout).decode("ascii")
    need(digest(tool.read_bytes()) == COMPILER)
    for key, cases in apple.items():
        raw = (json.dumps(cases, sort_keys=True, indent=2)+"\n").encode("ascii")
        with (out/(key+".json")).open("xb") as f:
            f.write(raw)
        print(key, len(cases), len(raw), digest(raw))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("emit.py PINNED_ASSEMBLER NEW_DIR")
    raw = Path(sys.argv[1]).resolve(strict=True).read_bytes()
    out = Path(sys.argv[2]).resolve()
    need(len(raw) == 3145728 and digest(raw) == COMPILER)
    os.umask(0o077)
    # QEMU user mode requires an executable. Never alter the seed's permissions.
    with TemporaryDirectory(dir=out.parent) as directory:
        private = Path(directory)/"assembler"
        with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "wb") as f:
            f.write(raw)
        generate(private, out)
