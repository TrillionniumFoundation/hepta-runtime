# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional capture of six iOS baselines from the pinned HIA tools."""
from pathlib import Path
from base64 import b64encode, b64decode
from tempfile import TemporaryDirectory
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_timing.cases import backend, cases, checked, install, need, digest
from experiments.hia_u8_apple.check import compare_apple


def capture(path):
    original = json.loads(checked(HERE.parent / "hia_u8_timing/objects.json",
                                  "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db"))
    with TemporaryDirectory(prefix="hia-leaf-") as d:
        backend.ROOT = Path(d)
        for name, pin in install.PINS.items():
            dst = backend.ROOT / name
            dst.write_bytes(checked(path / name, pin))
            dst.chmod(0o500)
        agent = backend.Backend(install.PINS)
        remember = {}
        for key, source, receipt in cases():
            src = source.encode()
            pair = original[key]
            linux = b64decode(pair["linux"], validate=True)
            elf, _, row = agent._compile(source)
            need(row == receipt and elf == linux, "Linux reproduction")
            core = agent._run("h201", src)
            normalized = agent._run("command", core)
            need(digest(normalized) == row["normalized"] and digest(core) == row["core"], key)
            mac = agent._run("platform", b"arm64-apple-macos13\n" + normalized)
            need(mac == b64decode(pair["apple"], validate=True), "macOS reproduction")
            ios = agent._run("platform", b"arm64-apple-ios16.0\n" + normalized)
            compare_apple("arm64-apple-ios16.0", ios, linux)
            remember[key] = b64encode(ios).decode()
        return remember


if __name__ == "__main__":
    print(json.dumps(capture(Path(sys.argv[1])), indent=2, sort_keys=True))
