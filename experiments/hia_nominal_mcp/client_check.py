# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the optional installed CLI via stdin, without nonstandard Python modules."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import require, authorize


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    home = args.install.resolve(strict=True)
    authorize(home, args.manifest_sha256)
    calls = []

    def run(action, request=None, status=0):
        cmd = [sys.executable, "-IBS", home / "guide/run.py", action, "--install", home]
        if action == "assemble":
            cmd.append("--hex")
        raw = json.dumps(request, ensure_ascii=False).encode() if request else b""
        child = subprocess.run(cmd, input=raw, capture_output=True, timeout=150, env={"PATH": ""})
        require(child.returncode == status and not child.stderr, "CLI contract: " + action)
        data = json.loads(child.stdout)
        calls.append([action, data["status"]])
        return data

    info = run("discover")
    require(info["status"] == "ready" and len(info["examples"]) == 10, "discovery")
    goal = dict(input="nominal-json", targets=[info["syntax"]["target"]])
    require(run("select", goal)["status"] == "needs_choice", "ambiguous goal")
    selected = run("select", goal | dict(product="primitive-core", abi="embedded"))
    require(selected["arguments"] == info["examples"]["nominal-core"], "Core selector")
    bad = run("assemble", dict(mode="nominal-core", source="{"), 2)
    require(bad["status"] == "rejected" and bad["diagnostic"]["code"] == "invalid_json"
            and "bytes_hex" not in bad, "diagnostic")
    source = (home / "examples/composite_v2.json").read_text()
    core = run("assemble", dict(mode="nominal-core", source=source))
    data = bytes.fromhex(core.pop("bytes_hex"))
    require(sha256(data).hexdigest() == core["sha256"] and core["pages"] > 1, "Core paging")
    first = run("assemble", dict(mode="nominal-elf", source=source))
    other = run("assemble", dict(mode="core-elf", source=data.decode()))
    obj = bytes.fromhex(first.pop("bytes_hex"))
    require(obj == bytes.fromhex(other.pop("bytes_hex")) and obj.startswith(b"\x7fELF")
            and first["sha256"] == other["sha256"] == sha256(obj).hexdigest()
            and not first["executed"] and not other["executed"], "ELF comparison")
    print(json.dumps(dict(calls=calls, manifest_sha256=args.manifest_sha256,
                          core_bytes=len(data), core_pages=core["pages"], core_sha256=core["sha256"],
                          object_bytes=len(obj), object_sha256=first["sha256"], executed=False),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
