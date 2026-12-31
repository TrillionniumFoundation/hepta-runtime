# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the existing bounded HIA MCP transport in a separate private kit."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import runpy
import sys

HERE = Path(__file__).resolve().parent
M5 = "428755e0e063a278ee40717ae28e1f10e53e83fced526782ef96f48768f20389"
LINUX = "424aff3cc203389c183e353d05e7eb0db7924cc5dcacb797194980003457179b"


def sha(data):
    return sha256(data).hexdigest()


def pin(path, stamp):
    body = path.read_bytes()
    if path.is_symlink() or sha(body) != stamp:
        raise ValueError(path)
    return body


def main(tool, out):
    data = {}
    if sys.platform == "darwin" and platform.machine() == "arm64":
        expected = M5
    elif sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64"):
        expected = LINUX
    else:
        raise SystemExit("not a supported host")
    data["gate"] = pin(tool, expected)
    data["backend.py"] = pin(HERE/"backend.py", "ddecd892501aa47a0516729b098e351c488e7a930ffb599ed8ae7c7b717a241b")
    if sys.platform == "linux":
        # The HIA command establishes its own CPU limit at startup. Keep the
        # caller's 8 second wall timeout and a zero core-file limit.
        limits = [(b"(resource.RLIMIT_CPU, 5)", b"(resource.RLIMIT_CPU, 20)")]
        if platform.machine() == "x86_64":
            # QEMU needs a private file-backed code cache. Native runs
            # retain the original zero file size limit.
            limits.append((b"(resource.RLIMIT_FSIZE, 0)", b"(resource.RLIMIT_FSIZE, 268435456)"))
        for before, after in limits:
            if data["backend.py"].count(before) != 1:
                raise ValueError("Linux resource profile")
            data["backend.py"] = data["backend.py"].replace(before, after)
    pin(HERE/"evidence.py", "e6aae37fa6240fab4a7ed4388af5fb404bc728365eb0b7fc6e38b054b0748d93")
    source = runpy.run_path(str(HERE/"evidence.py"))
    measurements = source["package"]()
    data["conditions.json"] = json.dumps(source["scalar"](), separators=(",", ":")).encode()
    packed = json.dumps(measurements, separators=(",", ":")).encode()
    if sha(packed) != "6fb5eb20f0158eaf5e1f77da84bebba65f3b3d0168eff16c22ec30b41f217aeb":
        raise ValueError("measurements")
    data["measurements.json"] = packed
    server = pin(HERE.parent/"hia_arm64_standalone"/"server.py",
                 "c20847e19f4a9fa65c8a0dab1956dd2c703fda364d5f33a0d30179d3ec1f90e1").decode()
    start = server.index("        if name == b.READ:")
    stop = server.index("    def call(self,", start)
    server = (server[:start]+"        if name == b.CONDITION:\n            return self.host.condition(args)\n"
              "        b.need(name == b.CHOICE, 'tool')\n"
              "        return self.host.choose(args)\n\n"+server[stop:])
    server = server.replace("hia-arm64-standalone", "hia-simd-policy")
    identities = {k: sha(data[k]) for k in sorted(data)}
    data["server.py"] = server.replace("EXPECTED = {}", "EXPECTED = "+repr(identities)).encode()
    manifest = "".join(f"{sha(data[k])}  {k}\n" for k in sorted(data)).encode()
    data["SHA256SUMS"] = manifest
    os.umask(0o077)
    out.mkdir(mode=0o700)
    for k, raw in data.items():
        with (out/k).open("xb") as f:
            f.write(raw)
        (out/k).chmod(0o500 if k == "gate" else 0o400)
    print(sha(manifest))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("install.py PINNED_STATIC_OR_MAC_GATE NEW_DIR")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
