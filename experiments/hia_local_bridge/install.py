# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stage a pinned, movable local MCP installation. No client-provided paths."""
import argparse
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from server import IMAGE, LIMITS, digest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--assembler", type=Path, required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--with-client", action="store_true", help="include the pinned Hepta transport and client")
    args = p.parse_args()
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or not sys.flags.no_site:
        raise SystemExit("use python3 -IBS install.py")
    payloads = {}
    for name, path, pin in (("hia-self-whitespace",args.assembler,IMAGE),
                            ("limits.py",args.root/"experiments/hia_x64_allocator/limits.py",LIMITS),
                            ("server.py",HERE/"server.py",None)):
        if not path.is_file() or path.is_symlink():
            raise SystemExit("expected regular file: "+name)
        data = path.read_bytes()
        if pin and digest(data) != pin:
            raise SystemExit("incorrect identity: "+name)
        payloads[name] = data
    if args.with_client:
        from client import TRANSPORT, SERVER, pinned, check
        check(digest(payloads["server.py"]) == SERVER, "local client and server do not match")
        payloads["tools/hia_agent_native_transport.py"] = pinned(
            args.root/"tools/hia_agent_native_transport.py", TRANSPORT)
        payloads["tools/__init__.py"] = b""
        payloads["client.py"] = (HERE/"client.py").read_bytes()
    os.umask(0o077)
    args.out.mkdir(mode=0o700)
    if args.with_client:
        (args.out/"tools").mkdir(mode=0o700)
    for name,data in payloads.items():
        dest = args.out/name
        with dest.open("xb") as f:
            f.write(data)
        dest.chmod(0o500 if name=="hia-self-whitespace" else 0o400)
    print(json.dumps({"mcpServers":{"hia-local":{"command":sys.executable,
                     "args":["-IBS",str((args.out/"server.py").resolve())]}}}, indent=2))


if __name__ == "__main__":
    main()
