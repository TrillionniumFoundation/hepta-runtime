# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Repeat the static transport's 14 boundaries and the two new nominal modes."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from inventory import INVENTORY, authorize, checked, require
from verify import CLIENT, NOMINAL, Wire, sha
from assemble import STATIC

LIMITS = "61fd1349406357c55dc9789eb9c090dce72402249d13571b8bb90485ef59571b"
BOUNDARIES = "447922d2a9c05d6c6cb536ed13a1d38f1212c1131f98f7d15e401d3e91564e72"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("install", "hepta-root", "ledger"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--inventory", type=Path, default=HERE.parent / "hia_text_inventory_mcp")
    parser.add_argument("--static", type=Path, default=HERE.parent / "hia_static_mcp")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    home, root = args.install.resolve(strict=True), args.hepta_root.resolve(strict=True)
    authorize(home, args.manifest_sha256)
    from guide import ASSEMBLE, Guide, call
    for name, pin in INVENTORY.items():
        checked(args.inventory / name, pin)
    checked(root / "tools/hia_agent_native_transport.py", CLIENT)
    checked(args.static / "build.py", STATIC)
    checked(args.static / "boundaries.py", BOUNDARIES)
    prior = json.loads(checked(args.static / "limits.json", LIMITS))
    sys.path[:0] = [str(args.static.resolve()), str(args.inventory.resolve()), str(root)]
    from boundaries import exercise
    import replay
    from tools.hia_agent_native_transport import MCPStdio
    rows = [json.loads(line) for line in checked(args.ledger, replay.LEDGER).splitlines()]

    with MCPStdio([str(home / "hia-mcp")], cwd=home, env={"PATH": ""}, timeout=150) as client:
        wire = Wire(client)
        guide = Guide(wire.rpc)

        class Legacy:
            c = client
            desc = {"examples": [ex for mode, ex in guide.examples.items() if mode not in NOMINAL]}

            @staticmethod
            def call(tool, request, *, reject):
                require(reject, "expected negative legacy test")
                return call(wire.rpc, tool, request)

            @staticmethod
            def fetch(request, size, digest):
                meta, data = guide.assemble(request)
                require(data and len(data) == size and sha(data) == digest, "legacy result")
                return dict(bytes=len(data), sha256=sha(data)), meta

        limits = exercise(Legacy(), replay, rows, root, prior["examples"])
        require(limits == prior["boundaries"], "legacy transport behavior changed")
        for mode in NOMINAL:
            request = guide.examples[mode]
            raw = request["source"].encode().ljust(131072, b" ")
            expected = guide.assemble(request)[1]
            result, data = guide.assemble(dict(mode=mode, source=raw.decode()))
            require(expected and expected == data, mode + " at limit")
            wire.expect_error(ASSEMBLE, dict(mode=mode, source=raw.decode()+" "), -32602)
            limits[mode] = dict(source_bytes=len(raw), source_sha256=sha(raw), frame_bytes=4,
                                at_limit=result["status"], bytes=len(data), sha256=sha(data), one_byte_over=-32602)
        require(not client.stderr(), "unexpected stderr")
    require(client.process.returncode == 0, "MCP shutdown")
    print(json.dumps(dict(boundaries=limits, rpc_count=client.counter, prior_sha256=LIMITS,
                          manifest_sha256=args.manifest_sha256, executed=False), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
