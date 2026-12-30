# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reassemble the original or paired corpus over an installed, pinned MCP connection."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
INVENTORY = {"replay.py": "c07f359e1110269fafab1a65a1d0b2cf3cd1514cd761b206e84a89085ade9108",
             "paired.py": "687fc6fa4a38fd112d75e89dd9a0b813617411600bbc9b4d0be8c6ed4679cfc2",
             "stage.py": "ecd89f418e018347306958a7028eac10404ff0c673dde9c8e620ab44ee185b58"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, pin):
    data = path.read_bytes()
    require(not path.is_symlink() and sha256(data).hexdigest() == pin, "input changed: " + path.name)
    return data


def authorize(home, manifest):
    checked(home / "SHA256SUMS", manifest)
    subprocess.run(["/usr/bin/sha256sum", "--strict", "--quiet", "-c", "SHA256SUMS"], check=True, cwd=home)
    sys.path.insert(0, str(home / "guide"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("install", "hepta-root", "ledger", "products"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--inventory", type=Path, default=HERE.parent / "hia_text_inventory_mcp")
    parser.add_argument("--suite", choices=("original", "paired"), required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    home, root = (p.resolve(strict=True) for p in (args.install, args.hepta_root))
    for name, digest in INVENTORY.items():
        checked(args.inventory / name, digest)
    authorize(home, args.manifest_sha256)
    from run import Client, Guide

    sys.path[:0] = [str(args.inventory.resolve()), str(root)]
    from paired import spelling
    from replay import LEDGER, PRODUCTS, inputs

    rows = [json.loads(line) for line in checked(args.ledger, LEDGER).splitlines()]
    products = json.loads(checked(args.products, PRODUCTS))["products"]
    require(len(rows) == 441 and len(products) == 61 and len({r["path"] for r in rows + products}) == 502,
            "source cardinality")
    paired = args.suite == "paired"
    if not paired:
        rows.extend(products)
    pages, counts = Counter(), Counter()
    total, receipts = 0, sha256()
    with Client(home) as client:
        guide = Guide(client.rpc)
        start = client.count
        for i, row in enumerate(rows, 1):
            path = row["path"]
            if "profile" not in row:
                raw = checked(root / path, row["v1_sha256"])
                if paired:
                    raw = spelling(raw)
                    require(sha256(raw).hexdigest() == row["v2_sha256"], "v2 spelling: " + path)
                request = inputs(row, raw)
            else:
                raw = checked(root / path, row["source_sha256"])
                entry, *cmd = row["command"]
                request = inputs({"command": cmd}, raw)
                if row["profile"].startswith("hepta.hia.composite."):
                    require(cmd == ["elf"], "unexpected nominal ABI")
                    request["mode"] = "nominal-elf"
                elif entry == "hia-json-core":
                    request["mode"] = "core-" + request["mode"]
            meta, artifact = guide.assemble(request)
            require(artifact is not None and len(artifact) == row["bytes"]
                    and meta["sha256"] == row["sha256"], "artifact mismatch: " + path)
            mode = meta["mode"]
            pages[mode] += meta["pages"]
            counts[mode] += 1
            total += len(artifact)
            receipts.update(json.dumps([path, mode, meta["source_sha256"], meta["sha256"],
                                        len(artifact), meta["pages"]], separators=(",", ":")).encode() + b"\n")
            if i % 50 == 0:
                print(args.suite, i, file=sys.stderr, flush=True)
        require(client.count - start == sum(pages.values()), "unexpected extra RPCs")
        require(counts["nominal-elf"] == (0 if paired else 5), "nominal coverage")
    report = dict(suite=args.suite, assemblies=len(rows), direct_sources=len(rows), host_lowered=0,
                  counts=counts, total_pages=sum(pages.values()), pages=pages,
                  artifact_bytes=total, rpc_count=client.count, receipts_sha256=receipts.hexdigest(),
                  manifest_sha256=args.manifest_sha256, assembler_sha256=guide.describe()["assembler_sha256"],
                  ledger_sha256=LEDGER, products_sha256=PRODUCTS, executed=False)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
