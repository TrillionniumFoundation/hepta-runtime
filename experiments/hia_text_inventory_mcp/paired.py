# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional second run. Submit the 441 pinned v2 spellings to one fresh MCP process."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage import DERIVED, HERE, require, sha, shared
from replay import LEDGER, Session, inputs


def spelling(source):
    # Same mechanical edits as Hepta's experiments/hia_v2_corpus/replay.py.
    # Check every transformed byte string against the existing v2 ledger
    # digest before sending it. No lowering or object generation here.
    from hepta.hia_agent_assembly import _BLOCK, _FUNCTION
    result, entry = [], None
    for raw in source.decode().splitlines(keepends=True):
        line = raw.strip()
        changed = line
        fn, block = _FUNCTION.fullmatch(line), _BLOCK.fullmatch(line)
        if line.startswith("hia-asm.v1 "):
            changed = line.replace("hia-asm.v1 ", "hia-asm.v2 ", 1)
        elif fn:
            entry = (fn.group(5), fn.group(2))
        elif block and block.groups() == entry and len(block.group(2)) > 1:
            changed = f"block {entry[0]}(*)"
        elif match := re.fullmatch(r'([^=]+) = const\(\) \{"value":(-?[0-9]+|true|false|null)\}', line):
            changed = f"{match[1]} = const {match[2]}"
        elif match := re.fullmatch(r'([^=]+) = call\(([^()]*)\) \{"function":"([A-Za-z_0-9]+)"\}', line):
            changed = f"{match[1]} = call {match[3]}({match[2]})"
        if line == "end":
            entry = None
        result.append(raw if changed == line else raw.replace(line, changed, 1))
    return "".join(result).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta-root", "work", "ledger"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--server-sha256", required=True)
    parser.add_argument("--base", type=Path, default=HERE.parent / "hia_x64_mcp")
    parser.add_argument("--core", type=Path, default=HERE.parent / "hia_core_mcp")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    work = args.work.resolve(strict=True)
    base = args.base.resolve(strict=True)
    root = args.hepta_root.resolve(strict=True)
    core = shared(args.core.resolve(strict=True))
    helper = core.shared(base)
    frozen = core.pins(core.HERE / "files.sha256", core.BUNDLE)
    home = work / "session"
    helper.read(home / "server", args.server_sha256)
    for name, digest in core.pins(HERE / "derived.sha256", DERIVED).items():
        helper.read(work / "src" / name, digest)
    helper.read(root / "tools/hia_agent_native_transport.py", helper.CLIENT)
    rows = [json.loads(line) for line in helper.read(args.ledger, LEDGER).splitlines()]
    require(len(rows) == len({row["path"] for row in rows}) == 441, "ledger cardinality")
    sys.path.insert(1, str(root))
    from tools.hia_agent_native_transport import MCPStdio

    pages, modes = Counter(), Counter()
    receipts = []
    with MCPStdio([str(home / "server")], cwd=work, env={"PATH": ""}, timeout=140) as client:
        session = Session(client, home, helper, core, frozen, base)
        start = client.counter
        for i, row in enumerate(rows, 1):
            raw = helper.read(root / row["path"], row["v1_sha256"])
            short = spelling(raw)
            require(sha(short) == row["v2_sha256"], "spelling mismatch " + row["path"])
            try:
                meta, _ = session.fetch(inputs(row, short), row["bytes"], row["sha256"])
            except Exception as exc:
                raise ValueError(row["path"]) from exc
            receipts.append({"path": row["path"], **meta})
            pages[meta["mode"]] += meta["pages"]
            modes[meta["mode"]] += 1
            if i % 25 == 0:
                print(f"Checked {i}/{len(rows)} v2 spellings", file=sys.stderr, flush=True)
        require(client.counter-start == sum(pages.values()) and not client.stderr(), "protocol")
    require(client.process.returncode == 0 and not any((home / "scratch").iterdir()), "unclean EOF")
    helper.read(home / "server", args.server_sha256)
    report = {
        "schema": "hepta.runtime.hia-inventory-v2.v1", "sessions": 1, "requests": client.counter,
        "derived_manifest_sha256": DERIVED, "toolchain_sha256": core.BUNDLE, "ledger_sha256": LEDGER,
        "assemblies": session.generation, "modes": modes, "pages": pages,
        "source_bytes": sum(r["source_bytes"] for r in receipts),
        "artifact_bytes": sum(r["bytes"] for r in receipts),
        "receipts_sha256": sha(json.dumps(receipts, sort_keys=True).encode()),
        "artifact_execution": False, "proof_generated": False,
    }
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
