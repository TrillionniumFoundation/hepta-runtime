# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify the installed fused assembler over one live MCP session."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import (APP, BUNDLE, DERIVED, HERE, NAME, checked, digest, load, manifest, patch, require)

INVENTORY = "963dca2a63d715d3500a1f7aa7aa93ea3e283b0ec41b6c368f1d9aaa0711d891"
REPLAY = "864a3001f19fd25ee8c5c39a8fd69b416c9ad657c57f40608fcc7db62b8ca5b0"
BASE = "78010d597e4c4f4f3a2b6e8e625a84e84d29233ff404b4e1b0cbb93da66b1115"


def run(work, command, expect=0):
    result = subprocess.run(command, cwd=work, input=b"", env={"PATH": "", "LC_ALL": "C"},
                            capture_output=True, timeout=180)
    require(result.returncode == expect, (command[0].name, result.returncode, result.stderr[:100]))
    if expect:
        require(not result.stdout, "unexpected output")
    return result.stdout


def install(archive, sha, work):
    require(archive.name == NAME + ".tar.xz", "archive name")
    local = work / archive.name
    local.write_bytes(checked(archive, sha))
    subprocess.run(["/usr/bin/tar", "-xJf", local.name], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                   cwd=work, check=True, timeout=30)
    package = work / NAME
    smoke = run(work, [package / "selftest.sh"])
    require(smoke.endswith(b"HIA MCP offline check passed\n"), "unpacked self-test")
    first = work / "安装 A"
    command = [package / "install.sh", first]
    config = json.loads(run(work, command))
    require(config["mcpServers"]["hia"] == {"command": str(first / "hia-mcp"), "args": []}, "install")
    run(work, command, 73)
    moved = work / '目录 B "moved" \\path'
    first.rename(moved)
    config = json.loads(run(work, [moved / "config.sh", "--json"]))
    toml = tomllib.loads(run(work, [moved / "config.sh", "--toml"]).decode())
    require(config["mcpServers"]["hia"] == toml["mcp_servers"]["hia"]
            == {"command": str(moved / "hia-mcp"), "args": []}, "moved configuration")
    checked(moved / "session/bin/hia-all", APP)
    require([p.name for p in (moved / "session/bin").iterdir()] == ["hia-all"], "unexpected files")
    run(work, [moved / "hia-mcp", "invalid"], 64)
    return moved, smoke


def probes(session, replay, rows, products, root, shared, base, reference):
    from controls import exercise
    from tools.hia_agent_native_transport import QualificationFailure
    prior = exercise(session, root, rows[0], base, replay.binding)
    require(prior == reference["controls"], "old controls changed")
    examples = {r["mode"]: r for r in session.desc["examples"]}
    answers = json.loads(checked(base / "observed.json", BASE))["matches_direct_cli"]
    require(len(examples) == 8, "example count")
    results = {}
    for mode, args in examples.items():
        ref = answers[mode.removeprefix("core-")]
        results[mode], _ = session.fetch(args, ref["bytes"], ref["sha256"])
    rejected = {}

    def refuse(label, mode, source):
        reason = "core_admission_or_assembly_refused" if mode.startswith("core-") else "source_or_mode_rejected"
        args = dict(examples[mode], source=source)
        actual = session.call(replay.ASSEMBLE, args, reject=True)
        require(actual == {"status": "rejected", "reason": reason}, label)
        rejected[label] = reason

    # The mode, never a caller-provided wire header, owns dispatch.
    for label, mode, prefix, source in [
        ("client_json", "elf", "HBJ1", "core-elf"),
        ("client_v6", "elf", "HBV1", "v6-elf"),
        ("client_bounded", "flat", "HBR1", "flat"),
        ("nested_core", "core-elf", "HBJ1", "core-elf"),
        ("wrong_flat", "flat", "", "elf"),
        ("wrong_exec", "exec-wide", "", "flat"),
        ("wrong_object", "elf", "", "exec-wide"),
    ]:
        refuse(label, mode, prefix + examples[source]["source"])
    for product in products:
        if product["profile"].startswith("hepta.hia.composite."):
            raw = checked(root / product["path"], product["source_sha256"])
            refuse("unlowered_" + Path(product["path"]).stem, "core-elf", raw.decode())

    bad = {"name": replay.ASSEMBLE, "arguments": {"mode": "v6-elf", "source": " " * (1048576 - 3)}}
    try:
        session.c.rpc("tools/call", bad)
    except QualificationFailure:
        response = session.c.protocol_records[-1]["response"]
        require(response["error"]["code"] == -32602 and "result" not in response, "HBV1 bound")
        session.c.protocol_records.clear()
        rejected["HBV1_oversize"] = -32602
    else:
        raise ValueError("HBV1 framing limit ignored")
    raw = checked(shared, replay.SHARED)
    ref = reference["shared"]
    built, _ = session.fetch({"mode": "exec-wide", "source": raw.decode()}, ref["bytes"], ref["sha256"])
    require(built == ref, "shared assembler")
    return dict(controls=prior, fused_refusals=rejected, examples=results, shared=built)


def spellings(session, replay, root, rows, reference):
    from paired import spelling
    receipts = []
    before = session.c.counter
    for i, row in enumerate(rows, 1):
        raw = checked(root / row["path"], row["v1_sha256"])
        short = spelling(raw)
        require(digest(short) == row["v2_sha256"], "alternate spelling " + row["path"])
        meta, _ = session.fetch(replay.inputs(row, short), row["bytes"], row["sha256"])
        receipts.append({"path": row["path"], **meta})
        if i % 25 == 0:
            print(f"Checked {i}/{len(rows)} v2 spellings", file=sys.stderr, flush=True)
    result = dict(assemblies=len(receipts), artifact_bytes=sum(r["bytes"] for r in receipts),
                  source_bytes=sum(r["source_bytes"] for r in receipts),
                  receipts_sha256=digest(json.dumps(receipts, sort_keys=True).encode()))
    require(all(result[key] == reference[key] for key in result), "alternate spelling mismatch")
    result["pages"] = session.c.counter - before
    require(result["pages"] == sum(reference["pages"].values()), "page count")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("archive", "work", "hepta-root", "ledger", "products", "nominal", "shared"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--run", choices=("quick", "full", "v1", "v2", "limits"), default="quick")
    for name, folder in (("inventory", "hia_text_inventory_mcp"), ("base", "hia_x64_mcp"),
                         ("core", "hia_core_mcp")):
        parser.add_argument("--" + name, type=Path, default=HERE.parent / folder)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selectors")
    work = args.work.resolve()
    os.umask(0o077)
    work.mkdir()
    root, inventory, base = [p.resolve(strict=True) for p in (args.hepta_root, args.inventory, args.base)]
    for name, sha in manifest("inventory.sha256", INVENTORY).items():
        checked(inventory / name, sha)
    sys.path[1:1] = [str(inventory), str(root)]
    from stage import shared
    core = shared(args.core.resolve(strict=True))
    helper = core.shared(base)
    checked(root / "tools/hia_agent_native_transport.py", helper.CLIENT)
    from tools.hia_agent_native_transport import MCPStdio
    patch(inventory / "replay.py", work / "replay.py", "replay.patch")
    replay = load(work / "replay.py", REPLAY)
    expected = json.loads((inventory / "observed.json").read_bytes())
    rows = [json.loads(line) for line in checked(args.ledger, replay.LEDGER).splitlines()]
    products = json.loads(checked(args.products, replay.PRODUCTS))["products"]
    moved, smoke = install(args.archive.resolve(strict=True), args.sha256, work)
    home = moved / "session"
    launcher = moved / "hia-mcp"
    report = dict(schema="hepta.runtime.hia-static-mcp.v1", run=args.run, archive_sha256=args.sha256,
                  installed_and_relocated=True, restarted=True, empty_path=True,
                  toolchain_sha256=BUNDLE, entrypoint_sha256=APP, derived_manifest_sha256=DERIVED,
                  artifact_execution=False, production_registered=False, smoke_lines=smoke.decode().splitlines())
    with MCPStdio([str(launcher)], cwd=work, env={"PATH": ""}, timeout=140) as client:
        session = replay.Session(client, home, helper, BUNDLE, {"hia-all": APP},
                                 manifest("derived.sha256", DERIVED)["tools.json"])
        run(work, [launcher], 75)
        report.update(probes(session, replay, rows, products, root, args.shared, base, expected))
        supplement = replay.additional(session, root, rows, products, args.nominal, work)
        require(supplement == expected["additional"], "61-item supplement")
        report["additional"] = supplement
        if args.run == "limits":
            from boundaries import exercise
            report["boundaries"] = exercise(session, replay, rows, root, report["examples"])
        if args.run in ("full", "v1"):
            original = replay.inventory(session, root, rows, work)
            require(original == expected["inventory"], "441-item inventory")
            report["inventory"] = original
        if args.run in ("full", "v2"):
            paired = json.loads((inventory / "paired.json").read_bytes())
            report["paired"] = spellings(session, replay, root, rows, paired)
        report.update(client_requests=client.counter, assemblies=session.generation)
        require(not client.stderr(), "unexpected diagnostics")
    require(client.process.returncode == 0 and run(work, [moved / "selftest.sh"]) == smoke, "restart")
    checked(home / "bin/hia-all", APP)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
