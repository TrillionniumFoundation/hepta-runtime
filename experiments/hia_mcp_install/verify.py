# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extract, install, move and verify the actual offline Linux package."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package import DERIVED, HERE, NAME, TOOLS, read, require, sha


def test(archive, work, helper, core, base, root, inventory, extra):
    from tools.hia_agent_native_transport import MCPStdio
    from replay import Session, LEDGER, SHARED, PRODUCTS, inventory as replay_v1, additional

    def run(command, expect=0):
        result = subprocess.run(command, env={"PATH": "", "LC_ALL": "C"}, input=b"",
                                cwd=work, capture_output=True, timeout=180)
        require(result.returncode == expect, (command[0].name, result.returncode, result.stderr[:100]))
        if expect:
            require(not result.stdout, "output on refusal")
        return result.stdout

    def check_config(path):
        current = {"command": str(path / "hia-mcp"), "args": []}
        config = json.loads(run([path / "config.sh", "--json"]))
        toml = tomllib.loads(run([path / "config.sh", "--toml"]).decode())
        require(config["mcpServers"]["hia"] == toml["mcp_servers"]["hia"] == current, "config")
        return config

    moved = work / '目录 B "moved" \\path'
    source = work / "目录 A"
    source.mkdir()
    # Copy the archive into another private directory before extraction.
    local = source / archive.name
    local.write_bytes(archive.read_bytes())
    subprocess.run(["/usr/bin/tar", "-xJf", local.name], cwd=source,
                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=True, timeout=30)
    extracted = source / NAME
    check_config(extracted)
    smoke = run([extracted / "selftest.sh"])
    require(smoke.endswith(b"HIA MCP offline check passed\n"), "unpacked self-test")
    first = work / '安装目录 "first"'
    install = [extracted / "install.sh", first]
    require(json.loads(run(install)) == check_config(first), "install configuration")
    run(install, 73)
    require(run([first / "selftest.sh"]) == smoke, "fresh install")
    first.rename(moved)
    check_config(moved)
    require(run([moved / "selftest.sh"]) == smoke, "moved install")
    home = moved / "session"
    launcher = moved / "hia-mcp"
    frozen = core.pins(core.HERE / "files.sha256", TOOLS)
    expected = json.loads(read(inventory / "observed.json"))
    require(expected["derived_manifest_sha256"] == DERIVED, "unknown source identity")
    cases = {"unpacked": True, "installed": True, "moved": True, "restart": True,
             "invalid_launch_argument_exit": 64, "existing_destination_exit": 73,
             "parallel_launch_exit": 75, "cwd_independent": True, "json_config": True,
             "toml_config": True, "smoke_lines": smoke.decode().splitlines()}
    run([launcher, "unused"], 64)
    with MCPStdio([str(launcher)], cwd=work, env={"PATH": ""}, timeout=140) as client:
        session = Session(client, home, helper, core, frozen, base)
        run([launcher], 75)
        if extra and extra[1] is None:
            from controls import exercise
            from replay import binding

            fixture = json.loads(read(extra[0], LEDGER).splitlines()[0])
            cases["controls"] = exercise(session, root, fixture, base, binding)
            require(cases["controls"] == expected["controls"], "control behavior changed")
        examples = {row["mode"]: row for row in session.desc["examples"]}
        previous = json.loads(read(base / "observed.json"))["matches_direct_cli"]
        digests = {}
        for mode, args in examples.items():
            ref = previous[mode.removeprefix("core-")]
            meta, _ = session.fetch(args, ref["bytes"], ref["sha256"])
            digests[mode] = meta["sha256"]
        cases["eight_modes"] = digests
        if extra and extra[1] is not None:
            ledger, products, nominal, shared = extra
            rows = [json.loads(line) for line in read(ledger, LEDGER).splitlines()]
            others = json.loads(read(products, PRODUCTS))["products"]
            raw = read(shared, SHARED)
            built, _ = session.fetch({"mode": "exec-wide", "source": raw.decode()},
                674002, frozen["emit"], compare=read(home / "bin/emit", frozen["emit"]))
            require(built == expected["shared"], "self-assembly differs")
            cases["shared"] = built
            v1 = replay_v1(session, root, rows, work)
            supplement = additional(session, root, rows, others, nominal, work)
            require(v1 == expected["inventory"] and supplement == expected["additional"], "inventory")
            cases.update(original_paths=v1["paths"], additional_paths=supplement["paths"],
                         aggregate_bytes=v1["artifact_bytes"] + supplement["artifact_bytes"],
                         original_receipts_sha256=v1["receipts_sha256"],
                         additional_receipts_sha256=supplement["receipts_sha256"])
        cases["client_requests"] = client.counter
        require(not client.stderr(), "unexpected diagnostics")
    require(client.process.returncode == 0 and not any((home / "scratch").iterdir()), "unclean EOF")
    for file, digest in frozen.items():
        read(home / "bin" / file, digest)
    require(run([moved / "selftest.sh"]) == smoke, "post-replay restart")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("archive", "work", "hepta-root"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    for key in ("ledger", "products", "nominal", "shared"):
        parser.add_argument("--" + key, type=Path)
    for key, project in (("inventory", "hia_text_inventory_mcp"), ("base", "hia_x64_mcp"),
                         ("core", "hia_core_mcp")):
        parser.add_argument("--" + key, type=Path, default=HERE.parent / project)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selectors")
    extra = (args.ledger, args.products, args.nominal, args.shared)
    require(all(extra) or not any(extra[1:]), "supply only a ledger, all four inventory inputs or none")
    archive = args.archive.resolve(strict=True)
    require(archive.name == NAME + ".tar.xz", "archive name")
    read(archive, args.sha256)
    root = args.hepta_root.resolve(strict=True)
    base = args.base.resolve(strict=True)
    inventory = args.inventory.resolve(strict=True)
    sys.path.insert(1, str(inventory))
    from stage import shared
    core = shared(args.core.resolve(strict=True))
    helper = core.shared(base)
    helper.read(root / "tools/hia_agent_native_transport.py", helper.CLIENT)
    sys.path.insert(2, str(root))
    work = args.work.resolve()
    os.umask(0o077)
    work.mkdir()
    cases = test(archive, work, helper, core, base, root, inventory, extra if args.ledger else None)
    print(json.dumps({"schema": "hepta.runtime.hia-install-test.v1", "archive_sha256": sha(read(archive)),
                      "artifact_execution": False, "production_registered": False, **cases},
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
