# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend the reviewed static kit with the HBC0/HBC1 paths and a matching optional SDK."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
APP = "801f1099dc08ff2b0aa14096f44d7746830742720cd109782bf20c1bd176376e"
BUNDLE = "7970953e45c99fc40d93440c07898fc7fb3d107e15a5d56ef6b24fe3f338a709"
DERIVED = "c7c968e6b093417b6d579e71a032ba52adbe99ec9ab6bb6cf8582cd041db1999"
STATIC = "9366814e4e02e2deeeb96966e066ba2e6b7adfc85b90bdee8d0e8db237c8693f"
GUIDE = "b84782bd9609db5d84062305365dd7e3848c5e0fd97af961b8f889baa180a532"
PACKER = "cffbbb56be6fae0d4e5ba4dcce19af3d9b757f4d8e3385647d80567b63585c5b"
NAME = "hia-nominal-mcp-linux-x86_64"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def derive(roots, work):
    install, inventory, base, core, static, guide, runtime, hepta = roots
    require(sha256((static / "build.py").read_bytes()).hexdigest() == STATIC, "static adapter changed")
    sys.path.insert(0, str(static))
    import build

    prior, kit, source = work / "prior", work / "kit", work / "source"
    prior.mkdir()
    (kit / "guide").mkdir(parents=True)
    (source / "src").mkdir(parents=True)
    _, original = build.derive(install, inventory, base, core, prior)
    updates = {"package.py": "package.patch", "install.sh": "install.patch",
               "selftest.sh": "selftest.patch", "使用说明.md": "manual.patch"}
    for src in (prior / "kit").iterdir():
        dest = kit / src.name
        if src.name in updates:
            build.patch(src, dest, HERE / updates[src.name])
        else:
            dest.write_bytes(src.read_bytes())
    for name, sha in build.manifest(HERE / "guide.sha256", GUIDE).items():
        data = build.checked(guide / name, sha)
        dest = kit / "guide" / name
        if name == "portable.py":
            dest.write_bytes(data)
        else:
            build.patch(guide / name, dest, HERE / (name + ".patch"))
    for name, sha in build.manifest(HERE / "derived.sha256", DERIVED).items():
        src, dest = original / "src" / name, source / "src" / name
        if name == "files.sha256":
            dest.write_bytes(build.checked(HERE / name, BUNDLE))
        elif name in ("backend.rs", "tools.json"):
            build.patch(src, dest, HERE / (src.stem + ".patch"))
        elif name == "examples.json":
            examples = json.loads(src.read_bytes())
            for mode, stem in (("nominal-core", "partial_record"), ("nominal-elf", "generic_owned_enum")):
                raw = (hepta / "examples/hia_program" / (stem + ".hepta")).read_bytes()
                examples.append(dict(mode=mode, source=raw.decode()))
            dest.write_text(json.dumps(examples, sort_keys=True, indent=2) + "\n")
        else:
            dest.write_bytes(build.checked(src, sha))
        build.checked(dest, sha)
    return build.load(kit / "package.py", PACKER), source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name, folder in (("install", "hia_mcp_install"), ("inventory", "hia_text_inventory_mcp"),
                         ("base", "hia_x64_mcp"), ("core", "hia_core_mcp"),
                         ("static", "hia_static_mcp"), ("guide", "hia_agent_guide")):
        parser.add_argument("--" + name, type=Path, default=HERE.parent / folder)
    for key in ("runtime-root", "hepta-root", "tool", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    roots = [p.resolve(strict=True) for p in (args.install, args.inventory, args.base, args.core,
                                              args.static, args.guide, args.runtime_root, args.hepta_root)]
    runtime, hepta = roots[-2:]
    tool = args.tool.resolve(strict=True)
    require(not args.tool.is_symlink() and sha256(tool.read_bytes()).hexdigest() == APP, "HIA program changed")
    work = args.work.resolve()
    require(not any(d in work.parents for d in (HERE, *roots, tool.parent)), "use separate scratch")
    os.umask(0o077)
    work.mkdir()
    kit, source = derive(roots, work)
    require((kit.NAME, kit.TOOLS, kit.DERIVED) == (NAME, BUNDLE, DERIVED), "kit drift")
    binary, metadata = kit.compile_server(source, runtime, work / "build", HERE)
    (work / "commands").mkdir()
    kit.put(work / "commands/hia-complete", kit.read(tool, APP), 0o500)
    report = kit.package(source, work / "commands", hepta, binary, metadata, work / "dist")
    report.update(assembler_sha256=APP, assembler_bytes=tool.stat().st_size)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
