# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare the one-program stdio adapter and assemble its offline kit."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
APP = "21b29fee067e4f9b6d88c1f8a52c8a2396fcc11919a80e11f541aaa3832d1cdc"
BUNDLE = "0814b87b036a8aedd4a5e95dcc4bf589ef4266dd60b5cb000bd2871cd03672a9"
DERIVED = "04c20c434d36419d0c93c3e142b67bbed42591db12191299c29750b898e04fec"
INSTALL = "e074b255c6f83e74052e9e27e224c4043bb588fbcdb6e40062bbbcc6f4519e5b"
PACKER = "d066f0e9e1d927e0d12c237148ecef924525e407119ec5797e0d8a117d9774d0"
NAME = "hia-static-mcp-linux-x86_64"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def checked(path, sha):
    require(path.is_file() and not path.is_symlink(), "missing regular file " + path.name)
    raw = path.read_bytes()
    require(digest(raw) == sha, "input changed " + path.name)
    return raw


def manifest(file, sha):
    return dict(line.split()[::-1] for line in checked(HERE / file, sha).decode().splitlines())


def load(path, sha):
    checked(path, sha)
    spec = importlib.util.spec_from_file_location("hia_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def patch(original, output, delta):
    subprocess.run(["/usr/bin/patch", "--batch", "--silent", "--fuzz=0", "-o", output, original],
                   input=(HERE / delta).read_bytes(), cwd=output.parent, timeout=10, check=True)


def derive(install, inventory, base, core, work):
    kit, original, source = work / "kit", work / "original", work / "source"
    kit.mkdir()
    (source / "src").mkdir(parents=True)
    pins = manifest("install.sha256", INSTALL)
    updates = {"package.py": "package.patch", "install.sh": "install.patch",
               "selftest.sh": "selftest.patch", "使用说明.md": "manual.patch"}
    for name, sha in pins.items():
        data = checked(install / name, sha)
        if name in updates:
            patch(install / name, kit / name, updates[name])
        else:
            (kit / name).write_bytes(data)
    prior = load(install / "package.py", pins["package.py"])
    prior.derive(inventory, core, base, original)
    for name, sha in manifest("derived.sha256", DERIVED).items():
        src, dest = original / "src" / name, source / "src" / name
        if name == "files.sha256":
            dest.write_bytes(checked(HERE / name, BUNDLE))
        elif name in ("backend.rs", "cache.rs", "tools.json"):
            patch(src, dest, src.stem + ".patch")
        else:
            dest.write_bytes(checked(src, sha))
        checked(dest, sha)
    return load(kit / "package.py", PACKER), source


def siblings(parser):
    for name, folder in (("install", "hia_mcp_install"), ("inventory", "hia_text_inventory_mcp"),
                         ("base", "hia_x64_mcp"), ("core", "hia_core_mcp")):
        parser.add_argument("--" + name, type=Path, default=HERE.parent / folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    siblings(parser)
    for key in ("runtime-root", "hepta-root", "tool", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    roots = [p.resolve(strict=True) for p in (args.install, args.inventory, args.base, args.core,
                                              args.runtime_root, args.hepta_root)]
    install, inventory, base, core, runtime, hepta = roots
    tool = args.tool.resolve(strict=True)
    require(tool.name == "hia-all" and not args.tool.is_symlink(), "expected hia-all")
    checked(tool, APP)
    work = args.work.resolve()
    require(not any(d in work.parents for d in (HERE, *roots, tool.parent)), "use separate scratch")
    os.umask(0o077)
    work.mkdir()
    kit, source = derive(install, inventory, base, core, work)
    require((kit.NAME, kit.TOOLS, kit.DERIVED) == (NAME, BUNDLE, DERIVED), "kit drift")
    binary, metadata = kit.compile_server(source, runtime, work / "build", HERE)
    report = kit.package(source, tool.parent, hepta, binary, metadata, work / "dist")
    report.update(assembler_sha256=APP, assembler_bytes=tool.stat().st_size)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
