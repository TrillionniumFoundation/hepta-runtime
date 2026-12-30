# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install a separate MCP application from a verified paired stage and portable-flow HIA."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PAIRED_STAGE = "0595415576542db3d4ed131e36adfc6968686922ad072a31c3edbbcc88de27ba"
ADDED = {
    "baseline.py":"ff83d473337c5447d1a997e1b95f6ee3ee189ed7527affb8b2d8f8db5be28e6b",
    "baseline_read.py":"fb278c3edfc53dc4bd95413b6031ff0e503646f00904560e4e6b83960edfdd4e",
    "baseline_server.py":"3c4812056476579e8fdf3257adfb6becd46f56ae296e9a23d81097d2c35a13c3",
    "hia-flow":"ca17f062954162f563f91c798c7a85ee2d3436aade790a2af34339f6572c708a",
}


def checked(path, pin):
    if not path.is_file() or path.is_symlink():
        raise ValueError(path.name)
    data = path.read_bytes()
    if sha256(data).hexdigest() != pin:
        raise ValueError("different " + path.name)
    return data


def server(original):
    source = original.decode()
    changes = [
        ("from paired import paths,", "from baseline import BaselineRefusal, paths,"),
        ('"ARM has no baseline. NoUpdate contains no artifact. Preserve the original."',
         '"KeepBaseline returns the target baseline. On any error retain the caller original."'),
        ('"x86-64 requires improvement over the baseline. AArch64 ranks only its "\n'
         '                        "eligible plans. max_text limits target .text bytes. Ties keep the first."',
         '"Strict improvement over the ordinary target baseline. Ties keep the first. "\n'
         '                        "max_text limits replacement .text only. Incumbents are exempt."'),
        ("no spills.", "no register-plan spills. ARM baseline needs the portable flow subset and 576 stack bytes."),
        ("hia-paired-register", "hia-register-arm-baseline"),
        ("except NativeRefusal:", 'except BaselineRefusal:\n'
         '            return tool(dict(status="rejected",reason="baseline_unverified",installed=False),True)\n'
         '        except NativeRefusal:'),
    ]
    for old, new in changes:
        if source.count(old) != 1:
            raise ValueError("unexpected paired MCP source")
        source = source.replace(old, new)
    compile(source, "baseline_server.py", "exec")
    return source.encode()


def previous(directory):
    path = directory/"stage.py"
    body = checked(path, PAIRED_STAGE)
    namespace = {"__file__":str(path), "__name__":"paired_stage"}
    exec(compile(body, str(path), "exec"), namespace)
    return namespace["BASE"] | namespace["ARM"] | namespace["ADDED"]


def verify(home, directory):
    for name, pin in (previous(directory) | ADDED).items():
        checked(home/name, pin)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("paired", "paired-source", "flow", "out"):
        p.add_argument("--"+flag, type=Path, required=True)
    args = p.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python3 -IB")
    data = {k:checked(args.paired/k,v) for k,v in previous(args.paired_source).items()}
    for name in ("baseline.py", "baseline_read.py"):
        data[name] = checked(HERE/name, ADDED[name])
    data["hia-flow"] = checked(args.flow, ADDED["hia-flow"])
    data["baseline_server.py"] = server(data["paired_server.py"])
    if sha256(data["baseline_server.py"]).hexdigest() != ADDED["baseline_server.py"]:
        raise ValueError("unexpected MCP application")
    os.umask(0o077)
    out = args.out.resolve()
    if any(src.resolve() in out.parents for src in (HERE, args.paired, args.paired_source, args.flow.parent)):
        raise ValueError("separate output directory")
    out.mkdir(mode=0o700)
    for name, raw in data.items():
        target = out/name
        with target.open("xb") as f:
            f.write(raw)
        target.chmod(0o500 if name.startswith("hia-") else 0o400)
    verify(out, args.paired_source)
    print(json.dumps(ADDED, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
