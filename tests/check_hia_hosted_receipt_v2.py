#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual verifier and reject changes on a disposable private copy."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


PROGRAM = Path(__file__).resolve().with_name("hia_hosted_receipt_v2.py")
m = runpy.run_path(str(PROGRAM))
require, wire, digest = (m[key] for key in ("require", "wire", "digest"))


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    start = time.monotonic()
    os.umask(0o077)
    cli = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("root", "work", "compiler", "builder", "ledger"):
        cli.add_argument("--" + name, required=True, type=Path)
    cli.add_argument("--expected", required=True)
    args = cli.parse_args()
    raw = m["capture"](args.root / "inventory.json", 0o400, args.expected)
    approved = json.loads(raw)
    original = args.root / "private"
    original_inventory = m["inventory"](original, approved["collection"])
    require(original_inventory[1] == approved["inventory"], "original inventory differs")
    require(args.work.is_absolute() and args.work.resolve(strict=True) == args.work
            and not args.work.is_relative_to(args.root), "separate temporary workspace required")
    tests = []

    def refusal(name, call):
        try:
            call()
        except (ValueError, FileNotFoundError):
            tests.append(name)
        else:
            raise ValueError("expected refusal for " + name)

    command = [sys.executable, "-IB", PROGRAM, "verify", "--compiler", args.compiler, "--builder", args.builder,
               "--ledger", args.ledger, "--root", args.root, "--expected", args.expected]
    result = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=150)
    require(result.returncode == 0 and not result.stderr, "positive verification failed")
    report = json.loads(result.stdout)
    require(report["status"] == "PASS" and report["changed_frames_refused"] == 1144
            and report["native_v1_refused_hosted"] is True and not report["production_activated"],
            "incomplete verification")
    bad_pin = ("f" if args.expected[0] != "f" else "e") + args.expected[1:]
    result = subprocess.run([*command[:-1], bad_pin], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
    require(result.returncode != 0 and not result.stdout and b"explicit input pin differs" in result.stderr,
            "explicit certificate pin was ignored")
    tests.append("wrong external inventory digest")
    with TemporaryDirectory(dir=args.work) as temp:
        base = Path(temp)
        shutil.copy2(args.root / "inventory.json", base / "inventory.json")
        duplicate = base / "private"
        shutil.copytree(original, duplicate)
        collection = approved["collection"]
        check = lambda: m["inventory"](duplicate, collection)
        require(check() == original_inventory, "disposable copy differs")
        args.root = base
        refusal("receipt relocated with identical contents", lambda: m["verify"](args))
        refusal("wrong archive pin", lambda: m["inventory"](duplicate, bad_pin))
        package = duplicate / "worker.hiapack"
        tree = duplicate / "installed"
        member = tree / "hepta" / "hia_agent_worker.py"
        helper = duplicate / "depot" / collection / "worker-bundle.json"
        for path in (member, helper, package, duplicate / "install"):
            raw_before, mode = path.read_bytes(), path.stat().st_mode & 0o777
            path.chmod(0o600)
            refusal(path.name + " mutable permission", check)
            path.write_bytes(raw_before[:-1] + bytes([raw_before[-1] ^ 1]))
            path.chmod(mode)
            refusal(path.name + " changed final byte", check)
            path.chmod(0o600)
            path.write_bytes(raw_before)
            path.chmod(mode)
        alias = tree / "alias"
        alias.symlink_to(member)
        refusal("unlisted symlink", check)
        alias.unlink()
        alias.mkdir()
        refusal("unlisted directory", check)
        alias.rmdir()
        alias.write_bytes(b"extra")
        refusal("unlisted file", check)
        alias.unlink()
        alias = base / "extra-link"
        alias.hardlink_to(member)
        refusal("multiple links", check)
        alias.unlink()
        member.rename(alias)
        refusal("missing wheel module", check)
        member.symlink_to(alias)
        refusal("linked wheel module", check)
        member.unlink()
        alias.rename(member)
        require(check() == original_inventory, "disposable copy did not restore")
    require(m["inventory"](original, approved["collection"]) == original_inventory, "original changed")
    print(json.dumps(dict(schema="hepta.audit.hosted-worker-inventory-controls.v2", verify=report,
                          refused=tests, original_inventory_unchanged=True, elapsed_seconds=time.monotonic() - start),
                     sort_keys=True))


if __name__ == "__main__":
    main()
