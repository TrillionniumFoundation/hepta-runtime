#!/usr/bin/env python3
"""Fetch the real pinned dependency closure without a full repository checkout.

The checkout is ignored by git and must remain unmodified. This script changes
only this qualification's deps/hepta-private-ci directory, never a user checkout.
"""
from pathlib import Path
import subprocess

PIN = "ec70fb3a26f3639112c0467bbd89fc0006bdef36"
URL = "https://github.com/TrillionniumFoundation/hepta-private-ci.git"
PATHS = [
    "codex-rs/hepta-intelligence-eval",
    "codex-rs/hepta-learning-ledger",
    "codex-rs/hepta-types",
    "codex-rs/hepta-intuition",
    "codex-rs/hepta-memory-retrieval",
    "codex-rs/hepta-cognitive-types",
    "codex-rs/utils/path-utils",
    "codex-rs/utils/absolute-path",
    "codex-rs/third_party/getrandom-0.2.17",
]


def run(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def main():
    directory = Path(__file__).resolve().parent / "deps" / "hepta-private-ci"
    if directory.exists():
        if run(directory, "rev-parse", "HEAD") != PIN:
            raise SystemExit("Existing dependency checkout has a different commit; refusing to modify it")
        if run(directory, "status", "--porcelain", "--untracked-files=all"):
            raise SystemExit("Existing dependency checkout is not clean; refusing to modify it")
        if run(directory, "remote", "get-url", "origin") != URL:
            raise SystemExit("Existing dependency checkout has a different origin")
        print(f"Verified existing unmodified dependency checkout at {PIN}")
        return
    directory.mkdir(parents=True, exist_ok=False)
    run(directory, "init")
    run(directory, "remote", "add", "origin", URL)
    run(directory, "config", "remote.origin.promisor", "true")
    run(directory, "config", "remote.origin.partialclonefilter", "blob:none")
    run(directory, "fetch", "--depth=1", "--filter=blob:none", "origin", PIN)
    run(directory, "sparse-checkout", "init", "--cone")
    run(directory, "sparse-checkout", "set", *PATHS)
    run(directory, "checkout", "--detach", PIN)
    if run(directory, "rev-parse", "HEAD") != PIN:
        raise SystemExit("Unexpected dependency commit")
    if run(directory, "status", "--porcelain", "--untracked-files=all"):
        raise SystemExit("Dependency checkout is unexpectedly modified")
    print(f"Prepared unmodified sparse dependency checkout at {PIN}")


if __name__ == "__main__":
    main()
