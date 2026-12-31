# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the prior cold build and Apple adapter, binding the new emitter and caller."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"hia_u8_leaf"


def reuse(name, digest, replacements):
    data = (PREV/name).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(name)
    text = data.decode("ascii")
    for before, after in replacements:
        if before not in text:
            raise ValueError(before)
        text = text.replace(before, after)
    # Only the two pinned local build scripts are adapted. Inputs are not Python source.
    scope = {"__name__": "cross_emitter", "__file__": str(HERE/name)}
    exec(compile(text, name, "exec"), scope)
    return scope


def cold():
    return reuse("build.py", "7e7e13a63a2fd1ade9c9c51cedba782e0bb60f760dfb1bcb68a876ed7f092840", [
        ("f6e100d7da3a3321eb34ced03e259614d1777a510c3ca82df376494fd638604c",
         "fa1925fa567510f6928a8b359a16f41d1e86f3a8b12e0702da5b23a436e0d776"),
    ])["build"]


def apple():
    return reuse("apple.py", "4eed0a6f2cc4496821d199b6890bd73b1216093aa2fd89e798ce2065d21efa76", [
        ("c11c5cdbe4fe3c3f12792f78a8b1333bbfdff89008590897a0067b03c785b057",
         "4766ef098032227b13e3eaf3bf53c85f849de26aaeedfb6868c9e51b7d17c627"),
        ("94dbfaf23eb39d07682be43a9065172dc5753abdb090187d299d4ccefb79b41d",
         "db9e5b6d9e119a141a321dcc79c3416c36566ae4bb52a297aeba35bc2fb926c2"),
        ("cdb6f840e54283eef5349da74c836ca777123057d0b33b6f171e0ea2db891b5b",
         "82c78bb69193a6fcf9fc14908d7cc6da8198bf4f7e95ef6dff0b5d1a0b17426c"),
        ("12000", "13732"),
    ])["main"]()


if __name__ == "__main__":
    if sys.argv[1:] == ["apple"]:
        apple()
    elif len(sys.argv) == 3 or (len(sys.argv) == 4 and sys.argv[3] == "--split"):
        cold()(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(), len(sys.argv) == 4)
    else:
        raise SystemExit("build.py HEPTA NEW_DIRECTORY | MODULES NEW_DIRECTORY --split | apple")
