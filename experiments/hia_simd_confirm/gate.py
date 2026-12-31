# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the order gate from the pinned HIA context gate. No execution of measured functions."""
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_simd_context"


def read(p, stamp):
    raw = p.read_bytes()
    if sha256(raw).hexdigest() != stamp:
        raise ValueError(str(p))
    return raw.decode("ascii")


def source():
    prior = read(BASE/"select.hepta.inc", "755dbcf7e5ce1310dc3c07cc8d42333a0f56b4c60bd9d8441a6b9621efa2397a")
    functions = re.split(r"(?=^fn f[0-9]+\()", prior.split("fn f4(")[0], flags=re.M)
    changes = json.loads(read(HERE/"selector.json", "87a2b85b9c00bb36594549efa48f5c9ba5cf6236ceb9137f77d5b1026ed1fe37"))
    for i, before, after in changes:
        if functions[i+1].count(before) != 1:
            raise ValueError(before)
        functions[i+1] = functions[i+1].replace(before, after)
    raw = "".join(functions)+read(HERE/"hold.hepta.inc", "dbaa53e43ae6bee3d9368a5743d69118a7b06b940b104e65dce87638f9fabe16")
    if sha256(raw.encode()).hexdigest() != "a6d6accf19a24873cd5e34fbe5a7b9e06a49946c7b4541275743039e7679dfdd":
        raise ValueError("selector")
    return raw


def main(root, out, split):
    os.umask(0o077)
    if out.exists():
        raise ValueError("new output directory required")
    with TemporaryDirectory(dir=out.parent) as temp:
        work = Path(temp)
        (work/"select.hepta.inc").write_text(source())
        (work/"build.json").write_text(read(HERE/"build.json", "482e1d5d7c11ddaa43f6400ab12baf2bcaa80ddabd73e176ac51f767244aaa81"))
        build = read(BASE/"build.py", "ebace165436b08d69c042c980ab073696d83be56b2fd635f543392e69898d15f").replace(
            "30e94ca8eb4c217e19d46ed5caf24f6a1c5bbe59fa1e5548013bbf89ca091d53",
            "482e1d5d7c11ddaa43f6400ab12baf2bcaa80ddabd73e176ac51f767244aaa81")
        (work/"build.py").write_text(build)
        subprocess.run([sys.executable, "-ISB", str(work/"build.py"), str(root), str(out)]+split,
                       check=True, timeout=100)
        if sys.platform == "darwin":
            (work/"caller.c").write_text(read(BASE/"caller.c", "338774ef2b935ee4a29cc46347b5811e275d989aaa6c87a426c9b15c47c8712c"))
            driver = read(BASE/"apple.py", "1860efd94da36068747ed83315847e447e4d603e48697d45a59a8ee23e914f20")
            driver = driver.replace("c3d1ec8fbc6ba567deb979e9415fb42d6bb2d822cc8d482b041495379f0abb28",
                                    "cc7a87674e516c5578b480c02c19b84b67c842de44bd5e2b079ce049da228c1f")
            driver = driver.replace("74308c7ff2ed14a0fba0c1b4fde1405f5b4860b96179031ca9afe8ac3d88d277",
                                    "96f68ca3553e681e93b83992438b9292587e174b36d7bfce729847609d6ad7c1")
            driver = driver.replace("69920", "36224")
            (work/"apple.py").write_text(driver)
            subprocess.run([sys.executable, "-ISB", str(work/"apple.py")], cwd=out, check=True, timeout=50)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[3:] not in ([], ["--split"]):
        raise SystemExit("gate.py HEPTA_ROOT NEW_DIR | MODULE_DIR NEW_DIR --split")
    main(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(), sys.argv[3:])
