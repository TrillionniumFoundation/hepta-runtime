# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the existing Hepta download, archive and binary checks with Std imports."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


def install(source, dest):
    # The default small dependency list omits the umbrella Std module.
    # Extend only the private copy, using only members of the locked release.
    with TemporaryDirectory(prefix="hia-lean-") as work:
        root = Path(work)
        (root / "formal").mkdir()
        (root / "tools").mkdir()
        script = root / "tools/install_hia_proof_checker.py"
        lock_path = root / "formal/toolchain-lock.json"
        shutil.copyfile(source / "formal/toolchain-lock.json", lock_path)
        shutil.copyfile(source / "tools/install_hia_proof_checker.py", script)
        spec = importlib.util.spec_from_file_location("hepta_lean", script)
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)
        lock = json.loads(lock_path.read_bytes())
        archive = root / "release.tar.zst"
        installer._download_archive(lock["url"], archive)
        if installer.digest(archive) != lock["archive_sha256"] or lock["version"] != "4.19.0":
            raise ValueError("checker release identity")
        prefix = "lean-4.19.0-linux/lib/lean/"
        entries = subprocess.check_output(["tar", "--zstd", "-tf", archive], text=True)
        extra = {s[len(prefix):] for s in entries.splitlines()
                 if s.startswith(prefix) and s.endswith(".olean")}
        if "Std.olean" not in extra:
            raise ValueError("missing Std")
        deps = Path("formal/proof-dependencies.txt")
        original = (source / deps).read_text().splitlines()
        (root / deps).write_text("\n".join(sorted(set(original) | extra)) + "\n")
        print(installer.install(dest, archive=archive))


if __name__ == "__main__":
    install(*map(Path, sys.argv[1:]))
