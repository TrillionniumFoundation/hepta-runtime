"""Reproduce the evidence bundle in a fresh directory, without an LLM or GPU.

Requires git and uv. Downloads only official pinned source/artifacts and pinned
CPU packages. Existing work directories are refused, never overwritten.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE / "weightcode_scan_reproduction"
ENV = HERE / "weightcode_gradient_env"
COMMIT = "297c24db4b63c09a78d3552ac5f90865eaf95c9a"


def run(argv, cwd=HERE):
    print("RUN", json.dumps(argv), flush=True)
    subprocess.run(argv, cwd=cwd, check=True)


def main():
    if REPO.exists() or ENV.exists():
        raise SystemExit("Use a fresh extracted bundle directory: work directories already exist; nothing was deleted.")
    sums = json.loads((HERE / "SHA256SUMS.json").read_text())
    for relative, expected in sums.items():
        actual = hashlib.sha256((HERE / relative).read_bytes()).hexdigest()
        if actual != expected:
            raise SystemExit(f"Evidence file hash mismatch: {relative}")
    run(["git", "clone", "https://github.com/Gen-Verse/WeightCode.git", str(REPO)])
    run(["git", "checkout", "--detach", COMMIT], REPO)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    if actual != COMMIT:
        raise SystemExit("Source revision mismatch")
    run(["uv", "sync", "--locked"], REPO)
    run(["uv", "run", "weightcode", "reproduce", "scan"], REPO)
    # The supplementary scripts use the original run's fixed path for its
    # already-verified deterministic patch. Preserve that input exactly.
    patch_dest = REPO / "out/scan/runs/20261214T011755.281585Z/replay/patch"
    shutil.copytree(HERE / "official/derived_patch", patch_dest)
    run([str(REPO / ".venv/bin/python"), str(HERE / "wsp_scan_ablation.py")], REPO)
    run(["uv", "venv", "--python", "3.12", str(ENV)])
    run(["uv", "pip", "install", "--python", str(ENV / "bin/python"),
         "--index-url", "https://download.pytorch.org/whl/cpu", "-r", str(HERE / "weightcode_gradient_requirements.txt")])
    run([str(ENV / "bin/python"), str(HERE / "wsp_scan_gradient.py")], REPO)
    run([str(REPO / ".venv/bin/python"), str(HERE / "wsp_scan_split_audit.py")], REPO)
    print("Complete. Inspect weightcode_scan_reproduction/out/{scan,scan_ablations,scan_gradients}.", flush=True)


if __name__ == "__main__":
    main()
