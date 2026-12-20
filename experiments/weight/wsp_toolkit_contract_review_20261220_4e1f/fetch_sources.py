"""Retrieve the exact public sources in source_lock.json with digest checks."""
from pathlib import Path
import hashlib
import io
import json
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent
lock = json.loads((ROOT / "source_lock.json").read_text())
sha = lock["toolkit"]["commit"]
archive = ROOT / "wsp-toolkit.tar.gz"
url = f"https://codeload.github.com/Exorust/wsp-toolkit/tar.gz/{sha}"
if not archive.exists():
    with urllib.request.urlopen(url, timeout=60) as response:
        archive.write_bytes(response.read())
assert hashlib.sha256(archive.read_bytes()).hexdigest() == lock["toolkit"]["archive_sha256"]
source_dir = ROOT / f"wsp-toolkit-{sha}"
if not source_dir.exists():
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
        bundle.extractall(ROOT, filter="data")
guard = ROOT / "weightbench/weightbench/harness/agent_guard.py"
guard.parent.mkdir(parents=True, exist_ok=True)
if not guard.exists():
    ref = lock["weightbench_guard"]["commit"]
    url = f"https://raw.githubusercontent.com/Aayush-Marasini/WeightBench/{ref}/weightbench/harness/agent_guard.py"
    with urllib.request.urlopen(url, timeout=60) as response:
        guard.write_bytes(response.read())
for entry in lock["files"]:
    path = ROOT / entry["path"]
    assert path.is_file(), path
    assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], path
print(f"Verified {len(lock['files'])} pinned source files.")
