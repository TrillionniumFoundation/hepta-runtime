#!/usr/bin/env python3
"""Fetch and verify the exact public source bytes used by this reproduction."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import urllib.request

def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    root = parser.parse_args().root.resolve(strict=True)
    manifest = json.loads((root / "source_manifest.json").read_text())
    entries = [("upstream", manifest["upstream"], e) for e in manifest["upstream"]["files"]]
    entries.append(("weightbench", manifest["guard"], manifest["guard"]))
    verified = []
    for folder, source, entry in entries:
        repo = source["repository"].removeprefix("https://github.com/")
        if repo not in ("Exorust/wsp-toolkit", "Aayush-Marasini/WeightBench"):
            raise ValueError("unexpected repository")
        commit = source["commit"]
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            raise ValueError("a full commit SHA is required")
        relative = PurePosixPath(entry["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("unsafe source path")
        target = root / folder / relative
        if not target.resolve().is_relative_to(root):
            raise ValueError("source path escapes the reproduction directory")
        existed = target.exists()
        if existed:
            with target.open("rb") as stream:
                raw = stream.read(262145)
        else:
            url = f"https://raw.githubusercontent.com/{repo}/{commit}/{relative}"
            request = urllib.request.Request(url, headers={"User-Agent": "Hepta-WSP-reproduction"})
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(262145)
        if len(raw) > 262144 or blob_sha(raw) != entry["blob_sha"]:
            raise ValueError(f"source size or identity mismatch: {relative}")
        if not existed:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)
        verified.append({"path":str(target.relative_to(root)), "bytes":len(raw),
                         "git_blob_sha1":entry["blob_sha"],
                         "sha256":hashlib.sha256(raw).hexdigest()})
    print(json.dumps({"source_files_verified":len(verified),"files":verified}, indent=2))

if __name__ == "__main__":
    main()
