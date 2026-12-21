"""Restore exact public compiler sources needed by the HIA scope reproducer.

Use --source-root to copy from an existing checkout after verifying every file,
or omit it to read immutable public GitHub blobs. No compiler source is edited.
"""
from __future__ import annotations
import argparse, base64, hashlib, json, urllib.request
from pathlib import Path

def checked(data, row):
    actual = hashlib.sha256(data).hexdigest()
    blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    if actual != row["sha256"] or blob != row["git_blob_sha"]:
        raise ValueError("source identity mismatch: " + row["path"])
    return data

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", type=Path, default=Path(__file__).with_name("COMPILER_SOURCE_MANIFEST.json"))
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--source-root", type=Path)
    args = p.parse_args()
    manifest = json.loads(args.manifest.read_text())
    if manifest.get("repository") != "TrillionniumFoundation/Hepta":
        raise ValueError("unexpected compiler repository")
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    total = 0
    for row in manifest["files"]:
        relative = Path(row["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("nonrelative source path")
        if relative.parts[0] not in ("hepta", "docs", "pyproject.toml"):
            raise ValueError("unexpected compiler source group")
        target = output / relative
        if target.exists():
            checked(target.read_bytes(), row)
            continue
        if args.source_root:
            data = (args.source_root / relative).read_bytes()
        else:
            url = "https://api.github.com/repos/TrillionniumFoundation/Hepta/git/blobs/" + row["git_blob_sha"]
            req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "hepta-wsp-reproducer"})
            with urllib.request.urlopen(req, timeout=30) as response:
                obj = json.load(response)
            if obj.get("encoding") != "base64" or obj.get("sha") != row["git_blob_sha"]:
                raise ValueError("unexpected GitHub blob response")
            data = base64.b64decode(obj["content"])
        checked(data, row)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.resolve().is_relative_to(output):
            raise ValueError("source target escaped output")
        with target.open("xb") as stream:
            stream.write(data)
        total += len(data)
    print(json.dumps({"status": "SOURCE_BYTES_VERIFIED", "files": len(manifest["files"]), "new_bytes": total}))

if __name__ == "__main__":
    main()
