"""Extract one hash-bound small payload into a fresh private task root only."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--payload", type=Path, required=True)
    p.add_argument("--payload-sha256", required=True)
    args = p.parse_args()
    os.umask(0o077)
    assert __debug__ and args.payload.resolve(strict=True) == args.payload
    raw = args.payload.read_bytes()
    assert len(raw) <= 1048576 and pin(raw)["sha256"] == args.payload_sha256
    with zipfile.ZipFile(args.payload) as archive:
        names = archive.namelist()
        assert len(names) == len(set(names)) and len(names) <= 100
        assert sum(x.file_size for x in archive.infolist()) <= 4 * 1024 * 1024
        manifest = json.loads(archive.read("PAYLOAD_MANIFEST.json"))
        assert set(names) == {"PAYLOAD_MANIFEST.json", *manifest["files"]}
        target = Path(manifest["target"])
        assert target == Path("/home/qian-qi/hepta-wsp-3b67/native_route_v1/e044_p641_rust_v2")
        assert target.parent.resolve(strict=True) == target.parent and not target.exists()
        for name, identity in manifest["files"].items():
            relative = PurePosixPath(name)
            assert not relative.is_absolute() and ".." not in relative.parts and str(relative) == name
            info = archive.getinfo(name)
            assert not info.is_dir() and info.file_size <= 1048576 and not stat.S_ISLNK(info.external_attr >> 16)
            data = archive.read(name)
            assert pin(data) == identity
            if name.endswith(".py"): ast.parse(data)
        # No existing runtime, dependency directory, old task or slot is written.
        target.mkdir(mode=0o700)
        for name, identity in manifest["files"].items():
            path = target / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(archive.read(name)); stream.flush(); os.fsync(stream.fileno())
            path.chmod(0o500 if name == "worker/python_isolated" else 0o600)
            assert pin(path.read_bytes()) == identity
        # This imports no HIA and starts no process: independently recheck the exact old admission.
        namespace = {"__name__": "q2_readonly_admission"}
        exec(compile((target / "reuse_admission.py").read_bytes(), str(target / "reuse_admission.py"), "exec"), namespace)
        reused, _ = namespace["admit"](json.loads((target / "PROTOCOL.json").read_bytes()))
        receipt = {"reused_admission_readonly": reused, "prepared": True, "target": str(target), "payload": pin(raw), "file_count": len(manifest["files"]),
                   "Core_calls": 0, "native_calls": 0, "new_owners": 0, "production_modified": False}
        with (target / "PREPARATION.json").open("x") as stream:
            stream.write(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__": main()
