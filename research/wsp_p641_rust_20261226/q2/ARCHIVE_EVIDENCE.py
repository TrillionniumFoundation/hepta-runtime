"""Capture the completed isolated task and its small source/dependency closure.

No HIA import, native work or process dispatch. The large identical Rust binary
is referenced in the previously archived evidence instead of duplicated.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import zipfile

BASE = Path("/home/qian-qi/hepta-wsp-3b67/native_route_v1")
Q1 = BASE / "e044_p641_rust_v1"
Q2 = BASE / "e044_p641_rust_v2"
SESSION = Path("/home/qian-qi/wsp-e044-p641-v1/ws_27db5444164b1ce8a26e55d4")
OUTPUT = BASE / "E044_P641_RUST_Q2_EVIDENCE.private.zip"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def main():
    os.umask(0o077)
    assert __debug__ and not OUTPUT.exists()
    p = json.loads((Q2 / "PROTOCOL.json").read_bytes())
    result = json.loads((Q2 / "run_q1/RESULT.json").read_bytes())
    audit = json.loads((Q2 / "run_q1/INDEPENDENT_AUDIT_V2.json").read_bytes())
    assert result["passed"] is True and audit["passed"] is True
    assert result["new_native_calls"] == 2 and result["new_Core_calls"] == 0
    assert audit["new_native_calls_by_audit"] == 0
    assert result["session_id"] == SESSION.name and result["p641_journal"] == str(SESSION / "artifacts/p641")
    assert audit["complete_original_gzip_restored"] == {"bytes": 172222,
        "sha256": "da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"}
    assert (Q1 / "run_q1/service/state.sqlite3-wal").stat().st_size == 0
    files, skipped = {}, []
    for label, root in (("q1", Q1), ("q2", Q2), ("session", SESSION)):
        assert root.resolve(strict=True) == root
        for path in sorted(root.rglob("*")):
            info = path.lstat()
            name = label + "/" + path.relative_to(root).as_posix()
            if stat.S_ISDIR(info.st_mode): continue
            if not stat.S_ISREG(info.st_mode):
                skipped.append({"path": str(path), "member": name, "mode": stat.S_IFMT(info.st_mode)})
                continue
            assert path.resolve(strict=True) == path and info.st_nlink == 1
            files[name] = path
    for name in ("E044_P641_RUST_V1_PAYLOAD.zip", "E044_PREPARE_P641_RUST_V1.py",
                 "E044_P641_RUST_Q2_PAYLOAD.zip", "E044_PREPARE_P641_RUST_Q2.py", "E044_ARCHIVE_P641_Q2.py"):
        path = BASE / name
        assert path.resolve(strict=True) == path and path.stat().st_nlink == 1
        files["transferred/" + name] = path
    bindings = json.loads((Q2 / "SOURCE_BINDINGS.json").read_bytes())
    source = Path(p["hepta_source"])
    package_hashes = {}
    for path in sorted((source / "hepta").rglob("*")):
        assert not path.is_symlink() and "__pycache__" not in path.parts and path.suffix != ".pyc"
        if path.is_dir(): continue
        relative = path.relative_to(source).as_posix()
        package_hashes[relative] = pin(path.read_bytes())["sha256"]
        files["closure/source/" + relative] = path
    assert len(package_hashes) == 310
    assert hashlib.sha256(canonical(package_hashes)).hexdigest() == p["source_pin"]
    for relative, expected in bindings["support_files"].items():
        path = source / relative
        assert pin(path.read_bytes()) == expected
        files["closure/source/" + relative] = path
    for relative, expected in bindings["dependencies"].items():
        path = Path(p["dependencies"]) / relative
        assert pin(path.read_bytes()) == expected
        files["closure/dependencies/" + relative] = path
    assert len(files) <= 2400
    assert sum(path.stat().st_size for path in files.values()) <= 48 * 1024 * 1024
    manifest = {}
    with zipfile.ZipFile(OUTPUT, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path in sorted(files.items()):
            before = path.stat()
            assert before.st_size <= 8 * 1024 * 1024
            raw = path.read_bytes()
            after = path.stat()
            stable = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_nlink)
            assert stable(before) == stable(after)
            assert stat.S_ISREG(after.st_mode) and after.st_nlink == 1 and path.resolve(strict=True) == path
            manifest[name] = {"source": str(path), **pin(raw), "mode": stat.S_IMODE(after.st_mode),
                "device": after.st_dev, "inode": after.st_ino, "mtime_ns": after.st_mtime_ns,
                "ctime_ns": after.st_ctime_ns, "uid": after.st_uid, "gid": after.st_gid}
            archive.writestr(name, raw)
        for name, path in files.items():
            assert pin(path.read_bytes()) == {k: manifest[name][k] for k in ("bytes", "sha256")}
        package = {"schema": "hepta.weight.p641-rust-q1-q2-evidence.v1", "files": manifest,
            "skipped_nonregular": skipped, "new_native_calls": 0, "new_HIA_services": 0,
            "hepta_package_files": len(package_hashes), "support_files": len(bindings["support_files"]),
            "dependency_files": len(bindings["dependencies"]), "large_Rust_binary_copied": False,
            "retained_Rust_binary": p["runtime_binary"],
            "retained_Rust_binary_evidence": {
                "Library_file": "Hepta_HIA_WSP_Rust_MCP_Actual_Transaction_Evidence_20261225_v2.private.zip",
                "Library_id": "libfile_fde3_f-45db4f96e8a481919d2f67881b3d618f_8da960a3c0b48191a74898256d846263",
                "nested_raw_archive": "E044_RUST_TRANSACTION_Q3_RAW.private.zip",
                "nested_raw_archive_sha256": "7d78c5ef8cc68db7608a98f0347c5bd023448a313e7ead404eb3bf94c550043f",
                "member": "q3/runtime/hepta-runtime"},
            "prior_scientific_input_copies_included": True,
            "old_failed_audit_source_retained": "q2/AUDIT.py",
            "corrected_readonly_audit_source": "q2/AUDIT_V2.py",
            "original_q1_job": "1a2b27f605d-d253-2f9df", "actual_q2_job": "1a2b2918766-d253-2fbd4"}
        archive.writestr("EVIDENCE_MANIFEST.json", encoded(package))
    raw = OUTPUT.read_bytes()
    receipt = {"created": True, "archive": {"path": str(OUTPUT), **pin(raw)},
        "file_count": len(manifest), "uncompressed_input_bytes": sum(x["bytes"] for x in manifest.values()),
        "manifest": pin(encoded(package)), "skipped_nonregular": skipped,
        "source_bytes_checked_again_after_capture": True, "new_native_calls": 0,
        "original_transaction_reexecuted": False}
    with (BASE / "E044_P641_RUST_Q2_EVIDENCE_RECEIPT.json").open("x") as stream:
        stream.write(encoded(receipt).decode())
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__": main()
