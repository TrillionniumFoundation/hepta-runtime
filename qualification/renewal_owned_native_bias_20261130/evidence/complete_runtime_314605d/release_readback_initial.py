"""Read an already-built public artifact; never execute its binaries."""
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import sys
import tarfile
import time
import urllib.request
import zipfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def run(url, destination):
    start = time.monotonic()
    before = time.process_time()
    out = Path(destination)
    out.mkdir(mode=0o700)
    with urllib.request.urlopen(url, timeout=30) as response:
        raw = response.read(14_024_625)
    put(out / "source-bound.zip", raw)
    assert len(raw) == 14_024_624
    assert sha(raw) == "654d06cce6d22e4bb4c8708d96448001f87a2c31652ab54490e91af8dc5cbecf"
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        assert len(names) == len(set(names)) == 7
        assert all(not x.is_dir() and x.file_size <= 40 * 1024 * 1024 for x in archive.infolist())
        assert sum(x.file_size for x in archive.infolist()) <= 80 * 1024 * 1024
        assert archive.testzip() is None
        members = {name: archive.read(name) for name in names}
    manifest_raw = members["manifest.json"]
    manifest = json.loads(manifest_raw)
    assert manifest_raw == members["payload/manifest.json"]
    assert manifest["source_commit"] == "314605d41c5191a51f0f0cec096c1b97fe308824"
    assert manifest["source_tree"] == "825b60e02a11083981dce3362c739ff8c6a3e34a"
    assert manifest["cargo_lock_sha256"] == "fbf014467cade82c182646e3a19ad54a3890e8d2e3c2cf90a770133847f4c26b"
    assert manifest["run_id"] == "46378592067" and manifest["run_attempt"] == "1"
    assert manifest["rustc"].startswith("rustc 1.95.0 ")
    assert manifest["cargo"].startswith("cargo 1.95.0 ")
    assert manifest["build_command"] == "cargo build --locked --all-features --release --bins --examples"
    assert manifest["model_execution_performed"] is False
    assert manifest["deployment_performed"] is False and manifest["production_eligible"] is False
    expected = {
        "bin/hepta-runtime": (28166280, "0c2e0a4f43d76ae8c2e161c3d6dac9309ed30ef9b0a92be0f9a78100a3878378"),
        "bin/weight-source-bound-research": (4874376, "84c586f702d065a220bd12f7acc6c172475a8d6b6ba168b7cf7829bc6682891c"),
        "bin/weight-smallhcsn-research": (820752, "66eda18d557ddedee5a9bebca589e13e13f0beb0fccd7510270c7feb8aa44771"),
        "bin/weight-smallhcsn-hidden-research": (1059080, "9f9da44f0b307f7b41d8014ae43cf9bac835e10db3f5423f342b1ff80f9685cd"),
    }
    assert {x["path"] for x in manifest["files"]} == set(expected) and len(manifest["files"]) == 4
    assert set(members) == {"manifest.json", "payload/manifest.json", "weight-source-bound-research.tar.gz"} | {"payload/" + path for path in expected}
    tar_raw = members["weight-source-bound-research.tar.gz"]
    assert sha(tar_raw) == "c80fa87017c26755627793e7ead0b354cb84a22deaacad4fc453e1f85bd47b5b"
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:gz") as stream:
        records = stream.getmembers()
        assert len(records) == 5 and all(x.isfile() and x.size <= 40 * 1024 * 1024 for x in records)
        assert {x.name for x in records} == {"manifest.json"} | set(expected)
        assert stream.extractfile("manifest.json").read() == manifest_raw
        for pin in manifest["files"]:
            body = stream.extractfile(pin["path"]).read()
            length, digest = expected[pin["path"]]
            assert len(body) == length == pin["bytes"] and sha(body) == digest == pin["sha256"]
            assert body == members["payload/" + pin["path"]]
            assert body.startswith(b"\x7fELF") and pin["mode"] == "0755"
            assert stream.getmember(pin["path"]).mode == 0o755
    put(out / "manifest.json", manifest_raw)
    put(out / "weight-source-bound-research.tar.gz", tar_raw)
    report = dict(schema="hepta.renewal.native-bias.release-readback.v1", all_pass=True,
        source_commit=manifest["source_commit"], source_tree=manifest["source_tree"],
        workflow_run=46378592067, exact_head_job=141712081685, artifact_id=15361717283,
        complete_zip=dict(bytes=len(raw), sha256=sha(raw)),
        complete_tar=dict(bytes=len(tar_raw), sha256=sha(tar_raw)),
        manifest=dict(bytes=len(manifest_raw), sha256=sha(manifest_raw)),
        zip_members=[dict(name=name, bytes=len(body), sha256=sha(body)) for name, body in sorted(members.items())],
        verified_elfs=manifest["files"],
        gates=dict(whole_zip_digest=True, all_seven_zip_members_crc_and_sha=True,
            complete_tar_digest=True, inner_outer_manifest_identical=True,
            all_four_elf_full_bytes_and_hashes_identical=True, original_source_tree_and_lock=True,
            pinned_toolchain_and_build_command=True, executable_files_only=True),
        binaries_executed=0, model_calls=0, deployment_performed=False,
        cpu_seconds=time.process_time()-before, wall_seconds=time.monotonic()-start,
        full_process_cpu_seconds=resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime)
    encoded=(json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    put(out / "READBACK.json", encoded)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
