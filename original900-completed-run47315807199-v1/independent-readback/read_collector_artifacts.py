"""Read the four fixed official artifacts as data; never extract executable content."""
from pathlib import Path
import hashlib
import json
import os
import signal
import time
import urllib.request
import zipfile

ROOT = Path(__file__).absolute().parent


def main():
    caps = json.loads((ROOT / "private/collector-artifacts-capabilities.json").read_bytes())
    assert {x["id"] for x in caps} == {15832686346, 15832252304, 15831513625, 15830659827}
    out = ROOT / "collector-original"
    out.mkdir(mode=0o700)
    selected = out / "selected"
    selected.mkdir(mode=0o700)
    started = time.monotonic()
    deadline = started + 60
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    def alarm(*_):
        raise TimeoutError("whole original collector artifacts read exceeded60")
    previous = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        entries, logical = [], 0
        for cap in caps:
            partial = out / (str(cap["id"]) + ".zip.partial")
            digest, count = hashlib.sha256(), 0
            with partial.open("xb") as stream:
                with urllib.request.urlopen(cap["download_url"], timeout=15) as response:
                    while block := response.read(1 << 20):
                        count += len(block)
                        assert count <= cap["bytes"]
                        digest.update(block)
                        stream.write(block)
                stream.flush()
                os.fsync(stream.fileno())
            assert count == cap["bytes"] and digest.hexdigest() == cap["sha256"]
            archive = partial.with_suffix("")
            assert not archive.exists()
            partial.rename(archive)
            members = []
            with zipfile.ZipFile(archive) as zip_file:
                infos = zip_file.infolist()
                assert len({x.filename for x in infos}) == len(infos)
                for item in infos:
                    assert item.file_size <= 16 << 30
                    total, h = 0, hashlib.sha256()
                    keep = not item.is_dir() and item.filename.endswith((".json", ".py")) and item.file_size <= 2 << 20
                    content = [] if keep else None
                    with zip_file.open(item) as stream:
                        while block := stream.read(1 << 20):
                            total += len(block)
                            logical += len(block)
                            assert total <= item.file_size and logical <= 16 << 30
                            h.update(block)
                            if content is not None:
                                content.append(block)
                    assert total == item.file_size
                    row = {"name": item.filename, "bytes": total, "sha256": h.hexdigest(),
                           "crc32": item.CRC, "external_attr": item.external_attr, "directory": item.is_dir()}
                    if content is not None:
                        leaf = str(cap["id"]) + "-" + hashlib.sha256(item.filename.encode()).hexdigest()[:16] + ".data"
                        path = selected / leaf
                        with path.open("xb") as stream:
                            stream.write(b"".join(content))
                            stream.flush()
                            os.fsync(stream.fileno())
                        row["selected_path"] = str(path)
                    members.append(row)
            entries.append({"artifact": {k: v for k, v in cap.items() if k != "download_url"},
                            "zip_path": str(archive), "complete_members": members})
        assert time.monotonic() < deadline
        report = {"schema": "hepta.runtime.original900.complete-artifacts.readback.v1",
                  "status": "ALL_FOUR_ZIPS_ALL_MEMBERS_CRC_SHA_READ", "run": 47315807199, "job": 144983929823,
                  "artifacts": entries, "zip_bytes": sum(x["bytes"] for x in caps), "logical_bytes": logical,
                  "budget_seconds": 60, "elapsed_seconds_before_save": time.monotonic() - started,
                  "archive_source_executed": False, "gate_qualification_claimed_by_readback": False}
        raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        with (ROOT / "collector4-readback.json").open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        assert time.monotonic() < deadline
        print(json.dumps({"status": report["status"], "zip_bytes": report["zip_bytes"], "logical_bytes": logical,
                          "members": sum(len(x["complete_members"]) for x in entries),
                          "readback_bytes": len(raw), "readback_sha256": hashlib.sha256(raw).hexdigest(),
                          "elapsed_seconds": time.monotonic() - started,
                          "artifact_members": [{"id": x["artifact"]["id"], "members": [{k: v for k, v in m.items() if k in ("name", "bytes")}
                                                  for m in x["complete_members"]]} for x in entries]}, sort_keys=True), flush=True)
        assert time.monotonic() < deadline
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    main()
