"""Restore the complete original Actions archive; never executes its contents."""
import base64
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent
parts = sorted(ROOT.glob("ORIGINAL.part-*.json"))
assert len(parts) == 5
whole = bytearray()
for index, path in enumerate(parts):
    document = json.loads(path.read_bytes())
    assert document["part_index"] == index
    assert document["artifact_id"] == 15868398433
    assert document["run_id"] == 47385543055
    for chunk in document["chunks"]:
        assert chunk["offset"] == len(whole)
        raw = base64.b64decode(chunk["data_base64"], validate=True)
        assert len(raw) == chunk["length"]
        assert hashlib.sha256(raw).hexdigest() == chunk["sha256"]
        whole.extend(raw)
assert len(whole) == 7237254
assert hashlib.sha256(whole).hexdigest() == "4239094956fd02083673d496c9d59a2d6304413852c5f48046404096d81c3026"
target = ROOT / "ORIGINAL.zip"
with target.open("xb") as stream:
    stream.write(whole)
with zipfile.ZipFile(target) as archive:
    expected = json.loads((ROOT / "DOWNLOAD-READBACK.json").read_bytes())["members"]
    assert len(archive.infolist()) == len(expected) == 11
    for entry, row in zip(archive.infolist(), expected):
        assert entry.filename == row["name"]
        relative = Path(entry.filename)
        assert not relative.is_absolute() and ".." not in relative.parts
        raw = archive.read(entry)
        assert len(raw) == row["bytes"]
        assert hashlib.sha256(raw).hexdigest() == row["sha256"]
        output = ROOT / "members" / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(raw)
print(json.dumps({"restored_original_bytes":len(whole),"members":len(expected),"native_executed":False}))
