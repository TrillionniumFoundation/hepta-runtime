"""Read complete fixed originals and the corresponding current source; no product is executed."""
from pathlib import Path
from hashlib import sha256
import json
import stat
import tarfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[3]
SOURCES = {
  "authoring/process_owner_v1/job_read.pseudo": [
    7338,
    "40c7ab8154dadf207ff936643d259522442c8aeddf6e83520f76d2e148960a49"
  ],
  "authoring/process_owner_v1/job_read_author.py": [
    4329,
    "67005df8ef18353bdeabfb0517b2ad99fd9bc1ca6499e8b53e7189846c39607c"
  ],
  "authoring/process_owner_v1/job_read_descriptor_author.py": [
    5046,
    "63e3a7510a0703475f7175b0d09a99353e59dedfb9213bde1e680cfccdaac117"
  ],
  "native/process_job_read.hepta": [
    58007,
    "bbb2128cb23044dd20f4ab34526c0de212fe11588a5df5e208c39275ec769cf4"
  ],
  "native/process_job_read_composition.json": [
    3413,
    "94d4531d6c8095f845921a424cf200f1f035eda4f5fdccc4eabe3c98b23c8fe8"
  ],
  "native/process_job_read_descriptor_packer.hepta": [
    36824,
    "83b6344a3089ba296fdbe815917123de14c58a154622c489303f1cea262c0b88"
  ],
  "native/process_job_read_descriptor_packer_composition.json": [
    2735,
    "36030c1e253138927f5db413c3fca90b6b5256f73873311b92ea1be64dc16831"
  ],
  "scripts/process_job_read_descriptor_code.json": [
    4291,
    "7c445bbbe607452250adabaa9f74396ce122088453f76649be36a3170e6b2236"
  ],
  "scripts/process_job_read_descriptor_engine.S": [
    8712,
    "b87e8dc66eaceedea87afdf922e1dc11cfc87df915f19bf0a8d757535bc98bcc"
  ]
}

def digest(path):
    h = sha256()
    with path.open("rb") as stream:
        while raw := stream.read(1 << 20):
            h.update(raw)
    return h.hexdigest()

def source_snapshot():
    rows = {}
    for name, (size, expected) in SOURCES.items():
        path = SOURCE / name
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and path.resolve() == path
        assert before.st_size == size and digest(path) == expected, name
        after = path.lstat()
        identity = lambda s: (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        assert identity(before) == identity(after), name
        rows[name] = identity(after)
    return rows

def main():
    before = source_snapshot()
    archive = HERE / "originals.tar.gz"
    index_path = HERE / "index.json"
    assert archive.stat().st_size == 7353015
    assert digest(archive) == "3ef498c0ca09a343a616f9600e203c404b7e1414de3647d2b10002b89e0d6500"
    assert digest(index_path) == "3bfda2c135a6dc1289cdeb876d6485150d9c8b4f48dd22159a130c9002d21e3d"
    index_raw = index_path.read_bytes()
    raw = json.loads(index_raw)
    rows = {row["path"]: row for row in raw["members"]}
    assert len(rows) == len(raw["members"])
    seen = set()
    files = directories = total = 0
    captured = set()
    prefix = "job-read-native-descriptor-functional-v1/source/"
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.rstrip("/") if member.isdir() else member.name
            assert name not in seen, name
            seen.add(name)
            if name == "index.json":
                assert member.isfile() and member.mode == 0o400 and member.size == len(index_raw)
                assert tar.extractfile(member).read() == index_raw
                continue
            assert name in rows, name
            row = rows[name]
            assert member.mode == row["mode"], name
            if row["kind"] == "directory":
                assert member.isdir(), name
                directories += 1
                continue
            assert row["kind"] == "file" and member.isfile(), name
            assert member.size == row["bytes"], name
            h = sha256()
            stream = tar.extractfile(member)
            while block := stream.read(1 << 20):
                h.update(block)
            actual = h.hexdigest()
            assert actual == row["sha256"], name
            if name.startswith(prefix) and name[len(prefix):] in SOURCES:
                path = name[len(prefix):]
                assert [member.size, actual] == list(SOURCES[path]), path
                captured.add(path)
            files += 1
            total += member.size
    assert seen == set(rows) | {"index.json"}
    assert captured == set(SOURCES)
    assert (files,directories,total) == (357,49,577405575)
    assert source_snapshot() == before
    report = {"status":"COMPLETE_ORIGINALS_AND_CURRENT_SOURCE_READBACK_PASS",
              "files":files,"directories":directories,"raw_bytes":total,
              "source_files":len(SOURCES),"embedded_fixed_index_verified":True,"native_product_rerun":False}
    print(json.dumps(report, sort_keys=True))
if __name__ == "__main__":
    main()
