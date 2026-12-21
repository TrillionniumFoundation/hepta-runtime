"""Extract only the 12 SHA-pinned verifier inputs; never execute archived code."""
import argparse, hashlib, io, json, os, stat, zipfile
from pathlib import Path
OUTER_SHA = "de6adff82033d8f994ef47289491e2a345e4d19f317362b1beef7626bc64bde4"
INNER_SHA = "2067c7994af801fb845b1f8556b6c42a9649f2cd2c78c92ca2ef5b582bf95fd2"
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("archive", type=Path)
    ap.add_argument("destination", type=Path)
    args=ap.parse_args()
    raw=args.archive.read_bytes()
    assert len(raw)==2940693 and hashlib.sha256(raw).hexdigest()==OUTER_SHA
    with zipfile.ZipFile(io.BytesIO(raw)) as outer:
        assert len(outer.namelist())==len(set(outer.namelist()))
        inner=outer.read("actual_owner_result/ACTUAL_OWNER_OUTPUTS.private.zip")
    assert len(inner)==536873 and hashlib.sha256(inner).hexdigest()==INNER_SHA
    pins=json.loads(Path(__file__).with_name("INPUT_PINS.json").read_text())
    assert len(pins)==12 and len({p["name"] for p in pins})==12
    args.destination.mkdir(parents=True, mode=0o700, exist_ok=True)
    assert not args.destination.is_symlink()
    os.chmod(args.destination,0o700)
    with zipfile.ZipFile(io.BytesIO(inner)) as z:
        assert len(z.namelist())==len(set(z.namelist()))
        assert sum(i.file_size for i in z.infolist()) < 67108864
        for pin in pins:
            rel=Path(pin["name"])
            assert not rel.is_absolute() and ".." not in rel.parts
            info=z.getinfo(pin["name"])
            assert not stat.S_ISLNK(info.external_attr>>16)
            assert info.file_size==pin["bytes"] and info.file_size<=1048576
            data=z.read(pin["name"])
            assert hashlib.sha256(data).hexdigest()==pin["sha256"]
            target=args.destination/rel
            parent=args.destination
            for part in rel.parts[:-1]:
                parent=parent/part
                if parent.exists(): assert parent.is_dir() and not parent.is_symlink()
                else: parent.mkdir(mode=0o700)
            if target.exists():
                assert target.is_file() and not target.is_symlink()
                assert target.read_bytes()==data
            else:
                with target.open("xb") as stream: stream.write(data)
            target.chmod(0o600)
    print(json.dumps({"schema":"hepta.owner-archive-extraction.v1","archive_sha256":OUTER_SHA,
        "inner_sha256":INNER_SHA,"files":12,"model_calls":0,"private_bytes_published":False},sort_keys=True))
if __name__=="__main__": main()
