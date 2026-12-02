# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independently verify every retained decoder-lowering workspace byte."""
from pathlib import Path
import argparse,hashlib,json,stat,tarfile,time
def main():
 ap=argparse.ArgumentParser();ap.add_argument("directory",type=Path,nargs="?",default=Path(__file__).resolve().parent);args=ap.parse_args();root=args.directory;start=time.monotonic()
 def read(name):
  p=root/name;s=p.lstat();assert stat.S_ISREG(s.st_mode)and not p.is_symlink()and s.st_nlink==1;return p.read_bytes()
 index=json.loads(read("index.json"));manifest_raw=read("complete-manifest.json");archive=read("complete.tar.gz")
 sha=lambda b:hashlib.sha256(b).hexdigest()
 assert len(manifest_raw)==index["manifest_bytes"]and sha(manifest_raw)==index["manifest_sha256"]
 assert len(archive)==index["archive_bytes"]and sha(archive)==index["archive_sha256"]
 manifest=json.loads(manifest_raw);seen=set();total=0
 for name in manifest:assert not name.startswith("/")and all(part not in (".","..")for part in Path(name).parts)
 with tarfile.open(root/"complete.tar.gz","r:gz")as tar:
  for m in tar:
   assert m.isfile()and m.name in manifest and m.name not in seen;seen.add(m.name)
   r=manifest[m.name];raw=tar.extractfile(m).read()
   assert len(raw)==m.size==r["bytes"]and sha(raw)==r["sha256"]and m.mode==r["mode"];total+=len(raw)
 assert seen==set(manifest)and len(seen)==index["files"]and total==index["logical_bytes"]
 assert read("complete-manifest.json")==manifest_raw and read("complete.tar.gz")==archive
 print(json.dumps({"status":"COMPLETE_DECODE_LOWERING_EVIDENCE_VERIFIED","files":len(seen),"logical_bytes":total,"archive_sha256":sha(archive),"seconds":time.monotonic()-start,"whole_runtime_qualified":False}))
if __name__=="__main__":main()
