
from pathlib import Path
import base64,hashlib,json,os,stat,tarfile,tomllib
W=Path("/home/qian-qi/hia-runtime-rea-wire-session-original-v2-20261128-2ac5")
I=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
SHA=lambda b:hashlib.sha256(b).hexdigest()
T=json.loads((W/"qualification/terminal.json").read_bytes())
assert T["state"]=="PASS"
ledger=json.loads((W/"qualification/source-before.json").read_bytes())
assert (W/"qualification/source-before.json").read_bytes()==(W/"qualification/source-after.json").read_bytes()
lock=(W/"original-project/Cargo.lock").read_bytes();pin=ledger["Cargo.lock"]
assert len(lock)==pin["bytes"] and SHA(lock)==pin["sha256"]
package=next(p for p in tomllib.loads(lock.decode())["package"] if p["name"]=="rmcp")
assert package["version"]=="3.9.0"
cache=W/"original-cargo-home/registry/cache/index.crates.io-1949cf8c6b5b557f/rmcp-3.9.0.crate"
first=cache.lstat();assert stat.S_ISREG(first.st_mode)
raw=cache.read_bytes();assert SHA(raw)==package["checksum"] and I(cache.lstat())==I(first)
source=W/"original-cargo-home/registry/src/index.crates.io-1949cf8c6b5b557f/rmcp-3.9.0/src/model.rs"
before=source.lstat();data=source.read_bytes();assert I(source.lstat())==I(before)
with tarfile.open(cache,"r:gz") as tf:
 item=tf.getmember("rmcp-3.9.0/src/model.rs");assert item.isfile()
 assert tf.extractfile(item).read()==data
assert b'pub struct CallToolResult' in data
print(json.dumps({"source":str(source),"source_identity":I(before),"bytes":len(data),"sha256":SHA(data),
 "source_base64":base64.b64encode(data).decode(),"crate":str(cache),"crate_bytes":len(raw),"crate_sha256":SHA(raw),
 "cargo_lock":pin,"actual_original_binary":"6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e",
 "actual_original_stdout":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c"}),flush=True)
