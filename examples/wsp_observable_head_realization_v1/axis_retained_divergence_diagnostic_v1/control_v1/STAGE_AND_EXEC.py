import ast,hashlib,json,os,pathlib,sys
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
expected_size=int(sys.argv[1]);expected_sha=sys.argv[2]
raw=sys.stdin.buffer.read(expected_size+1)
need(ident(raw)=={"bytes":expected_size,"sha256":expected_sha},"frozen source carrier")
packet=json.loads(raw);root=pathlib.Path(packet["root"])
need(root.is_absolute() and root.parent==pathlib.Path("/home/qian-qi"),"exact task root")
os.umask(0o077);root.mkdir(mode=0o700,exist_ok=False)
fs=os.statvfs(root)
need(fs.f_bavail*fs.f_frsize>=32*1024*1024,"32MiB output reserve")
written={}
for name,entry in packet["files"].items():
    rel=pathlib.Path(name);need(not rel.is_absolute() and ".." not in rel.parts,"relative source")
    b=entry["content"].encode()
    need(ident(b)==entry["identity"],"source carrier member hash")
    if name.endswith(".py"):ast.parse(b,filename=name)
    p=root/rel;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    need(ident(p.read_bytes())==entry["identity"],"staged exact readback")
    syncdir(p.parent);written[name]=entry["identity"]
receipt={"status":"SOURCE_BYTES_STAGED","carrier":ident(raw),"files":written,
         "original_data_reads":0,"scientific_calls":0,"source_AST_only":True}
p=root/"STAGING_RECEIPT.json"
with p.open("xb") as f:
    f.write((json.dumps(receipt,sort_keys=True,separators=(",",":"))+"\n").encode())
    f.flush();os.fsync(f.fileno())
syncdir(root)
req=packet["request_identity"]
argv=[packet["python"],"-I","-B",str(root/"source_v1"/"owner.py"),
      "--request",str(root/"control"/"REQUEST.json"),
      "--request-bytes",str(req["bytes"]),"--request-sha256",req["sha256"]]
os.execv(packet["python"],argv)
