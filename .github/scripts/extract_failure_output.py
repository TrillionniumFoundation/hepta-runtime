"""Restore only bounded ordinary output data and in-tree hard links from the fixed archive."""
import compression.zstd,hashlib,json,os,pathlib,stat,tarfile,time,zipfile
base=pathlib.Path(os.environ["RUNNER_TEMP"]);readback=base/"root-fs-v4-original-view-readback-v1";out=base/"hia-runtime-native"
inventory=json.loads((readback/"tar-inventory.json").read_bytes()); expected={x["path"]:x for x in inventory}
if len(expected)!=len(inventory):raise ValueError("duplicate original tar members")
out.mkdir(mode=0o700);dirs=[];links=[];skipped=[];counts={"files":0,"bytes":0,"hardlinks":0};started=time.monotonic()
def name(value):
    p=pathlib.PurePosixPath(value)
    if p.is_absolute() or ".." in p.parts or "\\" in value:raise ValueError("unsafe tar path")
    return p
with zipfile.ZipFile(readback/"failure.zip") as z:
    nested=[x for x in z.namelist() if x.endswith(".tar.zst")]
    if len(nested)!=1:raise ValueError("nested archive differs")
    with z.open(nested[0]) as compressed,compression.zstd.ZstdFile(compressed,mode="rb") as decoded,tarfile.open(fileobj=decoded,mode="r|") as tar:
        for entry in tar:
            relative=name(entry.name);path=out/relative;row=expected[entry.name]
            if entry.isdir():
                path.mkdir(parents=True,exist_ok=True);dirs.append((path,entry.mode))
            elif entry.isfile():
                path.parent.mkdir(parents=True,exist_ok=True);h=hashlib.sha256();count=0
                with tar.extractfile(entry) as inp,path.open("xb") as writer:
                    for chunk in iter(lambda:inp.read(1048576),b""):h.update(chunk);count+=len(chunk);writer.write(chunk)
                if (count,h.hexdigest())!=(row["bytes"],row["sha256"]):raise ValueError("original data differs while restoring")
                if entry.mode&0o7000:raise ValueError("special execution bits refused")
                path.chmod(entry.mode);counts["files"]+=1;counts["bytes"]+=count
            elif entry.islnk():links.append((relative,name(entry.linkname),entry.mode))
            else:skipped.append({"path":entry.name,"type":entry.type.decode("ascii","backslashreplace"),"link":entry.linkname})
for relative,target,mode in links:
    source=out/target;path=out/relative;path.parent.mkdir(parents=True,exist_ok=True)
    if source.resolve(strict=True)!=source or not stat.S_ISREG(source.lstat().st_mode):raise ValueError("hardlink target outside ordinary restored data")
    if stat.S_IMODE(source.stat().st_mode)!=mode:raise ValueError("captured hardlink modes differ")
    os.link(source,path);counts["hardlinks"]+=1
for path,mode in reversed(dirs):path.chmod(mode)
report={"schema":"hepta.runtime.original-view-output-restore.v1","status":"ORDINARY_OUTPUT_RESTORED","artifact":15703783459,**counts,"skipped_special_entries":skipped,"elapsed_seconds":time.monotonic()-started,"original_native_execution_reused":True,"new_native_execution":False,"qualification_claim":False}
(base/"original-view-output-restore.json").write_text(json.dumps(report,sort_keys=True)+"\n")
print(json.dumps({k:v for k,v in report.items() if k!="skipped_special_entries"},sort_keys=True))
