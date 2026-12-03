"""Read the immutable original prepared-source ZIP into a fresh artifact directory."""
import hashlib,json,os,pathlib,signal,stat,sys,time,urllib.request,zipfile
root=pathlib.Path(os.environ["RUNNER_TEMP"]); artifact=root/"hia-native-prepared-source"; archive=root/"original-prepared-source.zip"
size=136838203;sha="fdf6f2dfb20387b8e55c0a4e97f1a8e970530a353480d1243da3ca88adcf3cb8"
started=time.monotonic();signal.alarm(300)
request=json.loads(pathlib.Path(sys.argv[1]).read_bytes())
if request["expected_bytes"]!=size or request["expected_sha256"]!=sha:raise ValueError("prepared-source artifact identity differs")
h=hashlib.sha256();n=0
with urllib.request.urlopen(request["download_url"],timeout=30) as response,archive.open("xb") as writer:
    for chunk in iter(lambda:response.read(1048576),b""):
        n+=len(chunk)
        if n>size:raise ValueError("prepared-source download exceeds expected size")
        h.update(chunk);writer.write(chunk)
    writer.flush();os.fsync(writer.fileno())
if (n,h.hexdigest())!=(size,sha):raise ValueError("prepared-source ZIP complete digest differs")
artifact.mkdir(mode=0o700);members=[]
with zipfile.ZipFile(archive) as z:
    seen=set()
    for entry in z.infolist():
        relative=pathlib.PurePosixPath(entry.filename)
        if relative.is_absolute() or ".." in relative.parts or "\\" in entry.filename or entry.filename in seen:raise ValueError("unsafe or duplicate ZIP path")
        seen.add(entry.filename)
        if entry.is_dir():
            (artifact/relative).mkdir(parents=True,exist_ok=True);continue
        mode=entry.external_attr>>16
        if stat.S_IFMT(mode) not in (0,stat.S_IFREG):raise ValueError("nonregular source artifact member")
        path=artifact/relative;path.parent.mkdir(parents=True,exist_ok=True)
        h=hashlib.sha256();count=0
        with z.open(entry) as inp,path.open("xb") as out:
            for chunk in iter(lambda:inp.read(1048576),b""):h.update(chunk);count+=len(chunk);out.write(chunk)
        if count!=entry.file_size:raise ValueError("source artifact member length differs")
        members.append({"path":entry.filename,"bytes":count,"sha256":h.hexdigest(),"crc32":f"{entry.CRC:08x}"})
signal.alarm(0)
report={"schema":"hepta.runtime.original-prepared-source-zip-readback.v1","status":"COMPLETE","artifact":15704386973,"bytes":size,"sha256":sha,"members":members,"elapsed_seconds":time.monotonic()-started,"product_execution":False}
(root/"original-source-zip-readback.json").write_text(json.dumps(report,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
