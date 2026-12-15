from pathlib import Path
import base64,hashlib,json,os,stat,time,urllib.request,zipfile
ROOT=Path("/tmp/runtime-pr474-readback-38b4-v2")
ROOT.mkdir(parents=True,exist_ok=True)
INPUTS=json.loads(os.environ['PR474_ARTIFACT_INPUTS'])
def pin(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def run(row):
    name=row["label"]; dest=ROOT/(name+".original.zip")
    start=time.monotonic_ns()
    if dest.exists():
        assert dest.stat().st_size==row["bytes"],"existing size"
        assert hashlib.sha256(dest.read_bytes()).hexdigest()==row["sha256"],"existing digest"
    else:
        with urllib.request.urlopen(row["url"],timeout=180) as response, dest.open("xb") as out:
            size=0; h=hashlib.sha256()
            while True:
                b=response.read(1<<20)
                if not b:break
                size+=len(b); assert size<=row["bytes"],"transport overrun";h.update(b);out.write(b)
            out.flush();os.fsync(out.fileno())
        assert size==row["bytes"] and h.hexdigest()==row["sha256"],"transport digest"
    raw=dest.read_bytes()
    archive_pin=pin(raw)
    result={"schema":"hepta-runtime.original-artifact-full-readback.v1","label":name,"source_commit":"91eb6262ee4e0d5f3a67eec7325732180b8e5a04","workflow_run":row["run"],"artifact_id":row["id"],"archive":archive_pin,"members":[],"selected":[],"product_executions":0}
    seen=set()
    with zipfile.ZipFile(dest) as z:
        for info in z.infolist():
            assert info.filename not in seen,"duplicate name";seen.add(info.filename)
            path=Path(info.filename)
            assert not path.is_absolute() and ".." not in path.parts and "\\" not in info.filename,"member path"
            size=0;s=hashlib.sha256();g=hashlib.sha1(b"blob "+str(info.file_size).encode()+b"\0")
            take=info.file_size<=8*1024*1024 and (name=="hygiene" or info.filename.endswith((".json",".stdout",".stderr",".log",".txt",".sha256",".tsv")))
            parts=[]
            with z.open(info) as f:
                while True:
                    b=f.read(1<<20)
                    if not b:break
                    size+=len(b);s.update(b);g.update(b)
                    if take:parts.append(b)
            assert size==info.file_size
            p={"path":info.filename,"bytes":size,"mode":info.external_attr>>16,"crc32":f"{info.CRC:08x}","git":g.hexdigest(),"sha256":s.hexdigest()}
            result["members"].append(p)
            if take and not info.is_dir():
                b=b"".join(parts)
                try:b.decode("utf-8")
                except UnicodeDecodeError:continue
                target=ROOT/(name+"-selected")/path
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(b)
                result["selected"].append(p)
    result["member_count"]=len(result["members"])
    result["expanded_bytes"]=sum(x["bytes"] for x in result["members"])
    result["elapsed_ns"]=time.monotonic_ns()-start
    report=ROOT/(name.upper()+"-READBACK.json")
    report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("members","selected")}|{"report":str(report),"selected_count":len(result["selected"]),"selected_bytes":sum(x["bytes"] for x in result["selected"])}),flush=True)
for row in INPUTS:run(row)
