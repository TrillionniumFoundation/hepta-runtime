"""Ten frozen synthetic I/O scenarios. No model, network or numeric framework."""
import sys
sys.dont_write_bytecode=True
import argparse,ctypes,hashlib,importlib.util,json,os,resource,signal,time,traceback,zipfile
from pathlib import Path
from unittest.mock import patch
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,v):
    with p.open("x") as out:json.dump(v,out,sort_keys=True,indent=2);out.write("\n");out.flush();os.fsync(out.fileno())
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--sha256",required=True);ap.add_argument("--parent",required=True,type=int);a=ap.parse_args()
    proto=Path(a.protocol);assert digest(proto)==a.sha256;p=json.loads(proto.read_bytes())
    assert p["status"]=="APPROVED_ONCE" and p["event_key"]=="wsp-qwen-evidence-volumes-qualification-4e1f-20261220-v1"
    assert a.parent>1 and os.getppid()==a.parent
    assert ctypes.CDLL(None,use_errno=True).prctl(1,signal.SIGKILL,0,0,0)==0
    assert os.getppid()==a.parent
    assert str(Path(sys.executable).resolve())==p["python"]["path"] and sys.version==p["python"]["version"]
    assert digest(Path(p["python"]["path"]))==p["python"]["sha256"]
    assert sys.flags.isolated==1 and sys.flags.dont_write_bytecode==1
    for item in p["source_pins"]:
        q=Path(item["path"]);assert q.stat().st_size==item["bytes"] and digest(q)==item["sha256"]
    root=Path(p["output_root"]);root.mkdir(exist_ok=False)
    for kind,soft,hard in [("CPU",10,11),("AS",268435456,268435456),("FSIZE",33554432,33554432)]:
        old=resource.getrlimit(getattr(resource,"RLIMIT_"+kind))
        assert all(x==resource.RLIM_INFINITY or x>=want for x,want in zip(old,(soft,hard)))
        resource.setrlimit(getattr(resource,"RLIMIT_"+kind),(soft,hard))
    def timeout(signum,frame):raise TimeoutError("QUALIFICATION_WALL30")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(30)
    start=time.monotonic();cpu=time.process_time();cases=[];collect_calls=0
    spec=importlib.util.spec_from_file_location("frozen_volumes",p["module_path"]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    def dirs(name):
        r=root/name;r.mkdir();src=r/"source";dst=r/"destination";src.mkdir();dst.mkdir();return src,dst
    def collect(src,dst):
        nonlocal collect_calls
        collect_calls+=1;return m.collect(src,dst,"FIXED")
    def reject(fn,text):
        try:fn()
        except ValueError as e:assert text in str(e);return str(e)
        raise AssertionError("EXPECTED_REJECTION:"+text)
    def repeat(p,n,byte):
        with p.open("xb") as f:
            block=byte*1048576
            while n:k=min(n,len(block));f.write(block[:k]);n-=k
    def all_names(dst):return sorted(x.name for x in dst.glob("FIXED_PART_*.zip"))
    def extent():
        src,dst=dirs("01_extent")
        f=dst/"extent.bin"
        with f.open("xb") as raw:
            w=m.ExtentWriter(raw,16);w.write(b"a"*12);w.seek(0);w.write(b"b"*12)
            assert w.high_water==12 and w.write_bytes==24
            w.seek(15);error=reject(lambda:w.write(b"zz"),"ZIP_FILE_EXTENT_CAP")
        assert f.stat().st_size==12 and f.read_bytes()==b"b"*12
        return {"high_water":12,"cumulative_write_bytes":24,"rejected":error}
    def ffd():
        entries=[{"path":"a","bytes":13*1048576},{"path":"b","bytes":12*1048576},{"path":"c","bytes":4*1048576}]
        bins,loads=m.plan_volumes(entries);assert loads[:2]==[13*1048576,16*1048576]
        reject(lambda:m.plan_volumes([{"path":str(i),"bytes":16*1048576} for i in range(9)]),"COLLECTION_TOTAL_RAW_CAP")
        reject(lambda:m.plan_volumes([{"path":"x","bytes":1}]*2),"DUPLICATE_MEMBER")
        return {"raw_loads":loads,"overcap_rejected":True,"duplicate_rejected":True}
    def empty():
        src,dst=dirs("03_empty");v=collect(src,dst)
        assert v["status"]=="COMPLETE" and v["volume_count_complete"]==16 and len(all_names(dst))==16
        assert all(x["bytes"]==22 for x in v["volumes"]);return v
    def actual():
        src,dst=dirs("04_actual")
        for name,size,byte in [("a",13,b"a"),("b",12,b"b"),("c",4,b"c")]:repeat(src/name,size*1048576,byte)
        v=collect(src,dst);assert v["status"]=="COMPLETE" and v["raw_bytes"]==29*1048576
        observed={}
        for q in dst.glob("FIXED_PART_*.zip"):
            with zipfile.ZipFile(q) as z:
                assert z.testzip() is None
                for name in z.namelist():observed[name]=hashlib.sha256(z.read(name)).hexdigest()
        assert observed=={q.name:digest(q) for q in src.iterdir()};return v
    def changed():
        src,dst=dirs("05_changed");(src/"x").write_bytes(b"before");original=m.write_volume;changed=False
        def inject(*args):
            nonlocal changed
            if not changed:(src/"x").write_bytes(b"AFTER!");changed=True
            return original(*args)
        with patch.object(m,"write_volume",inject):v=collect(src,dst)
        assert v["status"]=="INCOMPLETE_PRESERVED_NO_RETRY" and "SOURCE_CHANGED" in v["failure"]["message"]
        assert (src/"x").read_bytes()==b"AFTER!" and len(all_names(dst))==16;return v
    def oversized():
        src,dst=dirs("06_oversized");repeat(src/"large",17*1048576,b"z");v=collect(src,dst)
        assert v["failure"]["message"]=="COLLECTION_MEMBER_RAW_CAP" and len(v["placeholder_volumes"])==16
        assert v["volume_count_complete"]==0 and (src/"large").stat().st_size==17*1048576;return v
    def symlink():
        src,dst=dirs("07_symlink");(src/"original").write_bytes(b"x");(src/"link").symlink_to(src/"original")
        v=collect(src,dst);assert v["failure"]["message"]=="COLLECTION_SYMLINK" and len(v["placeholder_volumes"])==16
        assert (src/"link").is_symlink();return v
    def inventory():
        src,dst=dirs("08_inventory");fake=[{"path":str(i).zfill(4)+"x"*500,"bytes":0,"sha256":"0"*64,"identity":[0]*7} for i in range(4096)]
        with patch.object(m,"snapshot",return_value=fake):v=collect(src,dst)
        assert v["failure"]["message"]=="COLLECTION_INDEX_PREFLIGHT_CAP" and v["inventory_entries_omitted_due_to_cap"]
        assert v["entries"]==[] and v["volume_count_complete"]==0 and len(v["placeholder_volumes"])==16
        assert (dst/"FIXED_INDEX.json").stat().st_size<=2*1048576;return v
    def partial():
        src,dst=dirs("09_partial");(src/"x").write_bytes(b"payload");original=m.write_volume;fired=False
        def inject(path,source,items,extent):
            nonlocal fired
            if not fired:
                fired=True;path.write_bytes(b"INJECTED_PARTIAL");raise RuntimeError("FIXED_FAULT_AFTER_PARTIAL")
            return original(path,source,items,extent)
        with patch.object(m,"write_volume",inject):v=collect(src,dst)
        assert v["failure"]["message"]=="FIXED_FAULT_AFTER_PARTIAL" and len(v["partial_volumes"])==1
        assert len(v["placeholder_volumes"])==15 and len(all_names(dst))==16
        assert (dst/"FIXED_PART_00.zip").read_bytes()==b"INJECTED_PARTIAL";return v
    def create_only():
        src,dst=dirs("10_create_only");(src/"x").write_bytes(b"fixed");v=collect(src,dst);assert v["status"]=="COMPLETE"
        before={x.name:digest(x) for x in dst.iterdir()}
        err=reject(lambda:collect(src,dst),"COLLECTION_CREATE_ONLY")
        assert before=={x.name:digest(x) for x in dst.iterdir()};return {"rejected":err,"all_original_outputs_unchanged":True}
    tests=[extent,ffd,empty,actual,changed,oversized,symlink,inventory,partial,create_only]
    failure=None
    try:
        for i,fn in enumerate(tests,1):
            value=fn();save(root/("CASE_"+str(i).zfill(2)+".json"),value)
            cases.append({"index":i,"name":fn.__name__,"status":"PASS"})
        for item in p["source_pins"]:assert digest(Path(item["path"]))==item["sha256"]
        assert digest(proto)==a.sha256 and digest(Path(p["python"]["path"]))==p["python"]["sha256"]
        assert collect_calls==9
    except BaseException as err:
        failure={"type":type(err).__name__,"message":str(err),"traceback":traceback.format_exc()}
    finally:
        signal.alarm(0)
        result={"status":"COMPLETE" if failure is None and len(cases)==10 else "FAILED_PRESERVED_NO_RETRY",
            "cases":cases,"scenario_count":10,"scenarios_completed":len(cases),"collect_invocations":collect_calls,
            "framework_imports":0,"model_calls":0,"network_calls":0,"source_pin":p["source_pins"],
            "protocol_sha256":a.sha256,"event_key":p["event_key"],"parent_death_guard":"SIGKILL_ON_ORIGINAL_PARENT_DEATH",
            "failure":failure,"worker_wall_before_receipt":time.monotonic()-start,"worker_CPU_before_receipt":time.process_time()-cpu,
            "peak_RSS_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        save(root/"RESULT.json",result);print(json.dumps(result,sort_keys=True))
    return 0 if result["status"]=="COMPLETE" else 1
if __name__=="__main__":raise SystemExit(main())

