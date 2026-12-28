"""Capture complete fresh IEEE/native qualification process cost and failures."""
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time
from pathlib import Path
def pin(p):
    b=p.read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def write(p,obj):
    raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def main():
    p=argparse.ArgumentParser();p.add_argument("--mode",choices=("ieee","native"),required=True)
    p.add_argument("--base",type=Path,default=Path(__file__).resolve().parent);p.add_argument("--rows",type=Path)
    a=p.parse_args();r=a.base.resolve(strict=True)
    if a.mode=="ieee":
        out=r/"ieee_proof_v1";stem="IEEE"
        cmd=[sys.executable,str(r/"prove_ieee_semantics.py"),"--core",str(r/"CANONICAL_CORE.json"),"--out",str(out)]
        inputs=["prove_ieee_semantics.py","CANONICAL_CORE.json"]
        timeout=170
    else:
        rows=a.rows or r/"TRAIN_ROWS.private.json.gz"
        out=r/"qualification_v1";stem="QUALIFICATION"
        cmd=[sys.executable,str(r/"qualify_interval.py"),"--native",str(r/"INTERVAL_SELECTOR.so"),
             "--rows",str(rows),"--edge-domain",str(r/"EDGE_DOMAIN.json"),"--out",str(out)]
        inputs=["qualify_interval.py","native_interval.py","INTERVAL_SELECTOR.so","EDGE_DOMAIN.json"]
        timeout=120
    receipt=r/(stem+"_PROCESS_COST.public.json")
    assert not out.exists() and not receipt.exists()
    freeze={"schema":"hepta.wsp.interval-complete-process-freeze.v1","mode":a.mode,
            "time_ns":time.time_ns(),"inputs":{n:pin(r/n) for n in inputs},
            "runner":pin(Path(__file__)),"executable":pin(Path(sys.executable)),
            "timeout_seconds":timeout}
    if a.mode=="native":freeze["TRAIN_rows"]=pin(rows)
    write(r/(stem+"_PROCESS_FREEZE.private.json"),freeze)
    stdout,stderr=r/(stem+"_STDOUT.private.log"),r/(stem+"_STDERR.private.log")
    before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic();forced=False
    with stdout.open("xb") as o,stderr.open("xb") as e:
        child=subprocess.Popen(cmd,stdout=o,stderr=e,start_new_session=True)
        try:code=child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            forced=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=5)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    row={"schema":"hepta.wsp.interval-complete-process-cost.v1","mode":a.mode,"exit_code":code,
         "forced_owned_group_kill":forced,"CPU_user_seconds":after.ru_utime-before.ru_utime,
         "CPU_system_seconds":after.ru_stime-before.ru_stime,
         "CPU_total_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
         "wall_seconds":time.monotonic()-start,"maximum_RSS_KiB":after.ru_maxrss,
         "stdout":pin(stdout),"stderr":pin(stderr),"freeze":pin(r/(stem+"_PROCESS_FREEZE.private.json")),
         "scope":"complete fresh child including imports, fixed input checks, proof or native work and retained outputs; excludes wrapper and HIA service discovery/build/verification"}
    write(receipt,row)
    d=os.open(r,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
    print(json.dumps(row,sort_keys=True),flush=True)
    if code!=0:raise SystemExit(1)
if __name__=="__main__":main()
