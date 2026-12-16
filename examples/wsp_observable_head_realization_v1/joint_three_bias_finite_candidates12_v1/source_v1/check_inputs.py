"""One metadata-only whole-byte readiness pass. Never decode a checkpoint/array/graph."""
from pathlib import Path
import argparse,datetime,os,resource,signal,time,traceback
from common import need,read,parse,identity,canonical,source_verify,syncdir
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser();p.add_argument("--output-root",type=Path,required=True)
    a=p.parse_args();os.umask(0o077)
    root=a.output_root;need(root.is_absolute() and not root.exists(),"new readiness namespace")
    source=identity((HERE/"SOURCE_SEAL.json").read_bytes());source_verify(HERE,source)
    pins=parse((HERE/"INPUT_PINS.json").read_bytes());paths=parse((HERE/"ORIGINAL_ROLE_PATHS.json").read_bytes())
    need(set(pins["roles"])==set(paths),"fixed complete input role set")
    os.sched_setaffinity(0,{0})
    for k,n in ((resource.RLIMIT_AS,256*1024**2),(resource.RLIMIT_CPU,20),(resource.RLIMIT_FSIZE,4*1024**2)):
        old=resource.getrlimit(k)
        need(all(v==resource.RLIM_INFINITY or v>=n for v in old),"enough inherited metadata allowance")
        resource.setrlimit(k,(n,n))
    def alarm(*_):raise TimeoutError("byte-readiness deadline")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(45)
    root.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(root.parent);syncdir(root)
    begin=time.monotonic();done={};total=0
    def save(name,d):
        b=canonical(d)+b"\n"
        with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        syncdir(root);return identity(b)
    save("INTENT.json",{"source_seal":source,"expected":pins["summary"],"no_retry":True,"model_DP_numpy_imports":0})
    try:
        for k in sorted(paths):
            b=read(paths[k],pins["roles"][k]);total+=len(b);done[k]=identity(b);del b
        need({"roles":len(done),"bytes":total}==pins["summary"],"all273 original whole bytes")
        result={"status":"COMPLETE_INPUT_BYTES_ONLY","source_seal":source,"roles":done,
            "paths":paths,"summary":pins["summary"],"wall_seconds":time.monotonic()-begin,
            "model_DP_numpy_imports":0,"candidate_parameter_decodes":0,
            "originals_unchanged":True,"future_actual_read_reverification_required":True}
        pin=save("READINESS.json",result);print(__import__("json").dumps({"receipt":pin,"path":str(root/"READINESS.json")}),flush=True)
    except BaseException as e:
        try:save("FAILURE.json",{"error":type(e).__name__,"message":str(e),"completed":done,
             "bytes_read":total,"partial_retained":True,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
