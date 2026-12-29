#!/usr/bin/env python3
"""One source-bound synthetic regression run. No HIA or scientific execution."""
import argparse,hashlib,json,os
from pathlib import Path
import resource,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def write(path,value):
    raw=value if type(value) is bytes else (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(raw)
def snapshots(protocol):
    out={}
    for relative,identity in protocol["source_files"].items():
        p=HERE/relative
        assert p.resolve(strict=True)==p and p.is_file()
        out[relative]=pin(p.read_bytes());assert out[relative]==identity,relative
    return out
def main(args):
    started=time.monotonic()
    assert sys.flags.isolated and sys.flags.no_site
    raw=args.protocol.read_bytes();protocol=json.loads(raw)
    assert pin(raw)["sha256"]==args.protocol_sha256 and protocol["status"]=="prepared_not_executed"
    approval=json.loads(args.approval.read_bytes())
    assert approval["approved"] is True and approval["scope"]=="synthetic_transaction_recovery_only"
    assert approval["protocol_sha256"]==args.protocol_sha256
    assert approval["operation_key"]==protocol["fixture_operation_key"]
    os.umask(0o077)
    output=HERE/"fixture_q1";output.mkdir(mode=0o700,exist_ok=False)
    temporary=output/"tmp";temporary.mkdir(mode=0o700)
    result={"passed":False,"schema":"hepta.fixed-copy-patch-wrapper-synthetic-result.v1",
            "protocol":pin(raw),"new_native":0,"new_Core":0,"new_owned":0,"new_model":0,
            "new_RN_reference":0,"new_v2":0,"new_slot":0}
    try:
        before=snapshots(protocol);result["sources_before"]=before
        membership=[x.split("::",1)[1] for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::")]
        assert len(membership)==1
        cg=Path("/sys/fs/cgroup")/membership[0].lstrip("/")
        quota,period=(cg/"cpu.max").read_text().split()
        assert (cg/"memory.max").read_text().strip()==str(256*1024**2)
        assert quota!="max" and int(quota)*100==int(period)*100 and os.getpriority(os.PRIO_PROCESS,0)==19
        result["resource"]={"memory_max":str(256*1024**2),"cpu_max":[quota,period],"nice":19}
        command=["/usr/bin/python3","-I","-S",str(HERE/"test_patch_reply_bridge.py"),"-v"]
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(temporary)}
        with (output/"stdout.log").open("xb") as out,(output/"stderr.log").open("xb") as err:
            completed=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                cwd=HERE,env=env,timeout=45,check=False)
        result["command"]=command;result["exit_code"]=completed.returncode
        stdout=(output/"stdout.log").read_bytes();stderr=(output/"stderr.log").read_bytes()
        result["stdout"]=pin(stdout);result["stderr"]=pin(stderr)
        assert completed.returncode==0 and b"Ran 5 tests in " in stderr and stderr.rstrip().endswith(b"OK")
        result["tests"]=5
        after=snapshots(protocol);assert after==before
        result["sources_after"]=after
        result["passed"]=True
    except BaseException as error:
        result["failure"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    result["wall_seconds"]=time.monotonic()-started
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result["child_CPU_seconds"]=usage.ru_utime+usage.ru_stime
    identity=write(output/"RESULT.json",result)
    print(json.dumps({"passed":result["passed"],"tests":result.get("tests"),"result":identity},sort_keys=True))
    return 0 if result["passed"] else 1
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol",type=Path,required=True)
    parser.add_argument("--protocol-sha256",required=True)
    parser.add_argument("--approval",type=Path,required=True)
    raise SystemExit(main(parser.parse_args()))
