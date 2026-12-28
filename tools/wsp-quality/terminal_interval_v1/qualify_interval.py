"""Actual new-ELF calls on4410 boundaries and2772 saved TRAIN intervals."""
import argparse,gzip,hashlib,json,math,os,platform,struct,time
from pathlib import Path
from native_interval import NativeIntervalSelector
NATIVE_SHA="e6139107669e369ae743003c09e818d1f27863fb3dfdcb68517f8aadee2c6f64"
TRAIN_PIN={"bytes":75040,"sha256":"c616a4779b2334b133529c3acd64d3d71f86a75a85e72e10c04fea3d7aeabadd"}
EDGE_PIN={"bytes":732,"sha256":"da9ec09db19082653d95e6ec28c45e0bdeea2a2ef06927ea3fc18eab58ce7b48"}
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def reference(a,l,u):
    if a>5:return 7
    lower,upper=[struct.unpack("<d",struct.pack("<Q",x))[0] for x in (l,u)]
    if not math.isfinite(lower) or not math.isfinite(upper) or not 0<=lower<=1 or not 0<=upper<=1:return 6
    if lower>upper:return 8
    if a<4:return a
    if lower>.5:return 5
    if upper<.5:return 4
    return a
def write(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(raw)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","rows","edge-domain","out"):p.add_argument("--"+n,type=Path,required=True)
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time()
    native=None;current=None;calls=0;counts={"edge":0,"TRAIN_point":0,"TRAIN_full":0};point_changed=[];wide_changed=[]
    trace=args.out/"OBSERVATIONS.private.jsonl"
    try:
        row_raw=args.rows.read_bytes();edge_raw=args.edge_domain.read_bytes()
        assert pin(row_raw)==TRAIN_PIN and pin(edge_raw)==EDGE_PIN
        rows=json.loads(gzip.decompress(row_raw));domain=json.loads(edge_raw)
        assert len(rows)==1386
        actions=[int(x,16) for x in domain["actions_hex"]]
        endpoints=[int(x,16) for x in domain["endpoint_words_hex"]]
        assert len(actions)==10 and len(endpoints)==21
        freeze={"schema":"hepta.wsp.interval-terminal-native-qualification-freeze.v1",
                "frozen_unix_ns":time.time_ns(),"native":pin(args.native.read_bytes()),
                "TRAIN_rows":TRAIN_PIN,"edge_domain":EDGE_PIN,
                "source":pin(Path(__file__).read_bytes()),"wrapper":pin(Path(__file__).with_name("native_interval.py").read_bytes()),
                "expected_calls":7182,"calibration_or_model_quality_evaluation":False}
        assert freeze["native"]["sha256"]==NATIVE_SHA
        write(args.out/"FREEZE.public.json",freeze)
        with trace.open("xb",buffering=0) as log:
            with NativeIntervalSelector(args.native,NATIVE_SHA) as native:
                def call(phase,words,feature_ref=None):
                    nonlocal current,calls
                    current={"phase":phase,"phase_index":counts[phase],"arguments_hex":[f"{w:016x}" for w in words],
                             "feature_ref":feature_ref}
                    expected=reference(*words);returned=native.select_words(*words)
                    row={**current,"expected":expected,"returned":returned,"matched":returned==expected}
                    data=(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n").encode()
                    view=memoryview(data)
                    while view:
                        n=log.write(view)
                        if n is None or n<=0:raise OSError("short observation write")
                        view=view[n:]
                    os.fsync(log.fileno())
                    calls+=1;counts[phase]+=1
                    if returned!=expected:raise AssertionError(row)
                    return returned
                for a in actions:
                    for l in endpoints:
                        for u in endpoints:call("edge",(a,l,u))
                for row in rows:
                    action=row["parent_action"];probability=row["analytic_bank_p"]
                    assert type(action) is int and 0<=action<=5 and math.isfinite(probability) and 0<=probability<=1
                    word=struct.unpack("<Q",struct.pack("<d",probability))[0]
                    returned=call("TRAIN_point",(action,word,word),row["feature_ref"])
                    if returned!=action:point_changed.append(row["feature_ref"])
                for row in rows:
                    action=row["parent_action"];returned=call("TRAIN_full",(action,0,0x3ff0000000000000),row["feature_ref"])
                    if returned!=action:wide_changed.append(row["feature_ref"])
                assert native.calls==calls==7182
        assert counts=={"edge":4410,"TRAIN_point":1386,"TRAIN_full":1386} and wide_changed==[]
        assert pin(args.rows.read_bytes())==TRAIN_PIN and pin(args.edge_domain.read_bytes())==EDGE_PIN
        compressed=args.out/"OBSERVATIONS.private.jsonl.gz"
        compressed.write_bytes(gzip.compress(trace.read_bytes(),mtime=0))
        result={"schema":"hepta.wsp.interval-terminal-native-qualification.v1","passed":True,
                "native":freeze["native"],"TRAIN_rows":TRAIN_PIN,"edge_domain":EDGE_PIN,
                "freeze":pin((args.out/"FREEZE.public.json").read_bytes()),
                "observations":pin(trace.read_bytes()),"compressed_observations":pin(compressed.read_bytes()),
                "source":freeze["source"],"wrapper":freeze["wrapper"],
                "native_calls":counts,"total_native_calls":calls,"mismatches":0,
                "TRAIN_point_changed_directions":len(point_changed),"TRAIN_full_changed_directions":len(wide_changed),
                "new_Actor_calls":0,"new_worlds":0,"new_entropy":0,"new_training_steps":0,"new_holdout_reads":0,"GPU_used":False,
                "intervals_actually_calibrated":False,"model_quality_or_deployment_authority":False,
                "CPU_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-start,
                "scope":"actual newELF semantics only; per-output fsync included, no inference or calibration",
                "environment":{"python":platform.python_version(),"machine":platform.machine(),"system":platform.system()}}
        write(args.out/"CHANGED_TRAIN_REFS.private.json",{"point":point_changed,"full_interval":wide_changed})
        final=write(args.out/"RESULT.public.json",result)
        print(json.dumps({"passed":True,"calls":calls,"counts":counts,"result":final},sort_keys=True))
    except BaseException as error:
        write(args.out/"FAILURE.private.json",{"type":type(error).__name__,"message":str(error),
              "last_attempt":current,"completed_observations":calls,"native_attempted_calls":None if native is None else native.calls,
              "observations":pin(trace.read_bytes()) if trace.exists() else None,
              "CPU_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-start})
        raise
if __name__=="__main__":main()
