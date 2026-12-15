"""One post-hoc structural proof refinement over frozen native receipts.
No model, solver, training, new native call, or numerical Bellman recurrence.
"""
import gzip,hashlib,json,os,re,resource,signal,stat,struct,sys,time,zlib
from fractions import Fraction as F
from pathlib import Path
S=1<<32
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_q32_retained_adapter_20261215_5177_v1")
INPUT=BASE/"attempt_v1"
OUT=BASE/"structural_refinement_v1"
ARMS=("A","Q26","B35","Q26_B35")
COUNTS={"complete_file_reads":0,"compressed_witness_decodes":0,"native_packets_decoded":0,
        "native_outputs_decoded":0,"interval_states_checked":0,"boolean_reverse_inductions":0,
        "all_state_pair_decisions":0,"checks":0}
START=time.monotonic()
def need(c,m):
    COUNTS["checks"]+=1
    if not c:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def pairs(xs):
    d={}
    for k,v in xs:
        need(k not in d,"duplicate JSON key");d[k]=v
    return d
def parse(b):
    need(len(b)<=8388608,"JSON cap")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in()).throw(ValueError(x)))
def frac(x):
    need(type(x) in (str,int),"rational type")
    if type(x) is str:need(len(x)<=4096 and re.fullmatch(r"-?[0-9]+(?:/[1-9][0-9]*)?",x),"rational syntax")
    f=F(x);need(max(f.numerator.bit_length(),f.denominator.bit_length())<=16384,"rational bit cap")
    return f
def directory(path):
    p=Path(path);need(p.is_absolute() and ".." not in p.parts,"absolute path")
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in p.parts[1:]:
            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=n
        return fd
    except BaseException:os.close(fd);raise
def read(name,pins):
    need(name in pins and name not in READ,"one read of fixed pinned member")
    p=Path(name);need(not p.is_absolute() and ".." not in p.parts,"fixed relative input")
    spec=pins[name];need(0<=spec["bytes"]<=1048576,"compressed/input cap")
    d=directory((INPUT/p).parent)
    try:f=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally:os.close(d)
    with os.fdopen(f,"rb") as st:
        a=os.fstat(st.fileno());need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_uid==os.getuid(),"owned input")
        need(a.st_size==spec["bytes"],"input size")
        b=st.read(1048577);z=os.fstat(st.fileno())
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"stable input")
    need(len(b)==spec["bytes"] and sha(b)==spec["sha256"],"complete input identity")
    READ.add(name);COUNTS["complete_file_reads"]+=1
    return b
def gz(b):
    d=zlib.decompressobj(16+zlib.MAX_WBITS);r=d.decompress(b,8388609)
    need(len(r)<=8388608 and d.eof and not d.unconsumed_tail and not d.unused_data,"one bounded gzip")
    COUNTS["compressed_witness_decodes"]+=1
    return parse(r)
def put(name,raw):
    need(Path(name).name==name and name not in WRITTEN and len(raw)<=8388608,"flat create-only output")
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=OUTFD)
    with os.fdopen(f,"wb") as st:
        need(st.write(raw)==len(raw),"complete evidence write");st.flush();os.fsync(st.fileno())
    os.fsync(OUTFD);WRITTEN[name]={"bytes":len(raw),"sha256":sha(raw)}
    return WRITTEN[name]
def rounding(x):
    a,b=divmod(x.numerator,x.denominator);return a+int(2*b>x.denominator or (2*b==x.denominator and a%2))
def prepare_quant(q,n,actions,edges):
    need(len(q["rows"])==n and sha(canon(q["rows"]))==q["rows_sha256"],"original graph row witness")
    rows=[];lookup={};ei=0
    for i,rr in enumerate(q["rows"]):
        out=[]
        for x in rr:
            a=x["flattened_row"];need(a==len(lookup),"ordered complete action rows")
            r=frac(x["source_reward_exact"]);collapse=r
            coeff={};es=[]
            for ordinal,e in enumerate(x["edges"]):
                p=frac(e["original_normalized_probability_exact"]);fee=frac(e["original_fee_exact"])
                child=e["child"];w=e["stored_weight_raw"]
                need(e["ordinal"]==ordinal and type(child) is int and i<child<n and p>=0 and 0<=w<=S,"original edge domain")
                collapse-=p*fee;coeff[child]=coeff.get(child,F(0))+p;es.append((child,w,p));ei+=1
            need(collapse==frac(x["collapsed_original_reward_exact"]),"exact original fee collapse")
            need(x["stored_reward_raw"]==rounding(F(S,4)*collapse),"independent exact reward rounding")
            need(not es or sum((z[2] for z in es),F(0))==1,"original normalized row")
            need(not es or sum(z[1] for z in es)==S,"stored row mass")
            need(sum((abs(F(w,S)-p) for _,w,p in es),F(0))<=F(len(es),S),"probability L1 bound")
            sig=(collapse,tuple((j,p) for j,p in sorted(coeff.items()) if p))
            record={"owner":i,"action":x["action"],"reward_raw":x["stored_reward_raw"],"edges":es,"signature":sig}
            lookup[a]=record;out.append(a)
        rows.append(out)
    need(len(lookup)==actions and ei==edges,"complete quantization extents")
    return rows,lookup
def decode_packet(raw,n,actions,edges,rows,lookup):
    need(len(raw)==48+32*n+32*actions+16*edges,"packet extent")
    need(struct.unpack_from("<6Q",raw)==(0x3142444e,n,actions,edges,0,0),"input header")
    first=0;edgefirst=0;chosen=[]
    ao=48+32*n;eo=ao+32*actions
    for i,rr in enumerate(rows):
        need(struct.unpack_from("<QQQq",raw,48+32*i)==(0,first,len(rr),0),"state descriptor")
        legal=[]
        for a in rr:
            mask,start,count,r=struct.unpack_from("<QQQq",raw,ao+32*a);x=lookup[a]
            need(mask in (0,1) and (start,count,r)==(edgefirst,len(x["edges"]),x["reward_raw"]),"action descriptor")
            if mask:legal.append(a)
            for child,w,p in x["edges"]:
                need(struct.unpack_from("<QQ",raw,eo+16*edgefirst)==(child,w),"original edge order and words");edgefirst+=1
        need(len(legal)==1,"one fixed-policy legal row")
        chosen.append(legal[0]);first+=len(rr)
    need(first==actions and edgefirst==edges,"packet tail")
    COUNTS["native_packets_decoded"]+=1
    return chosen
def decode_output(raw,n,actions,edges,choices):
    need(len(raw)==24+16*n and struct.unpack_from("<3Q",raw)==(n,actions,edges),"output extent/header")
    vals=[]
    for i,a in enumerate(choices):
        v,c=struct.unpack_from("<qQ",raw,24+16*i)
        need(c==a and -(1<<41)<v<(1<<41),"fixed output row/value domain");vals.append(v)
    COUNTS["native_outputs_decoded"]+=1
    return vals
def classify(l,u,b):
    return "CERTIFIED_NON_DROP" if l>=b else "CERTIFIED_DROP" if u<b else "UNRESOLVED"
READ=set();WRITTEN={};OUTFD=None
def main():
    global OUTFD
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,45)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE,(8388608,8388608));resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    aff=os.sched_getaffinity(0);need(bool(aff),"CPU affinity");os.sched_setaffinity(0,{min(aff)})
    raw=sys.stdin.buffer.read(1048577);need(len(raw)<=1048576 and sha(raw)==sys.argv[1],"frozen plan hash")
    plan=parse(raw);body=sys.orig_argv[sys.orig_argv.index("-c")+1].encode()
    need(sha(body)==plan["source_sha256"] and plan["input_root"]==str(INPUT) and plan["output"]==str(OUT),"frozen exact source/paths")
    need(plan["schema"]=="wsp-fixed-policy-structural-refinement-v1" and len(plan["files"])==55,"exact fixed input set")
    parent=directory(BASE)
    try:os.mkdir(OUT.name,mode=0o700,dir_fd=parent);os.fsync(parent)
    finally:os.close(parent)
    OUTFD=directory(OUT)
    put("PLAN.json",raw);put("audit.py",body)
    pins=plan["files"]
    complete=parse(read("public/COMPLETE.json",pins));manifest=parse(read("public/MANIFEST.json",pins))
    result=parse(read("public/RESULTS.json",pins))
    need(complete["status"]==result["status"]=="MEASUREMENT_COMPLETE" and
         complete["result"]==pins["public/RESULTS.json"] and complete["manifest"]==pins["public/MANIFEST.json"],"actual completion bindings")
    for name,pin in pins.items():
        if name not in ("public/COMPLETE.json","public/MANIFEST.json"):need(manifest["files"][name]==pin,"manifest input binding")
    reports={(r["world_index"],r["law"],r["mode"]):r for r in result["groups_and_modes"]}
    summary=[]
    for world in (0,1):
        for law in ("learned","independent"):
            tag=str(world)+"_"+law;n=459 if world==0 else 545
            actions=1757 if world==0 else 2031;edges=512 if world==0 else 616
            q=gz(read("private/QUANTIZATION_"+tag+".json.gz",pins))
            need(q["graph_sha256"]==reports[(world,law,"A")]["source_graph_sha256"],"same original graph identity")
            rows,lookup=prepare_quant(q,n,actions,edges)
            entries={};policy={};values={}
            for arm in ARMS:
                name=tag+"_"+arm
                policy[arm]=decode_packet(read("private/INPUT_"+name+".bin",pins),n,actions,edges,rows,lookup)
                values[arm]=decode_output(read("private/OUTPUT_"+name+".bin",pins),n,actions,edges,policy[arm])
                record=gz(read("private/INTERVALS_"+name+".json.gz",pins))
                rep=reports[(world,law,arm)];ee=record["states"];need(len(ee)==n,"full original state population")
                need(sha(canon(values[arm]))==rep["returned_value_raw_sha256"] and
                     sha(canon(policy[arm]))==rep["returned_chosen_rows_sha256"],"raw output digest crosslink")
                need(sha(canon([lookup[a]["action"] for a in policy[arm]]))==rep["original_action_id_sha256"],"original action digest")
                for i,e in enumerate(ee):
                    need(e["state_index"]==i and e["integer_value_raw"]==values[arm][i] and
                         e["integer_chosen_flattened_row"]==policy[arm][i] and
                         e["original_action_id"]==lookup[policy[arm][i]]["action"],"per-state native/output witness")
                    lo,hi=F(4*values[arm][i]-95,S),F(4*values[arm][i]+95,S)
                    need(lo==frac(e["normalized_lower_exact"]) and hi==frac(e["normalized_upper_exact"]),"frozen exact interval")
                    v=frac(e["retained_exact_normalized_value"]);need(lo<=v<=hi,"independent retained containment")
                    COUNTS["interval_states_checked"]+=1
                entries[arm]=ee
            groupflags={}
            for arm in ARMS:
                for baseline in ("A","Q26"):
                    eq=[False]*n
                    for i in range(n-1,-1,-1):
                        a,b=lookup[policy[arm][i]]["signature"],lookup[policy[baseline][i]]["signature"]
                        eq[i]=a==b and all(eq[j] for j,p in a[1])
                    COUNTS["boolean_reverse_inductions"]+=1
                    before={s:0 for s in ("CERTIFIED_NON_DROP","CERTIFIED_DROP","UNRESOLVED")}
                    after=dict(before);flags=[]
                    for i,e in enumerate(entries[arm]):
                        bv=frac(entries[baseline][i]["retained_exact_normalized_value"])
                        old=e["compared_with"][baseline];lo=frac(e["normalized_lower_exact"]);hi=frac(e["normalized_upper_exact"])
                        need(frac(old["baseline_exact"])==bv and old["status"]==classify(lo,hi,bv),"original zero-tolerance gate")
                        before[old["status"]]+=1
                        if eq[i]:
                            need(frac(e["retained_exact_normalized_value"])==bv and old["status"]!="CERTIFIED_DROP","structural exact equality consistency")
                        status="CERTIFIED_NON_DROP" if eq[i] else old["status"]
                        after[status]+=1;flags.append(int(eq[i]))
                        COUNTS["all_state_pair_decisions"]+=1
                    need(before==reports[(world,law,arm)]["all_state_comparisons"][baseline],"original summary count consistency")
                    name=arm+"_vs_"+baseline;groupflags[name]=flags
                    summary.append({"world_index":world,"law":law,"arm":arm,"baseline":baseline,"states":n,
                       "arithmetic_before":before,"structural_exact_equal":sum(flags),"combined_after":after,
                       "all_states_non_drop":after["CERTIFIED_DROP"]==after["UNRESOLVED"]==0})
            put("EQUALITY_FLAGS_"+tag+".json.gz",gzip.compress(canon(groupflags),mtime=0))
    need(READ==set(pins) and COUNTS["complete_file_reads"]==55 and COUNTS["compressed_witness_decodes"]==20
         and COUNTS["native_packets_decoded"]==COUNTS["native_outputs_decoded"]==16
         and COUNTS["interval_states_checked"]==8032 and COUNTS["boolean_reverse_inductions"]==32
         and COUNTS["all_state_pair_decisions"]==16064,"exact complete scope")
    final={"schema":"wsp-fixed-policy-structural-refinement-result-v1","status":"PASS_STRUCTURAL_REFINEMENT",
       "plan_sha256":sha(raw),"source_sha256":sha(body),"source_RESULT_sha256":pins["public/RESULTS.json"]["sha256"],
       "counts":dict(COUNTS),"summaries":summary,"new_native_model_solver_training_calls":0,
       "new_numeric_Bellman_value_recurrences":0,"boolean_reverse_inductions":32,
       "original_arithmetic_evidence_unchanged":True,"fresh_holdout":False,"production_adoption":False,
       "scope":"Same retained ideal-real original normalized fixed-law graphs. Exact equality follows by reverse induction on equal collapsed reward and aggregated transition coefficients with equal descendant policy values. Rounded packet equality alone is not used.",
       "graph_witness_provenance":"Original adapter's full graph witness and source hashes; original raw graph is not re-decoded in this post-hoc audit.",
       "wall_seconds":time.monotonic()-START}
    identity=put("RESULT.json",(json.dumps(final,sort_keys=True,indent=2)+"\n").encode())
    mi=put("MANIFEST.json",(json.dumps({"files":dict(WRITTEN)},sort_keys=True,indent=2)+"\n").encode())
    put("COMPLETE.json",canon({"status":"PASS_STRUCTURAL_REFINEMENT","result":identity,"manifest":mi,"plan_sha256":sha(raw)}))
    print(json.dumps({"status":final["status"],"result":identity,"counts":COUNTS,"wall_seconds":time.monotonic()-START}),flush=True)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        failure={"status":"FAILED_NO_RETRY","type":type(e).__name__,"message":str(e)[:1024],"counts":COUNTS,"new_native_model_solver_training_calls":0}
        if OUTFD is not None:
            try:put("FAILURE.json",canon(failure))
            except BaseException:pass
        print(json.dumps(failure),flush=True)
        raise
