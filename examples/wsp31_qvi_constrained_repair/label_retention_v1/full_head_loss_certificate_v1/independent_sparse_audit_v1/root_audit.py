"""Independent sparse dual verifier. No original numerical modules or solver imports."""
import ast,gzip,hashlib,io,json,math,os,resource,signal,stat,struct,sys,time,zipfile
from fractions import Fraction as Q
from pathlib import Path
START=time.monotonic()
COUNTS={"checks":0,"compressed_chunks_read":0,"gzip_rows_framed":0,"selected_rows_decoded":0,
"exp_enclosures":0,"taylor_terms":0,"exact_parent_logit_rows":0,"head_products":0,
"new_model_forwards":0,"new_solver_calls":0,"new_training_steps":0,"platform_exp_log":0}
def need(ok,why):
    COUNTS["checks"]+=1
    if not ok:raise ValueError(why)
def sha(x):return hashlib.sha256(x).hexdigest()
def fq(x):return Q(int(x["numerator"]),int(x["denominator"]))
def rec(x):return {"numerator":str(x.numerator),"denominator":str(x.denominator)}
def read(path,size,digest):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_size==size and size<=2*1024**2,"bounded regular input")
        raw=f.read(size+1)
    need(len(raw)==size and sha(raw)==digest,"frozen input identity")
    return raw
def write(name,data):
    need("/" not in name and len(data)<=24*1024**2,"own output name/extent")
    with (OUT/name).open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    fd=os.open(OUT,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return {"name":name,"bytes":len(data),"sha256":sha(data)}
def doc(name,obj):return write(name,(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
S=1<<384
def outward(a,b):
    return Q((a.numerator*S)//a.denominator,S),Q(-((-b.numerator*S)//b.denominator),S)
def exp_enclosure(x):
    COUNTS["exp_enclosures"]+=1
    need(x<=0,"nonpositive exponent")
    if not x:return Q(1),Q(1)
    r=-x;m=0
    while r>Q(1,32):
        r/=2;m+=1
        need(m<=21,"fixed exponent range")
    term=total=Q(1);COUNTS["taylor_terms"]+=1
    for k in range(1,49):
        term=term*r/k;total+=term;COUNTS["taylor_terms"]+=1
    tail=(term*r/49)/(1-r/50)
    lo,hi=outward(1/(total+tail),1/total)
    for k in range(m):lo,hi=outward(lo*lo,hi*hi)
    need(0<=lo<=hi<=1,"independent exp interval")
    return lo,hi
def mul_interval(x,y):
    z=[a*b for a in x for b in y]
    return min(z),max(z)
def array_payload(archive,name,shape,dtype):
    info=archive.getinfo(name)
    need(info.file_size<=1024*1024 and not info.flag_bits&1,"NPY extent")
    b=archive.read(name)
    need(b[:6]==b"\x93NUMPY" and b[6:8] in (b"\x01\x00",b"\x02\x00",b"\x03\x00"),"NPY prefix")
    n=2 if b[6]==1 else 4
    length=int.from_bytes(b[8:8+n],"little")
    need(0<length<=65536,"NPY header size")
    start=8+n+length
    hdr=ast.literal_eval(b[8+n:start].decode("utf8" if b[6]==3 else "latin1"))
    need(hdr=={"descr":dtype,"fortran_order":False,"shape":shape},"NPY exact schema")
    width=1 if dtype=="|b1" else 8
    need(len(b)-start==math.prod(shape)*width,"NPY payload size")
    return b[start:]
def original_row(position):
    split,i=("fit",position) if position<5999 else ("development",position-5999)
    a=ARRAYS[split]
    phi=[Q(x) for x in struct.unpack_from("<8d",a["features"],i*64)]+[Q(1)]
    y=struct.unpack_from("<q",a["labels"],i*8)[0]
    row=struct.unpack_from("<q",a["row_ids"],i*8)[0]
    pred=struct.unpack_from("<q",a["prediction"],i*8)[0]
    correct=a["correct"][i]
    need(0<=y<10 and correct in (0,1) and bool(correct)==(y==pred),"baseline label identity")
    z=[sum((phi[k]*THETA[10*k+j] for k in range(9)),Q()) for j in range(10)]
    COUNTS["exact_parent_logit_rows"]+=1;COUNTS["head_products"]+=90
    return phi,y,row,correct,z
def validate_cut(record,intervals,phi):
    need(record["dyadic_precision_bits"]==192,"cut grid")
    c=[Q(int(v),1<<192) for v in record["class_dyadic_numerators"]]
    need(len(c)==10,"class cut dimension")
    rhs=Q(int(record["rhs_dyadic_numerator"]),1<<192)
    epsilon=sum((max(abs(a-v),abs(b-v)) for (a,b),v in zip(intervals,c)),Q())
    need(rhs>=sum(map(abs,phi),Q())*epsilon,"independent gradient enclosure inside stored cut slack")
    return c,rhs
def run(plan):
    base=Path(plan["base"])
    manifest_raw=read(base/"public/MANIFEST.json",plan["manifest"]["bytes"],plan["manifest"]["sha256"])
    manifest=json.loads(manifest_raw)
    need(manifest["private_inventory_complete"] and not manifest["evidence_finalization_errors"],"complete source inventory")
    table={x["name"]:x for x in manifest["private_files"]}
    def priv(name):
        v=table[name];return read(base/"private"/name,v["bytes"],v["sha256"])
    witness=json.loads(priv("MULTIPLIER_WITNESS.json"))
    target=json.loads(priv("TARGET.json"))
    certs={name:json.loads(priv(name)) for name in ("DUAL_JOINT.json","DUAL_CE_ONLY.json")}
    byrank={};em=[]
    for w in witness["nonzero_normalized_multipliers"]:
        weight=fq(w["normalized"]);need(weight>0,"positive normalized multiplier")
        role,index=w["role"],w["solver_row_index"]
        if role=="E":
            need(61128<=index<61137,"target multiplier layout")
            em.append((index-61128,weight))
        elif role in ("CE","Brier"):
            rank=index-(61137 if role=="CE" else 67929)
            need(0<=rank<6792,"protected multiplier layout")
            need(role not in byrank.setdefault(rank,{}),"unique multiplier row")
            byrank[rank][role]=weight
        else:raise ValueError("this frozen witness must have no R multipliers")
    need(sorted(byrank)==plan["selected_ranks"] and len(byrank)==70,"fixed sparse witness support")
    need(sum((v for i,v in em),Q())==1 and len(em)==1,"target simplex")
    global THETA,ARRAYS
    parent=read(**plan["parent"])
    need(len(parent)==1526,"parent binary extent")
    vals=struct.unpack("<90d",parent[806:])
    need(all(math.isfinite(v) for v in vals),"parent finite words")
    THETA=[Q(v) for v in vals]
    selected=json.loads(read(**plan["selection"]))
    original=read(**plan["baseline"])
    ARRAYS={}
    with zipfile.ZipFile(io.BytesIO(original)) as ar:
        for split,n in (("fit",5999),("development",1495)):
            ARRAYS[split]={k:array_payload(ar,split+"__"+k+".npy",
                (n,8) if k=="features" else (n,),"<f8" if k=="features" else "|b1" if k=="correct" else "<i8")
                for k in ("features","labels","row_ids","prediction","correct")}
    COUNTS["NPZ_arrays_decoded"]=10;COUNTS["checkpoint_numeric_words"]=90
    phi,y,row,correct,z=original_row(0)
    need(not correct and y==target["label"] and row==0 and phi==list(map(fq,target["feature"])) and
         z==list(map(fq,target["parent_logits"])),"target bound to retained checkpoint/features")
    comparators=[j for j in range(10) if j!=y]
    need(target["comparator_classes"]==comparators and fq(target["radius"])==1 and fq(target["tau"])==Q(1,1048576),"target domain")
    q0=[Q() for j in range(90)];target_term=Q()
    for i,weight in em:
        j=comparators[i];margin=z[y]-z[j]
        need(margin==fq(target["original_margins"][i]),"target margin")
        target_term+=weight*margin
        for k,a in enumerate(phi):
            q0[k*10+y]+=weight*a;q0[k*10+j]-=weight*a
    QV={name:list(q0) for name in certs}
    TERMS={name:{"target":target_term,"retention":Q(),"CE_RHS":Q(),"Brier_RHS":Q()} for name in certs}
    seen=set();qualified=[]
    for chunk in sorted(n for n in table if n.startswith("R_ROWS_")):
        raw=priv(chunk);COUNTS["compressed_chunks_read"]+=1
        chunk_index=int(chunk[7:10]);line_count=0
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            while True:
                line=stream.readline(65537)
                if not line:break
                need(len(line)<=65536 and line.endswith(b"\n"),"bounded complete JSONL record")
                rank=128*chunk_index+line_count;line_count+=1
                COUNTS["gzip_rows_framed"]+=1
                if rank not in byrank:continue
                item=json.loads(line);COUNTS["selected_rows_decoded"]+=1
                need(item["protected_rank"]==rank and rank not in seen,"sparse row rank")
                seen.add(rank)
                position=selected["protected_concatenated_positions"][rank]
                phi,y,row,correct,z=original_row(position)
                need(correct and item["concatenated_position"]==position and
                    item["original_row_id"]==row==selected["protected_original_row_ids"][rank] and
                    y==item["label"] and phi==list(map(fq,item["feature"])) and
                    z==list(map(fq,item["parent_logits"])),"sparse row original artifact binding")
                need(all(z[y]>=v for v in z) and item["exact_parent_correct_closure"],"source true-class closed cone")
                ep=[exp_enclosure(v-max(z)) for v in z]
                old=item["exponentials"]
                need(len(old)==10,"retained exponential length")
                for j,((lo,hi),entry) in enumerate(zip(ep,old)):
                    need(entry["class_index"]==j and
                        Q(int(entry["lower_numerator"]),1<<256)<=lo<=hi<=Q(int(entry["upper_numerator"]),1<<256),
                        "independent enclosure inside retained exp interval")
                slo=sum((a for a,b in ep),Q());shi=sum((b for a,b in ep),Q())
                need(slo>=1,"softmax denominator")
                probs=[(a/shi,min(Q(1),b/slo)) for a,b in ep]
                ce=[(a-int(j==y),b-int(j==y)) for j,(a,b) in enumerate(probs)]
                sqlo=sum((a*a for a,b in probs),Q());sqhi=min(Q(1),sum((b*b for a,b in probs),Q()))
                aggregate=(sqlo-probs[y][1],sqhi-probs[y][0]);br=[]
                for j,(a,b) in enumerate(probs):
                    lo,hi=mul_interval((a,b),(a-int(j==y)-aggregate[1],b-int(j==y)-aggregate[0]))
                    br.append((2*lo,2*hi))
                for role,weight in byrank[rank].items():
                    c,rhs=validate_cut(item[role+"_cut"],ce if role=="CE" else br,phi)
                    for name in certs:
                        if name=="DUAL_CE_ONLY.json" and role=="Brier":continue
                        TERMS[name][role+"_RHS"]+=weight*rhs
                        for k,a in enumerate(phi):
                            for j,b in enumerate(c):QV[name][k*10+j]-=weight*a*b
                qualified.append({"protected_rank":rank,"original_row_id":row,"roles":sorted(byrank[rank])})
        need(line_count==(128 if chunk_index<53 else 8),"fixed chunk row count")
    need(seen==set(byrank) and COUNTS["exp_enclosures"]==700 and COUNTS["gzip_rows_framed"]==6792,"complete sparse verification")
    results=[]
    for name,c in certs.items():
        need(QV[name]==list(map(fq,c["q"])),"all 90 coefficients reconstructed from checkpoint-bound exact cuts")
        need(all(TERMS[name][k]==fq(c["terms"][k]) for k in TERMS[name]),"all RHS terms reconstructed")
        support=sum(map(abs,QV[name]),Q());upper=sum(TERMS[name].values(),Q())+support
        need(support==fq(c["box_support"]) and upper==fq(c["upper_bound"]),"exact dual support and bound")
        need((upper<Q(1,1048576))==c["strictly_below_tau"],"exact final threshold")
        results.append({"certificate":name,"upper":rec(upper),"strictly_below_tau":c["strictly_below_tau"]})
    need(COUNTS["exact_parent_logit_rows"]==71 and COUNTS["head_products"]==6390,"fixed checkpoint algebra count")
    return {"status":"PASS_INDEPENDENT_SPARSE_CHECKPOINT_BOUND_DUAL_AUDIT","certificates":results,
        "selected_rows":qualified,"fixed_original_scope":"Ideal-real frozen affine head, original R and E; joint CE+Brier exclusion only. No F64 execution, full-model, NDU or live exclusion.",
        "independent_method":"degree48 at |r|<=1/32,384-bit outward exp; exact Fraction coefficient/RHS/L1 reconstruction",
        "not_executed":["original scientific modules","full 6792-row exp assembly","new LP/QP/BP/model/test/candidate"],
        "counts":COUNTS}
def archive_evidence(plan):
    base=Path(plan["base"]);m=plan["manifest"]
    manifest_raw=read(base/"public/MANIFEST.json",m["bytes"],m["sha256"])
    manifest=json.loads(manifest_raw)
    entries=[]
    for group,key in (("private","private_files"),("public","public_files")):
        for spec in manifest[key]:
            entries.append((group+"/"+spec["name"],base/group/spec["name"],spec["bytes"],spec["sha256"]))
    entries.append(("public/MANIFEST.json",base/"public/MANIFEST.json",m["bytes"],m["sha256"]))
    complete=plan["complete"]
    entries.append(("public/COMPLETE.json",base/"public/COMPLETE.json",complete["bytes"],complete["sha256"]))
    for key in ("parent","selection","baseline"):
        p=plan[key];entries.append(("inputs/"+Path(p["path"]).name,p["path"],p["size"],p["digest"]))
    need(len({n for n,p,s,d in entries})==len(entries),"unique evidence archive members")
    need(sum(s for n,p,s,d in entries)<23*1024**2,"bounded evidence archive")
    path=OUT/"full90_complete_certificate_evidence.zip"
    with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
        for name,p,size,digest in entries:
            z.writestr(name,read(p,size,digest))
    with path.open("rb") as f:os.fsync(f.fileno())
    fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    size=path.stat().st_size
    h=hashlib.sha256();g=hashlib.sha1(("blob "+str(size)+"\0").encode())
    with path.open("rb") as f:
        while True:
            b=f.read(65536)
            if not b:break
            h.update(b);g.update(b)
    COUNTS["archive_files"]=len(entries)
    COUNTS["archive_input_bytes_rehashed"]=sum(s for n,p,s,d in entries)
    return {"path":str(path),"bytes":size,"sha256":h.hexdigest(),"git_blob_sha1":g.hexdigest(),
        "members":len(entries),"compression":"ZIP_STORED","privacy":"heptatrader private research branch only",
        "verified_member_input_hashes":True,"archive_CRC_reread":False}
def main():
    global OUT
    need(len(sys.argv)==3,"source and plan hash args")
    orig=sys.orig_argv
    need(sha(orig[orig.index("-c")+1].encode())==sys.argv[1],"executed source hash")
    raw=sys.stdin.buffer.read(65537)
    need(len(raw)<=65536 and sha(raw)==sys.argv[2],"frozen plan hash")
    plan=json.loads(raw)
    need(plan["schema"]=="full90-independent-sparse-audit-plan-v1","plan schema")
    need(list(sys.version_info[:3])==[3,12,16],"qualified interpreter version")
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_FSIZE,(24*1024**2,)*2)
    def timeout(s,f):raise TimeoutError("55-second independent audit ceiling")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,55)
    OUT=Path(plan["out"])
    free=os.statvfs(OUT.parent)
    need(free.f_bavail*free.f_frsize>=256*1024**2,"minimum free space")
    OUT.mkdir(mode=0o700,exist_ok=False)
    doc("PLAN.json",plan)
    doc("INTENT.json",{"source_sha256":sys.argv[1],"plan_sha256":sys.argv[2],"new_model_forwards":0,"one_execution":True})
    try:
        result=run(plan)
        result["private_complete_evidence_archive"]=archive_evidence(plan)
    except BaseException as exc:
        result={"status":"FAILED_OR_UNRESOLVED","error":type(exc).__name__+": "+str(exc),"counts":COUNTS}
    result.update(source_sha256=sys.argv[1],plan_sha256=sys.argv[2],wall_seconds=time.monotonic()-START)
    identity=doc("RESULT.json",result)
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps({"status":result["status"],"result":identity,"wall_seconds":result["wall_seconds"],"counts":COUNTS},sort_keys=True))
    return 0 if result["status"].startswith("PASS_") else 1
if __name__=="__main__":raise SystemExit(main())
