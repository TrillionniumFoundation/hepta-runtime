"""Independent retained Q147 certificate audit. Stdlib only, no producer imports."""
import argparse,collections,gzip,hashlib,io,json,math,os,resource,shutil,signal,stat,struct,sys,time,zipfile
from pathlib import Path
from fractions import Fraction as F
C=collections.Counter()
def need(ok,msg):
    C["checks_attempted"]+=1
    if not ok:raise ValueError(msg)
    C["checks_passed"]+=1
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def rec(b):return {"bytes":len(b),"sha256":sha(b)}
def parse(b):
    def pairs(xs):
        x={}
        for k,v in xs:
            need(k not in x,"duplicate JSON key");x[k]=v
        return x
    def bad(_):raise ValueError("nonfinite JSON")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns
def raw_file(path,pin,cap=16*1024*1024):
    C["pinned_file_reads_started"]+=1
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size==pin["bytes"]<=cap,"pinned extent")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(st)==stable(os.fstat(fd)) and rec(b)==pin,"pinned stable bytes")
        C["pinned_file_reads_completed"]+=1;C["pinned_file_bytes"]+=len(b)
        return b
    finally:os.close(fd)
def fraction(x):
    need(type(x) is str and 0<len(x)<8192,"bounded rational text")
    f=F(x);need(str(f)==x and max(f.numerator.bit_length(),f.denominator.bit_length())<16384,"canonical rational")
    return f
def fword(x):
    need(type(x) in (float,int) and math.isfinite(float(x)),"finite source word")
    z=float(x)
    if type(x) is int:need(int(z)==x,"exact integer-to-F64")
    return F.from_float(z)
def word(x):return struct.pack("<d",float(x))
class Output:
    def __init__(self,path,cap):
        self.root=Path(path);self.root.mkdir(exist_ok=False);(self.root/"private").mkdir()
        self.files={};self.total=0;self.cap=cap
    def save(self,name,obj):
        b=(canon(obj)+"\n").encode()
        need(name not in self.files and self.total+len(b)<=self.cap,"bounded create-only evidence")
        fd=os.open(self.root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(os.dup(fd),"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        finally:os.close(fd)
        self.files[name]=rec(b);self.total+=len(b);return self.files[name]
def selected_rows(plan,pins,out,check):
    root=Path(plan["paths"]["LP_output"]);pp=pins["LP_output_files"]
    read=lambda n:parse(raw_file(root/n,pp[n]))
    result=read("RESULTS.json");manifest=read("OUTPUT_MANIFEST.json");assembly=read("ROW_ASSEMBLY.json")["report"]
    for n in ("RESULTS.json","ROW_ASSEMBLY.json","private/ORIGINAL_EXACT_DUAL.json",
              "private/ORIGINAL_ROWS.jsonl.gz","private/SOLVER_RETURN.json"):
        need(manifest["files"][n]==pp[n],"original output manifest chain")
    need(result["request_id"]==plan["LP_request_id"] and result["source_seal"]["sha256"]==plan["LP_source_seal"],"fixed LP source owner")
    need(result["status"]=="EXACT_REAL_CLOSED_LABEL_BOX_EXCLUDED" and result["encoding"] is None
         and result["accepted"] is False and result["counts"]["actual_HiGHS_h_run_attempts"]==1
         and result["counts"]["candidate_encodings_started"]==result["counts"]["complete_original_Actor_calls"]==0,"original negative result preserved")
    dual=read("private/ORIGINAL_EXACT_DUAL.json");solver=read("private/SOLVER_RETURN.json")
    support=dual["support"];need(len(support)==46,"fixed46 support only")
    rows=solver["row_dual"];need(len(rows)==assembly["rows"]==18655 and all(type(v) in (int,float) and math.isfinite(float(v)) for v in rows),"original finite rowdual extent")
    positives=[i for i,v in enumerate(rows) if v>0]
    C["numeric_proposal_row_duals_inspected"]=len(rows)
    expected=sorted(positives,key=lambda i:(-float(rows[i]),i))[:1024]
    need([s["row"] for s in support]==expected and len(positives)==46,"original deterministic support")
    total=sum((F.from_float(float(rows[i])) for i in expected),F(0))
    need(total==fraction(dual["normalization_raw_sum_exact"]) and total>0,"raw exact normalization")
    for s in support:
        need(word(float.fromhex(s["solver_row_dual_word"]))==word(rows[s["row"]]),"listed raw multiplier word")
        need(fraction(s["mu_exact"])==F.from_float(float(rows[s["row"]]))/total>0,"independent exact mu")
    need(sum((fraction(s["mu_exact"]) for s in support),F(0))==1,"nonnegative exact simplex")
    need(dual["normalized_row_sum_exact"]=="1" and dual["cap_only_mass_exact"]=="0","real row-mass certificate")
    packed=raw_file(root/"private/ORIGINAL_ROWS.jsonl.gz",pp["private/ORIGINAL_ROWS.jsonl.gz"])
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as f:unpacked=f.read(32*1024*1024+1)
    C["row_table_gzip_decodes"]+=1;C["row_table_uncompressed_bytes"]=len(unpacked)
    need(len(unpacked)==assembly["uncompressed_bytes"] and sha(unpacked)==assembly["uncompressed_sha256"],"original logical row table")
    lines=unpacked.splitlines();need(len(lines)==18655,"row table extent")
    chosen={}
    for s in support:
        check();r=parse(lines[s["row"]]);C["selected_row_JSON_decodes"]+=1
        for k in ("row","flat","location","target","competitor","strict"):
            need(r[k]==s[k],"support to original row identity")
        need(fraction(r["m_exact"])==fraction(s["original_m_exact"]),"original recorded margin")
        chosen[s["row"]]=r
    return result,dual,support,chosen

def rebuild(plan,pins,dual,support,table,check):
    ip=pins["original_inputs"];cb=pins["cache_binding"];base=Path(plan["paths"]["capture_root"])
    capture=parse(raw_file(base/"RESULTS.json",cb["RESULTS.json"]))
    cm=parse(raw_file(base/"OUTPUT_MANIFEST.json",cb["OUTPUT_MANIFEST.json"]))
    need(capture["request_id"]==cb["request_id"] and capture["source_seal"]["sha256"]==cb["source_seal_sha256"],"original captured local H owner")
    need(capture["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE" and capture["profile"]==cb["profile"],"passed capture provenance")
    reports={r["world"]:r for r in capture["worlds"]}
    offsets={};n=0
    for r in capture["worlds"]:offsets[r["world"]]=n;n+=r["states"]
    need(n==15066 and len(reports)==32,"original H state extent")
    pp=raw_file(plan["paths"]["parent_gzip"],ip["parent_gzip"])
    with gzip.GzipFile(fileobj=io.BytesIO(pp)) as f:b=f.read(2*1024*1024+1)
    need(len(b)<=2*1024*1024,"bounded original parent decode");C["parent_checkpoint_decodes"]+=1
    parent=parse(b);need(rec(canon(parent).encode())==ip["parent_canonical"],"original full parent canonical identity")
    w,bias=parent["network"]["w2"],parent["network"]["b2"]
    need(len(w)==len(bias)==4 and all(len(x)==48 for x in w),"original4x48 separate-bias layout")
    theta=[[fword(x) for x in w[r]]+[fword(bias[r])] for r in range(3)]
    C["parent_Q_words_rationalized"]=147
    byworld=collections.defaultdict(list)
    for s in support:
        world,index=s["location"];need(world in reports and type(index) is int and 0<=index<reports[world]["states"],"selected support location")
        need(s["flat"]==offsets[world]+index,"original flat/state mapping")
        byworld[world].append(s)
    rows={};q=[F(0)]*147;beta=F(0)
    split=collections.Counter();pairs=collections.Counter();ticks=collections.Counter()
    structural=collections.Counter();margin_sign=collections.Counter();strict_count=0;strict_mass=F(0);target_mass=F(0)
    fd=os.open(plan["paths"]["private_zip"],os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size==ip["private_zip"]["bytes"],"original ZIP extent")
        hh=hashlib.sha256()
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                check();v=f.read(1024*1024)
                if not v:break
                hh.update(v);C["original_ZIP_bytes_hashed"]+=len(v)
        need(hh.hexdigest()==ip["private_zip"]["sha256"],"original whole ZIP SHA")
        with os.fdopen(os.dup(fd),"rb") as fp:
            fp.seek(0)
            with zipfile.ZipFile(fp) as z:
                need(len(z.infolist())==192 and len(set(z.namelist()))==192,"original unique192 members")
                def member(name):
                    pin=ip["selected_files"][name];need(z.getinfo(name).file_size==pin["bytes"]<=16*1024*1024,"selected original member extent")
                    with z.open(name) as f:raw=f.read(pin["bytes"]+1)
                    need(rec(raw)==pin,"selected original member SHA")
                    C["original_member_decompressions"]+=1;C["original_member_bytes"]+=len(raw)
                    return parse(raw)
                for world,selected in byworld.items():
                    check();report=reports[world];n=report["states"]
                    hn,yn=f"private/{world}.H49.f64",f"private/{world}.target.i64"
                    need(cb["files"][hn]==cm["files"][hn]==report["H"] and cb["files"][yn]==cm["files"][yn]==report["target"],"capture H/target pin links")
                    hr=raw_file(base/hn,cb["files"][hn]);yr=raw_file(base/yn,cb["files"][yn])
                    need(len(hr)==n*49*8 and len(yr)==n*8,"original raw cache shapes")
                    inp=member(f"private/{world}/INPUTS.json");C["retained_INPUTS_JSON_decodes"]+=1
                    C["incidental_raw_graph_JSON_objects"]+=2
                    need(set(inp["raw"])=={"learned","independent"},"retained two-law metadata")
                    del inp["raw"]
                    old=member(f"private/{world}/FORWARD.json");C["retained_FORWARD_JSON_decodes"]+=1
                    need(len(inp["states"])==len(inp["masks"])==len(inp["state_keys"])==len(old["scores"]["A"])==len(old["actions"]["A"])==n,"selected world complete row extent")
                    need(sha(canon(inp["state_keys"]).encode())==report["state_order_sha256"],"H rows linked to original state order")
                    C["selected_worlds"]+=1
                    for s in selected:
                        check();i=s["location"][1];row=table[s["row"]];y,j=s["target"],s["competitor"]
                        need(type(y) is int and type(j) is int and 0<=y<6 and 0<=j<6 and y!=j and (y in (1,2,3) or j in (1,2,3)),"legal variable comparison role")
                        mask=inp["masks"][i];state=inp["states"][i]
                        need(len(mask)==6 and all(type(v) is bool for v in mask) and mask[y] and mask[j],"target and competitor legal in original mask")
                        need(canon(state)==inp["state_keys"][i],"selected canonical state identity")
                        label=struct.unpack_from("<q",yr,i*8)[0];C["target_words_decoded"]+=1
                        fixed=(world=="iid_00" and i==245)
                        required=1 if fixed else old["actions"]["A"][i]
                        need(label==y==required,"fixed single target or retained A label")
                        if fixed:need(old["actions"]["A"][i]==3,"fixed original REPAIR->WAIT")
                        strict=j<y;need(s["strict"] is strict and row["strict"] is strict,"original first-index strict flag")
                        hraw=hr[i*49*8:(i+1)*49*8];hv=struct.unpack("<49d",hraw)
                        C["H_rows_decoded"]+=1;C["H_words_decoded"]+=49
                        need(all(math.isfinite(v) and abs(v)<=1 for v in hv[:48]) and word(hv[48])==word(1.0),"original captured finite tanh/bias words")
                        h=[F.from_float(v) for v in hv]
                        saved=old["scores"]["A"][i];need(len(saved)==6,"original saved score extent")
                        def score(a):
                            if a not in (1,2,3):C["fixed_terminal_words_used"]+=1;return fword(saved[a])
                            r=a-1;total=F(0)
                            for k in range(48):
                                total+=theta[r][k]*h[k];C["independent_parent_products"]+=1
                            C["independent_parent_readouts"]+=1
                            return total+theta[r][48]
                        my,mj=score(y),score(j);m=my-mj;mu=fraction(s["mu_exact"])
                        need(m==fraction(s["original_m_exact"])==fraction(row["m_exact"]),"independent original exact margin")
                        beta+=mu*m
                        for a,sign in ((y,1),(j,-1)):
                            if a not in (1,2,3):continue
                            for k in range(49):
                                q[(a-1)*49+k]+=mu*sign*h[k];C["independent_dual_coefficient_products"]+=1
                        split[world.split("_")[0]]+=1;pairs[f"{y}->{j}"]+=1;ticks[str(state["tick"])]+=1
                        structural["broken"]+=int(state["broken"]);structural["pending"]+=int(state["pending"] is not None)
                        structural["has_completed_history"]+=int(bool(state["history"]))
                        structural["fixed_target_rows"]+=int(fixed);structural["retained_A_rows"]+=int(not fixed)
                        margin_sign[("fixed_target" if fixed else "retained_A")+("_negative" if m<0 else "_positive" if m>0 else "_zero")]+=1
                        strict_count+=int(strict);strict_mass+=mu if strict else F(0);target_mass+=mu if fixed else F(0)
                        rows[s["row"]]={"original_support":s,"H49_words_hex":hraw.hex(),
                          "H_source":cb["files"][hn],"target_source":cb["files"][yn],
                          "state_key_sha256":sha(inp["state_keys"][i].encode()),
                          "original_state":state,"original_mask":mask,"A_action":old["actions"]["A"][i],
                          "independent_target_score_exact":str(my),"independent_competitor_score_exact":str(mj),
                          "independent_margin_exact":str(m),"mu_exact":str(mu),"first_index_strict":strict}
                        C["supported_constraints_rebuilt"]+=1
        need(stable(st)==stable(os.fstat(fd)),"original ZIP stable through audit")
    finally:os.close(fd)
    need(len(rows)==C["supported_constraints_rebuilt"]==46,"all46 original constraints independently rebuilt")
    need(C["H_rows_decoded"]<=46 and C["independent_parent_products"]<=4416 and C["independent_dual_coefficient_products"]<=4508,"frozen arithmetic bounds")
    need(len(dual["q"])==147 and [fraction(v) for v in dual["q"]]==q,"independent all147 q")
    norm=sum(map(abs,q),F(0));need(norm==fraction(dual["residual_L1_exact"]) and beta==fraction(dual["weighted_original_rhs_exact"]),"independent beta and residualL1")
    rw=F(134217727,2147483648);ra=F(268435455,4294967296)
    need(fraction(dual["R_work_exact"])==rw and fraction(dual["R_actual_exact"])==ra,"original two radii")
    for name,r in (("work",rw),("actual",ra)):
        b=beta+r*norm
        need(b==fraction(dual[f"upper_{name}_uncapped_exact"]) and min(F(1),b)==fraction(dual[f"upper_{name}_exact"]),"independent original weak upper "+name)
    b=beta+ra*norm;need(b<0,"actual reference closed-label exclusion")
    rcrit=-beta/norm if norm else None
    if norm:need(beta<0 and rcrit>ra,"necessary radius larger than frozen box")
    public={"supported_rows":46,"unique_supported_states":len({(x["original_support"]["flat"]) for x in rows.values()}),
       "selected_worlds":len(byworld),"split_support_counts":dict(split),"target_to_competitor_index_counts":dict(pairs),
       "tick_counts":dict(ticks),"state_structure_counts":dict(structural),"baseline_margin_sign_counts":dict(margin_sign),
       "strict_support_rows":strict_count,"strict_support_mu_exact":str(strict_mass),"fixed_target_mu_exact":str(target_mass),
       "beta_exact":str(beta),"residual_L1_exact":str(norm),"nonzero_q_coordinates":sum(x!=0 for x in q),
       "B_actual_exact":str(b),"B_actual_float_display":float(b),"R_actual_exact":str(ra),
       "Rcrit_exact":None if rcrit is None else str(rcrit),
       "Rcrit_float_display":None if rcrit is None else float(rcrit),
       "uniform_tau_radius_lower_bound_exact":None if norm==0 else str((F(1,65536)-beta)/norm),
       "required_radius_multiplier_display":None if rcrit is None else float(rcrit/ra),
       "closed_label_requires":"R >= Rcrit" if norm else "GLOBAL_REFERENCE_EXCLUSION",
       "strict_first_index_requires":"R > Rcrit" if norm and strict_mass>0 else "No stronger strict-support statement",
       "proof_scope":"Fixed stored-H and terminal reference affine Q147 only; no original F64/BLAS all-domain exclusion.",
       "whole_F64_program_infeasibility_proven":False,"candidate_or_model_evaluated":False}
    private={"q":list(map(str,q)),"beta":str(beta),"support":list(rows.values()),"public_summary":public}
    return public,private

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--source-sha256",required=True);ap.add_argument("--plan-sha256",required=True)
    args=ap.parse_args();here=Path(__file__).resolve().parent
    started=time.perf_counter();cpu=time.process_time();out=None;error=None;summary=None
    status="FAILED_OR_UNRESOLVED_NO_RETRY"
    need(sha(Path(__file__).read_bytes())==args.source_sha256,"frozen audit source")
    raw=(here/"PLAN.json").read_bytes();need(sha(raw)==args.plan_sha256,"frozen audit plan")
    plan=parse(raw);limits=plan["limits"]
    available=sorted(os.sched_getaffinity(0));need(bool(available),"one CPU")
    os.sched_setaffinity(0,{available[0]})
    resource.setrlimit(resource.RLIMIT_AS,(limits["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(limits["output_bytes"],)*2)
    def timeout(_s,_f):raise TimeoutError("frozen independent audit deadline")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(limits["inner_wall_seconds"])
    deadline=started+limits["inner_wall_seconds"]
    def check():need(time.perf_counter()<deadline and time.process_time()-cpu<18,"scientific reserve")
    try:
        root=Path(plan["paths"]["output"])
        need(root.parent.is_dir() and shutil.disk_usage(root.parent).free>=limits["minimum_free_disk_bytes"],"output admission")
        out=Output(root,limits["output_bytes"])
        out.save("STARTED.json",{"request_id":plan["request_id"],"source_sha256":args.source_sha256,
            "plan_sha256":args.plan_sha256,"one_attempt":True,"counts":dict(C)})
        pins=parse(raw_file(here/"INPUT_PINS.json",plan["input_pins"]))
        result,dual,support,table=selected_rows(plan,pins,out,check)
        need(result["exact_dual"]=={k:v for k,v in dual.items() if k not in ("q","support")},"public/private original certificate chain")
        summary,private=rebuild(plan,pins,dual,support,table,check)
        private_pin=out.save("private/INDEPENDENT_RECONSTRUCTION.json",private)
        summary["private_reconstruction"]=private_pin
        status="PASS_ORIGINAL_46_ROW_EXACT_CERTIFICATE"
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)[:1000]}
    finally:
        signal.alarm(0)
        final={"schema":"Q147-independent-certificate-result-v1","request_id":plan["request_id"],
            "source_sha256":args.source_sha256,"plan_sha256":args.plan_sha256,
            "status":status,"error":error,"counts":dict(C),"summary":summary,
            "new_LP_QP_calls":0,"new_model_forwards":0,"new_DP_calls":0,"new_candidates":0,
            "producer_science_functions_imported":False,"numpy_scipy_imported":False,
            "source_and_original_inputs_modified":False,"wall_seconds":time.perf_counter()-started,
            "CPU_seconds":time.process_time()-cpu,"original_negative_result_unchanged":True}
        if out is not None:
            out.save("RESULTS.json",final)
            out.save("OUTPUT_MANIFEST.json",{"files":dict(out.files),"private_rows_remain_private":True})
        else:print(canon(final))
    return 0 if status=="PASS_ORIGINAL_46_ROW_EXACT_CERTIFICATE" else 1
if __name__=="__main__":raise SystemExit(main())
