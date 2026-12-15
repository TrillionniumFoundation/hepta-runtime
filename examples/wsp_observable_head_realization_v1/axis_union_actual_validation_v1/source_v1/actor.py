"""Original Actor AST closure, exact one-word artifact edit, full actual forward."""
from pathlib import Path
import ast,copy,gzip,hashlib,importlib.metadata,io,os,platform,struct,sys
from common import need,read,parse,identity,canonical
from data import word,first
from binary64_grid import value
from fractions import Fraction as F

THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")

def numeric_profile(np,expected=None):
    from threadpoolctl import threadpool_info
    core=Path(np._core._multiarray_umath.__file__).resolve()
    pools=threadpool_info()
    need(0<len(pools)<=8,"bounded actual BLAS provider set")
    need(all(x.get("num_threads")==1 for x in pools),"actual BLAS single-thread")
    need(all(os.environ.get(k)=="1" for k in THREAD_KEYS),"all fixed thread variables")
    libraries={}
    for row in pools:
        p=Path(row["filepath"]).resolve()
        with p.open("rb") as f:ident=identity(f.read(64*1024*1024+1))
        need(ident["bytes"]<=64*1024*1024,"bounded BLAS image")
        need(p.name not in libraries or libraries[p.name]==ident,"no conflicting same-name numerical images")
        libraries[p.name]=ident
    with core.open("rb") as f:core_id=identity(f.read(64*1024*1024+1))
    need(core_id["bytes"]<=64*1024*1024,"bounded NumPy core")
    profile={"python":list(sys.version_info[:3]),"numpy":np.__version__,
      "byteorder":sys.byteorder,"pointer_bits":struct.calcsize("P")*8,
      "machine":platform.machine(),"numpy_core":core_id,"threadpool_images":libraries,
      "threadpool_apis":[{k:x.get(k) for k in ("user_api","internal_api","num_threads","version","architecture")} for x in pools],
      "thread_environment":{k:os.environ[k] for k in THREAD_KEYS},
      "affinity":sorted(os.sched_getaffinity(0))}
    if expected is not None:
        need(expected["kind"]=="root-observed-runtime-manifest" and expected["numerical_contract"]==profile,
             "exact prebound actual numerical runtime manifest")
    return profile

def original_actor(np,paths,pins,cost):
    need(set(paths)==set(pins),"original actor closure path set")
    text={}
    for n,p in pins.items():
        cost["original_actor_source_reads_started"]=cost.get("original_actor_source_reads_started",0)+1
        text[n]=read(paths[n],{"bytes":p["bytes"],"sha256":p["sha256"]},1024*1024).decode()
        cost["original_actor_source_reads_completed"]=cost.get("original_actor_source_reads_completed",0)+1
    def fn(source,name,ns):
        t=ast.parse(source);nodes=[x for x in t.body if isinstance(x,ast.FunctionDef) and x.name==name]
        need(len(nodes)==1,"one exact original feature definition")
        exec(compile(ast.Module(body=nodes,type_ignores=[]),"<pinned-original-feature>","exec"),ns)
        return ns[name]
    old=fn(text["legacy_task.py"],"public_features",{"np":np})
    pub=fn(text["joint_task.py"],"public_features",{"np":np,"legacy_public_features":old})
    # Same original factory node selection, with the original MatMult AST intact.
    source=text["joint_deploy.py"];tree=ast.parse(source)
    nodes=[n for n in tree.body if getattr(n,"name",None) in ("prior_mass","NumpyPolicy")
           or isinstance(n,ast.Assign)]
    need(sum(isinstance(n,ast.ClassDef) and n.name=="NumpyPolicy" for n in nodes)==1,
         "one original complete Actor")
    cls=next(n for n in nodes if isinstance(n,ast.ClassDef))
    pred=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=="predict")
    need(sum(isinstance(n,ast.MatMult) for n in ast.walk(pred))==2,"original two MatMults retained")
    ns={"np":np,"public_features":pub}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),paths["joint_deploy.py"],"exec"),ns)
    cost["original_Actor_AST_loads"]=1
    return ns["NumpyPolicy"]

def edited_model(parent,point,evidence,cost):
    a=point["axis_action"]-1
    need(0<=a<3,"single Q bias support")
    old=word(parent["network"]["b2"][a]);new=int(point["proposed_word_hex"],16)
    need(old==int(point["original_word_hex"],16) and abs(value(new)-value(old))<=F(1,16),
         "actual original/edited word and exact radius")
    model=copy.deepcopy(parent)
    model["network"]["b2"][a]=struct.unpack("<d",new.to_bytes(8,"little"))[0]
    raw=canonical(model);encoded=gzip.compress(raw,mtime=0)
    name=f"private/candidate_{point['ordinal']:02d}.json.gz"
    cost["candidate_checkpoint_writes_started"]=cost.get("candidate_checkpoint_writes_started",0)+1
    need(cost["candidate_checkpoint_writes_started"]<=2,"maximum two preselected physical candidates")
    pin=evidence.raw(name,encoded)
    # Decode exactly the serialized candidate; original gzip remains untouched.
    readback=read(str(evidence.path/name),pin,1024*1024)
    need(readback==encoded,"whole candidate gzip readback")
    cost["candidate_checkpoint_readbacks"]=cost.get("candidate_checkpoint_readbacks",0)+1
    recovered=parse(gzip.decompress(readback))
    need(canonical(recovered)==raw and word(recovered["network"]["b2"][a])==new,
         "serialized candidate exact words")
    restored=copy.deepcopy(recovered);restored["network"]["b2"][a]=parent["network"]["b2"][a]
    need(canonical(restored)==canonical(parent),"all other canonical content unchanged")
    cost["candidate_checkpoint_writes_completed"]=cost.get("candidate_checkpoint_writes_completed",0)+1
    return recovered,{"gzip":pin,"canonical":identity(raw),"axis_action":a+1,
       "actual_delta_exact":str(value(new)-value(old)),"all_other_content_unchanged":True}

def forward_world(np,Actor,models,x,old,summary,cost,check):
    actors={k:Actor(v) for k,v in models.items()};n=len(x["states"])
    actions={k:[] for k in models};scores={k:[] for k in models}
    belief={k:[] for k in models};logit={k:[] for k in models}
    reps={k:hashlib.sha256() for k in models};different={k:0 for k in models if k!="A"}
    for i,state in enumerate(x["states"]):
        if i%16==0:check()
        arep=None
        for k,actor in actors.items():
            cost["actual_predict_started"]=cost.get("actual_predict_started",0)+1
            need(cost["actual_predict_started"]<=45198,"fixed full-forward call cap")
            r=actor.predict(x["public"],state)
            cost["actual_predict_returned"]=cost.get("actual_predict_returned",0)+1
            q=np.asarray(r["q"],dtype="<f8");mass=np.asarray(r["mass"],dtype="<f8");bank=np.asarray(r["bank"],dtype="<f8")
            need(q.shape==(6,) and mass.shape==(actor.n_grid+2,) and bank.shape==(9,)
                 and np.isfinite(q).all() and np.isfinite(mass).all() and np.isfinite(bank).all(),
                 "complete finite original output")
            need(np.isfinite(r["belief"]) and np.isfinite(r["logit"]) and 0<=r["belief"]<=1,"belief/logit domain")
            rep=mass.tobytes()+bank.tobytes();reps[k].update(rep)
            bits=[word(v) for v in q.tolist()]
            a=first([value(b) for b in bits],x["masks"][i])
            if k=="A":
                need(bits==[word(v) for v in old["scores"]["A"][i]] and a==old["actions"]["A"][i]
                     and word(r["belief"])==word(old["returned_belief"]["A"][i])
                     and word(r["logit"])==word(old["returned_logit"]["A"][i]),"complete actual A score/belief/logit word gate")
                arep=rep
            else:
                different[k]+=int(rep!=arep)
                need(rep==arep and all(bits[j]==word(old["scores"]["A"][i][j]) for j in (0,4,5))
                     and word(r["belief"])==word(old["returned_belief"]["A"][i])
                     and word(r["logit"])==word(old["returned_logit"]["A"][i]),
                     "Q-bias-only support preserves actual mass/bank/terminal/B words")
            scores[k].append(q.tolist());actions[k].append(a)
            belief[k].append(float(r["belief"]));logit[k].append(float(r["logit"]))
    need(reps["A"].hexdigest()==old["returned_representation_sha256"]["A"],"actual A mass/bank word gate")
    return {"actions":actions,"scores":scores,"returned_belief":belief,"returned_logit":logit,
      "returned_representation_sha256":{k:v.hexdigest() for k,v in reps.items()},
      "candidate_representation_different_from_A_state_count":different,
      "all_A_word_gates_pass":True,"independent_H_audit_calls":0}
