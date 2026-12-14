"""Independent read-only WSP34 archive and exact-certificate audit."""
import datetime, hashlib, io, json, pathlib, stat, zipfile
from fractions import Fraction as F
P=pathlib.Path("/home/qian-qi/wsp34_terminal_contract_20261214_5177_v1/attempt_v1/wsp34_complete_private_evidence.zip")
SHA="cf034e2b774a80e5655c8ee1691265e0419e40fe90e527e908f9549a83776de9"
PROTOCOL="39b0d106f1d36457239766304c1844500b9d62ff923377a89d36f81462e07d09"
NAMES={"EVIDENCE_MANIFEST.json","ATTEMPT_CLAIM.json","TRANSPORT_RECEIPT.json","science.stdout.log","science.stderr.log","run/RUN_STARTED.json","run/RESULTS.json","run/MANIFEST.json","run/COMPLETE.json","private/CERTIFICATES.json"}
def need(x,m):
    if not x: raise AssertionError(m)
def digest(x): return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
raw=P.read_bytes()
need(digest(raw)=={"bytes":13009,"sha256":SHA},"archive")
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    infos=z.infolist()
    need(len(infos)==10 and {i.filename for i in infos}==NAMES,"members")
    need(all(not stat.S_ISLNK(i.external_attr>>16) for i in infos),"symlink")
    data={i.filename:z.read(i) for i in infos}
meta=json.loads(data["EVIDENCE_MANIFEST.json"])
need(set(meta["files"])==NAMES-{"EVIDENCE_MANIFEST.json"},"manifest coverage")
for name, expected in meta["files"].items(): need(digest(data[name])==expected,"member identity")
result=json.loads(data["run/RESULTS.json"])
need(digest(data["run/RESULTS.json"])=={"bytes":4882,"sha256":"fe763bf63b85db9fcb6adbb07d0c54e05083bde09a4375d142d7d1c584db9518"},"fixed result")
complete=json.loads(data["run/COMPLETE.json"])
need(complete["results_sha256"]==digest(data["run/RESULTS.json"])["sha256"],"complete link")
need(complete["manifest_sha256"]==digest(data["run/MANIFEST.json"])["sha256"],"manifest link")
for name, expected in json.loads(data["run/MANIFEST.json"])["files"].items():
    need(digest(data["run/"+name])==expected,"run link")
receipt=json.loads(data["TRANSPORT_RECEIPT.json"])
need(receipt["publication_commit"]=="6490578d74392ec80276b3a54cc3cb0b3a405a48","publication")
need(receipt["protocol_sha256"]==result["protocol_sha256"]==PROTOCOL,"protocol")
need(receipt["science_attempts"]==1 and receipt["return_code"]==0 and not receipt["timeout"],"attempt")
need(receipt["all_terminal_contracts_verified"] and result["all_declared_contracts_verified"],"completion")
need(receipt["actual_progress"]==result["progress"],"progress link")
need(result["progress"]["states_scanned"]==1004 and result["progress"]["npz_arrays_materialized"]==6,"budget")
need(digest(data["private/CERTIFICATES.json"])==result["private_certificates"],"private link")
private=json.loads(data["private/CERTIFICATES.json"])
need(private["protocol_sha256"]==PROTOCOL and private["record_count"]==28 and len(private["records"])==28,"private extent")
seen=set()
for row in private["records"]:
    idx=row["global_state_index"]
    need(idx not in seen,"duplicate selected state")
    seen.add(idx)
    need(row["legal_actions"]==[0,4,5] and row["all_contracts_pass"],"actions")
    ctx=row["context"]
    need([i for i,x in enumerate(ctx["mask"]) if x]==[0,4,5],"mask")
    need(hashlib.sha256(canon(ctx).encode()).hexdigest()==row["context_sha256"],"context identity")
    rr={l:{int(a):F(v) for a,v in r.items()} for l,r in row["exact_terminal_rewards"].items()}
    laws=("learned","independent")
    need(set(rr)==set(laws),"laws")
    for l in laws:
        need(set(rr[l])=={0,4,5} and rr[l][0]==0 and rr[l][4]+rr[l][5]==0,"reward contract")
        for a in (0,4,5):
            need(F(float.fromhex(row["terminal_reward_binary64_hex"][l][str(a)]))==rr[l][a],"stored word")
    gap={l:rr[l][5]-rr[l][4] for l in laws}
    need(gap[laws[0]]*gap[laws[1]]<0,"opposite")
    need(row["labels"]=={l:1 if gap[l]>0 else -1 for l in laws},"labels")
    pos=next(l for l in laws if gap[l]>0); neg=next(l for l in laws if gap[l]<0)
    a,b=gap[pos],-gap[neg]; optimum=a*b/(a+b)
    c=row["certificate"]
    need(hashlib.sha256(canon(c).encode()).hexdigest()==row["certificate_sha256"],"certificate identity")
    need(c["positive_gap_law"]==pos and c["negative_gap_law"]==neg and F(c["a_exact"])==a and F(c["b_exact"])==b,"gap certificate")
    best={l:max(rr[l].values()) for l in laws}
    regrets={i:{l:best[l]-rr[l][i] for l in laws} for i in (0,4,5)}
    rc=c["randomized_minimax_regret"]
    pp={int(i):F(v) for i,v in rc["primal_action_probabilities_exact"].items()}
    ll={l:F(v) for l,v in rc["dual_law_probabilities_exact"].items()}
    need(set(pp)=={0,4,5} and set(ll)==set(laws),"simplex keys")
    need(sum(pp.values(),F(0))==sum(ll.values(),F(0))==1 and all(v>=0 for v in [*pp.values(),*ll.values()]),"simplex")
    primal={l:sum((pp[i]*regrets[i][l] for i in pp),F(0)) for l in laws}
    dual={i:sum((ll[l]*regrets[i][l] for l in laws),F(0)) for i in pp}
    need(optimum>0 and max(primal.values())==min(dual.values())==optimum,"regret primal dual")
    need(F(rc["optimum_exact"])==optimum and F(rc["q_submit1_exact"])==pp[5]+pp[0]/2==a/(a+b),"primal formula")
    need({l:F(v) for l,v in rc["regret_under_each_law_exact"].items()}==primal,"reported primal")
    need({int(i):F(v) for i,v in rc["dual_value_at_each_pure_action_exact"].items()}==dual,"reported dual")
    dc=c["deterministic_minimax_regret"]
    worst={i:max(regrets[i].values()) for i in (0,4,5)}
    det=min(worst.values())
    need(F(dc["three_action_optimum_exact"])==F(dc["three_action_formula_exact"])==det==min(a,b,max(a,b)/2),"deterministic")
    need(F(dc["two_submit_optimum_exact"])==min(worst[4],worst[5])==min(a,b),"two submits")
    need({int(i):F(v) for i,v in dc["worst_regret_by_action_exact"].items()}==worst,"reported deterministic")
    need(dc["optimal_actions"]==[i for i in (0,4,5) if worst[i]==det],"optimal action set")
    pc=c["maximin_expected_terminal_payoff"]
    dl={l:F(v) for l,v in pc["dual_law_probabilities_exact"].items()}
    need(set(dl)==set(laws) and sum(dl.values(),F(0))==1 and min(dl.values())>=0,"payoff simplex")
    pay={i:sum((dl[l]*rr[l][i] for l in laws),F(0)) for i in (0,4,5)}
    need(max(pay.values())==0 and min(rr[l][0] for l in laws)==0,"payoff upper lower witnesses")
    need(F(pc["optimum_exact"])==0 and pc["lower_witness_action"]==0,"payoff optimum")
    need({int(i):F(v) for i,v in pc["dual_payoff_by_action_exact"].items()}==pay,"reported payoff")
    need(c["all_three_legal_terminal_actions_covered"] and not c["global_ndu_claim"] and not c["unknown_law_claim"],"scope")
print(json.dumps({"schema":"wsp34-root-independent-exact-evidence-audit-v1","status":"PASS",
 "observed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"archive":digest(raw),
 "members":{k:digest(v) for k,v in sorted(data.items())},"all_members_verified":10,
 "exact_private_certificates_verified":len(seen),"original_snapshot_scans_added":0,
 "randomized_primal_dual_verified":28,"deterministic_minimax_verified":28,"maximin_payoff_primal_dual_verified":28,
 "model_calls":0,"solver_calls":0,"native_calls":0,"parameter_writes":0,
 "private_values_emitted":False,"protocol_sha256":PROTOCOL},sort_keys=True))
