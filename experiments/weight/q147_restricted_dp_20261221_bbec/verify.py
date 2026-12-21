"""Independent direct-raw Fraction recursion and Bellman/occupancy verifier."""
import argparse, functools, gzip, hashlib, json, resource, struct, time
from fractions import Fraction as F
from pathlib import Path
T=(0,4,5)
def sha(x):return hashlib.sha256(x).hexdigest()
def need(c,m):
    if not c:raise ValueError(m)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--run",required=True);a=ap.parse_args()
    pp=Path(a.protocol).resolve();p=json.loads(pp.read_text());run=Path(a.run).resolve()
    t0=time.perf_counter_ns();c0=time.process_time_ns();counts={"independent_fixed_policy_recursions":0,"state_values":0,"bellman_rows":0,"difference_rows":0,"occupancy_root_checks":0}
    need(sha(Path(__file__).read_bytes())==p["sources"]["verify.py"],"frozen verifier source")
    def read(role):
        z=p["inputs"][role];b=(pp.parent/z["path"]).read_bytes()
        need(len(b)==z["bytes"] and sha(b)==z["sha256"],"input identity");return b
    w=json.loads(gzip.decompress(read("world")));n=len(w["states"]);root=w["root"]
    d=json.loads((run/"EXACT_ROWS.json").read_bytes())
    r=json.loads((run/"RESULT.json").read_bytes())
    need(r["protocol_sha256"]==sha(pp.read_bytes()),"result protocol identity")
    flat=struct.unpack("<"+str(n*50)+"d",read("parent_forward"))
    bars=[]
    for i in range(n):
        legal=[a for a in T if w["masks"][i][a]]
        bars.append(min(legal,key=lambda a:(-flat[50*i+a],a)))
    need(bars==d["terminal_best_actions"],"independent terminal tie")
    for ln in ("independent","learned"):
        raw=w["raw_laws"][ln];rew=[[F(float(v)) for v in row] for row in raw["terminal_rewards"]];edges=[]
        for i in range(n):
            er={}
            for a in (1,2,3):
                es=raw["edges"][i][a-1]
                if not w["masks"][i][a]:need(not es,"illegal edge");continue
                den=sum((F(float(x[0])) for x in es),F(0));need(den>0,"positive row")
                er[a]=[(F(float(pr))/den,ch,F(float(fee))) for pr,ch,fee in es]
                for pr,ch,fee in er[a]:
                    need(pr>=0 and fee>=0 and i<ch<n and w["states"][ch]["tick"]==w["states"][i]["tick"]+1,"proper DAG")
            edges.append(er)
        def row(i,a,values):
            return rew[i][a] if a in T else sum((pr*(values[ch]-fee) for pr,ch,fee in edges[i][a]),F(0))
        policies={arm:list(read(arm+"_actions")) for arm in ("parent","r3","e6")}
        expected={arm:list(map(F,d["laws"][ln]["baseline_values"][arm])) for arm in policies}
        for k in ("full","restricted"):
            policies[k]=d["laws"][ln]["oracle"][k]["policy"];expected[k]=list(map(F,d["laws"][ln]["oracle"][k]["values"]))
        actual={}
        for arm,policy in policies.items():
            need(len(policy)==n and all(w["masks"][i][policy[i]] for i in range(n)),"legal policy")
            @functools.lru_cache(None)
            def value(i):
                counts["state_values"]+=1;a=policy[i]
                return rew[i][a] if a in T else sum((pr*(value(ch)-fee) for pr,ch,fee in edges[i][a]),F(0))
            v=[value(i) for i in range(n)];actual[arm]=v;need(v==expected[arm],"independent fixed-policy exact value")
            counts["independent_fixed_policy_recursions"]+=1
        for k in ("full","restricted"):
            for i in range(n):
                aa=[a for a in range(6) if w["masks"][i][a] and (k=="full" or a in (1,2,3) or a==bars[i])]
                q={a:row(i,a,actual[k]) for a in aa};mx=max(q.values());opt=sorted(a for a in aa if q[a]==mx)
                need(actual[k][i]==mx and policies[k][i]==opt[0],"optimal Bellman maximum and tie")
                need(opt==d["laws"][ln]["oracle"][k]["optimal_actions"][i],"all optimal action sets")
                need({str(a):str(v) for a,v in q.items()}==d["laws"][ln]["oracle"][k]["q_exact"][i],"exact Q rows")
                counts["bellman_rows"]+=1
            for arm in ("parent","r3","e6"):
                v0=actual[arm];delta=[row(i,policies[k][i],v0)-v0[i] for i in range(n)]
                diff=[actual[k][i]-v0[i] for i in range(n)]
                occupancy=[F(0)]*n;occupancy[root]=F(1)
                for i in range(n):
                    a=policies[k][i];rhs=delta[i]
                    if a not in T:
                        rhs+=sum((pr*diff[ch] for pr,ch,fee in edges[i][a]),F(0))
                        for pr,ch,fee in edges[i][a]:occupancy[ch]+=occupancy[i]*pr
                    need(diff[i]==rhs,"all-state policy difference identity");counts["difference_rows"]+=1
                need(diff[root]==sum((occupancy[i]*delta[i] for i in range(n)),F(0)),"occupancy root identity")
                counts["occupancy_root_checks"]+=1
        for arm in ("parent","r3","e6"):
            for i in range(n):
                x=actual["full"][i]-actual["restricted"][i];y=actual["restricted"][i]-actual[arm][i]
                need(x>=0 and y>=0 and x+y==actual["full"][i]-actual[arm][i],"nonnegative exact gap decomposition")
                need(str(x)==d["laws"][ln]["fixed_terminal_loss"][i] and str(y)==d["laws"][ln]["Q147_gap"][arm][i],"saved decomposition")
    need(counts["independent_fixed_policy_recursions"]==10 and counts["state_values"]==3190,"verifier bounded work")
    result=dict(status="INDEPENDENT_EXACT_IDENTITIES_PASS",counts=counts,
        result_sha256=sha((run/"RESULT.json").read_bytes()),exact_rows_sha256=sha((run/"EXACT_ROWS.json").read_bytes()),
        protocol_sha256=sha(pp.read_bytes()),new_model_or_fit_calls=0,cpu_ns=time.process_time_ns()-c0,wall_ns=time.perf_counter_ns()-t0,
        maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    with (run/"INDEPENDENT_VERIFICATION.json").open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result))
if __name__=="__main__":main()

