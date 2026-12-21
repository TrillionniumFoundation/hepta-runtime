"""Author a new v8 scalar selector under the discovered live scalar ABI.
No model forward, DP, fitting, HIA compiler, or native execution occurs here.
"""
import gzip, hashlib, json, math, pathlib, struct, time
ROOT=pathlib.Path("/tmp/wsp0b80-live-scalar-A-20261221-v1")
OLD=pathlib.Path("/tmp/wsp0b80-hia-A-swap-v2/event")
ROOT.mkdir(mode=0o700,exist_ok=False)
def sha(b): return hashlib.sha256(b).hexdigest()
def save(name,b):
 p=ROOT/name
 p.write_bytes(b if isinstance(b,bytes) else b.encode())
 return {"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())}
def js(v): return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n"
lines=["hia-asm.v1 hepta.hia.program.v8 endpoint_scalar_selector_v1","exports(endpoint_scalar_selector_v1)"]
serial=0
def op(name,args=(),typ="u64",attrs=None):
 global serial
 serial+=1
 out="t"+str(serial)
 lines.append("  "+out+":"+typ+" = "+name+"("+",".join(args)+")"+(" "+js(attrs).strip() if attrs is not None else ""))
 return out
def const(n,typ="u64"):return op("const",(),typ,{"value":n})
def cmp(kind,a,b):return op("compare."+kind,(a,b),"bool")
def both(a,b):return op("bool.and",(a,b),"bool")
def either(a,b):return op("bool.or",(a,b),"bool")
def choose(c,a,b,typ="u64"):return op("select",(c,a,b),typ)
def cast(x,typ):return op("int.cast",(x,),typ,{"mode":"wrap"})
params=[x+"_"+half+":u32" for x in ["q0","q1","q2","q3","q4","q5","p","mask","parent"] for half in ["lo","hi"]]
params=",".join(params)
lines += ["fn endpoint_scalar_selector_v1("+params+") -> (u32) effects() entry(entry)","block entry("+params+")"]
zero,sign,mag,exp,half,one,two32=[const(x) for x in [0,1<<63,(1<<63)-1,0x7ff0000000000000,0x3fe0000000000000,0x3ff0000000000000,1<<32]]
words={}
for name in ["q0","q1","q2","q3","q4","q5","p","mask","parent"]:
 lo,hi=cast(name+"_lo","u64"),cast(name+"_hi","u64")
 shifted=op("int.mul.wrap",(hi,two32))
 words[name]=op("bit.or",(lo,shifted))
q=[words["q"+str(i)] for i in range(6)]
finite=[]
keys=[]
mags=[]
for x in q:
 masked=op("bit.and",(x,exp))
 finite.append(cmp("ne",masked,exp))
 m=op("bit.and",(x,mag));mags.append(m)
 normalized=choose(cmp("eq",m,zero),zero,x)
 neg=cmp("ne",op("bit.and",(normalized,sign)),zero)
 inv=op("bit.not",(normalized,))
 pos=op("bit.xor",(normalized,sign))
 keys.append(choose(neg,inv,pos))
qok=finite[0]
for f in finite[1:]:qok=both(qok,f)
pmag=op("bit.and",(words["p"],mag))
pneg=cmp("ne",op("bit.and",(words["p"],sign)),zero)
pok=both(cmp("le",pmag,one),either(op("bool.not",(pneg,),"bool"),cmp("eq",pmag,zero)))
mask=words["mask"];parent=words["parent"]
maskok=both(cmp("le",mask,const(63)),cmp("eq",op("bit.and",(mask,const(49))),const(49)))
q0ok=cmp("eq",mags[0],zero)
comp= either(cmp("eq",op("bit.xor",(q[4],sign)),q[5]),both(cmp("eq",mags[4],zero),cmp("eq",mags[5],zero)))
bestkey,best=keys[0],zero
for i in range(1,6):
 legal=cmp("ne",op("bit.and",(mask,const(1<<i))),zero)
 change=both(legal,cmp("gt",keys[i],bestkey))
 bestkey=choose(change,keys[i],bestkey)
 best=choose(change,const(i),best)
parentok=cmp("eq",parent,best)
desired=choose(cmp("gt",pmag,half),const(5),const(4))
submit=both(cmp("ge",parent,const(4)),cmp("le",parent,const(5)))
action=choose(submit,desired,parent)
status=zero
for code,test in reversed([(4,qok),(5,pok),(6,maskok),(7,q0ok),(8,comp),(9,parentok)]):
 status=choose(test,status,const(code))
good=cmp("eq",status,zero)
low=choose(good,action,const(255))
result=op("bit.or",(op("int.mul.wrap",(status,const(256))),low))
lines+=["  ret("+cast(result,"u32")+")","end"]
source="\n".join(lines)+"\n"
sourcepin=save("selector.hepta",source)
def expected(w):
 qs=struct.unpack("<6d",struct.pack("<6Q",*w[:6]));p=struct.unpack("<d",struct.pack("<Q",w[6]))[0];mask,parent=w[7:]
 if not all(math.isfinite(x) for x in qs):return (4<<8)|255
 if not math.isfinite(p) or not (0<=p<=1):return (5<<8)|255
 if mask>63 or mask&49!=49:return (6<<8)|255
 if qs[0]!=0:return (7<<8)|255
 if qs[4]!=-qs[5]:return (8<<8)|255
 best=max((i for i in range(6) if mask>>i&1),key=lambda i:qs[i])
 if parent!=best:return (9<<8)|255
 return (5 if p>.5 else 4) if parent in (4,5) else parent
def case(w,want=None):
 got=expected(w)
 if want is not None:assert got==want
 args=[part for x in w for part in [x&0xffffffff,x>>32]]
 assert len(args)==18 and all(0<=x<=0xffffffff for x in args)
 return {"function":"endpoint_scalar_selector_v1","arguments":args,"expected":{"status":"returned","values":[got]}}
cases=[]; provenance=[];changed=0;originals=json.loads((OLD/"cases.json").read_bytes())
for c in originals:
 wirepath=pathlib.Path(c["wire"]["path"]);wirezip=wirepath.read_bytes()
 assert sha(wirezip)==c["wire"]["sha256"]
 data=gzip.decompress(wirezip)
 if c["kind"]=="synthetic":
  if c["status"] not in (0,4,5,6,7,8,9) or len(data)<136 or (len(data)-64)%72:continue
  for row in range((len(data)-64)//72):
   w=struct.unpack_from("<9Q",data,64+72*row)
   cases.append(case(w));provenance.append({"case":c["name"],"row":row,"kind":"frozen_synthetic","wire":c["wire"]})
 else:
  gold=pathlib.Path(c["expected_actions"]["path"]).read_bytes()
  assert sha(gold)==c["expected_actions"]["sha256"]
  w=struct.unpack_from("<9Q",data,64)
  cases.append(case(w,gold[0]));provenance.append({"case":c["name"],"row":0,"kind":"actual_root","wire":c["wire"],"actions":c["expected_actions"]})
  if changed<12:
   for row in range(c["states"]):
    w=struct.unpack_from("<9Q",data,64+72*row)
    if gold[row]!=w[8]:
     cases.append(case(w,gold[row]));provenance.append({"case":c["name"],"row":row,"kind":"first_changed_canonical_first12","wire":c["wire"],"actions":c["expected_actions"]})
     changed+=1;break
work={"schema":"hepta.hia.agent.workload.v1","cases":cases,"warmup_iterations":0,"repetitions":1}
objective={"schema":"hepta.hia.agent.objective.v1","metric":"artifact_bytes","required_claims":["core_admission"],"allow_unchanged":True,"min_improvement_ratio":0,"require_net_benefit":False}
cost={"schema":"hepta.hia.agent.cost-policy.v1","external_costs":{"model_tokens":None,"model_wall_ns":None,"discovery_wall_ns":None},"external_costs_complete":False,"expected_invocations":"0"}
pins={"selector.hepta":sourcepin,"WORKLOAD.json":save("WORKLOAD.json",js(work)),"OBJECTIVE.json":save("OBJECTIVE.json",js(objective)),"COST_POLICY.json":save("COST_POLICY.json",js(cost)),"CASE_PROVENANCE.json":save("CASE_PROVENANCE.json",js(provenance))}
assert pins["WORKLOAD.json"]["bytes"]<=65536
ops=sorted({s.split(" = ",1)[1].split("(",1)[0] for s in lines if " = " in s})
protocol={"schema":"hepta.wsp.live-scalar-selector-protocol.v1","key":"wsp0b80-live-scalar-A-20261221-v1","status":"frozen_before_live_import","core_schema":"hepta.hia.program.v8","source_pin":sourcepin,"pins":pins,"opcodes":ops,"scalar_inputs":18,"input_word_encoding":"Each of q0..q5,p,mask,parent is (lo:u32,hi:u32), raw u64 = lo | hi*2^32. Every transported integer is <= 2^32-1.","result_encoding":"u32: success action0..5; failure status4..9 shifted8 OR255. No Q/output-buffer mutation.","reference":"Python float comparison only on saved words; original A gold independently checked on selected actual states. No Actor/DP.","cases":len(cases),"actual_root_cases":sum(x["kind"]=="actual_root" for x in provenance),"actual_selected_changed_cases":changed,"synthetic_cases":sum(x["kind"]=="frozen_synthetic" for x in provenance),"bounded_goal":["Live isolated candidate Core admission","Live exact verification receipt","Live canonical emission if profile permits"],"not_claimed":["Universal all-input refinement","177-world scalar native replay","Six-Q borrowed-buffer ABI","Scientific model adoption","Net benefit","Production deployment"],"source_original_result_sha256":"47520b7aacd3d44ce4e558641c4fd9ed0ca420a449b40eae0c51439fc4d2da30","scientific_rejection_sha256":"462d6c7662d2fa134baca767bb4c6042dbd075b7d5b5eb506b205a7d01cf7d00"}
protocolpin=save("PROTOCOL.json",js(protocol))
print(js({"root":str(ROOT),"protocol":protocolpin,"cases":len(cases),"source":sourcepin,"workload":pins["WORKLOAD.json"],"opcodes":ops}))
