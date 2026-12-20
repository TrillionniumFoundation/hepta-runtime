"""Finite 3-factor parameter crossover and exact, parent-anchored attribution."""
import copy,itertools,json,math,struct
from fractions import Fraction as F
FACTORS=("A","Q","B")
ARMS=tuple("".join(map(str,x)) for x in itertools.product((0,1),repeat=3))
NEW_ARMS=tuple(x for x in ARMS if x not in ("000","111"))
SHAPES={"w1":(48,85),"b1":(48,),"w2":(4,48),"b2":(4,)}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def word(x):
    need(type(x) in (int,float) and math.isfinite(x),"finite F64 parameter")
    return struct.pack("<d",float(x))
def coordinates(net):
    need(set(net)==set(SHAPES),"exact four tensor schema")
    for name,shape in SHAPES.items():
        rows=net[name];need(type(rows)is list and len(rows)==shape[0],"first tensor axis")
        if len(shape)==2:
            for i,row in enumerate(rows):
                need(type(row)is list and len(row)==shape[1],"second tensor axis")
                for j,x in enumerate(row):yield (name,i,j),word(x)
        else:
            for i,x in enumerate(rows):yield (name,i),word(x)
def factor(coord):
    if coord[0]=="w1" and coord[2]==3:return "A"
    if coord[0] in ("w2","b2"):return "Q" if coord[1]<3 else "B"
    return None
def audit_pair(parent,reference):
    need(parent["schema"]==reference["schema"]=="joint-policy-v1","schema")
    need(parent["head_dimensions"]==reference["head_dimensions"]==[85,48,4],"head axes")
    need(parent["family"]==reference["family"]=="renewal","fixed renewal family")
    a={k:v for k,v in parent.items() if k!="network"};b={k:v for k,v in reference.items() if k!="network"}
    need(canonical(a)==canonical(b),"all nonnetwork data unchanged")
    pa=dict(coordinates(parent["network"]));pr=dict(coordinates(reference["network"]))
    need(pa.keys()==pr.keys(),"all network words align")
    changed={f:[] for f in FACTORS};unchanged=0
    for c,w in pa.items():
        f=factor(c)
        if w!=pr[c]:
            need(f is not None,"change outside three declared blocks");changed[f].append(list(c))
        else:unchanged+=1
    need({f:len(v) for f,v in changed.items()}=={"A":48,"Q":147,"B":49},"exact changed blocks")
    return {"changed_words":{f:len(v) for f,v in changed.items()},"coordinates":changed,
            "unchanged_network_words":unchanged,"network_words":len(pa),
            "nonnetwork_canonical_equal":True,"A_zero_based_public_column":3}
def crossover(parent,reference,bits):
    need(bits in ARMS,"fixed arm")
    child=copy.deepcopy(parent)
    for c,_ in coordinates(parent["network"]):
        f=factor(c)
        if f is not None and bits[FACTORS.index(f)]=="1":
            if len(c)==3:child["network"][c[0]][c[1]][c[2]]=reference["network"][c[0]][c[1]][c[2]]
            else:child["network"][c[0]][c[1]]=reference["network"][c[0]][c[1]]
    verify_crossover(parent,reference,child,bits)
    return child
def verify_crossover(parent,reference,child,bits):
    need(bits in ARMS,"fixed arm")
    need(canonical({k:v for k,v in child.items() if k!="network"})==
         canonical({k:v for k,v in parent.items() if k!="network"}),"fixed external body")
    pa=dict(coordinates(parent["network"]));pr=dict(coordinates(reference["network"]))
    pc=dict(coordinates(child["network"]));need(pa.keys()==pc.keys(),"complete crossover")
    for c,w in pc.items():
        f=factor(c);source=pr if f is not None and bits[FACTORS.index(f)]=="1" else pa
        need(w==source[c],"each word is exact designated source word")
    return True
def subset(bits,container):
    return all(a=="0" or b=="1" for a,b in zip(bits,container))
def cardinality(bits):return bits.count("1")
def attribution(values):
    need(set(values)==set(ARMS) and all(type(v)is F for v in values.values()),"eight exact cells")
    dividends={}
    for t in ARMS[1:]:
        dividends[t]=sum(((-1)**(cardinality(t)-cardinality(u))*values[u]
                          for u in ARMS if subset(u,t)),F(0))
    shapley={f:sum((d/F(cardinality(t)) for t,d in dividends.items() if t[i]=="1"),F(0))
             for i,f in enumerate(FACTORS)}
    delta=values["111"]-values["000"]
    need(sum(dividends.values(),F(0))==delta,"Mobius reconstruction")
    need(sum(shapley.values(),F(0))==delta,"Shapley efficiency")
    for s in ARMS:
        need(values["000"]+sum((d for t,d in dividends.items() if subset(t,s)),F(0))==values[s],
             "all eight cells reconstructed")
    return dividends,shapley
def pair(v):return [hex(v.numerator),hex(v.denominator)]
def unpair(p):
    need(type(p)is list and len(p)==2 and all(type(s)is str for s in p),"fraction pair")
    a,b=[int(x,16) for x in p];need(b>0,"positive denominator");return F(a,b)
def encode(x):
    if type(x)is F:return {"numerator_hex":hex(x.numerator),"denominator_hex":hex(x.denominator),"display_float":float(x)}
    if type(x)is dict:return {k:encode(v) for k,v in x.items()}
    if type(x) in (list,tuple):return [encode(v) for v in x]
    return x

