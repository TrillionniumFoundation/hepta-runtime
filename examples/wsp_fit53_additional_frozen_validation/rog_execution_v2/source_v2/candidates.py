"""Restore only four already frozen checkpoint identities from private head words."""
import copy,gzip,hashlib,json,math,struct
from fractions import Fraction as F
from pathlib import Path

def need(ok,message):
    if not ok:raise ValueError(message)
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def head(model):
    n=model["network"]
    return [[float(x) for x in row]+[float(b)] for row,b in zip(n["w2"],n["b2"],strict=True)]
def words(rows):return struct.pack("<"+"d"*sum(map(len,rows)),*(x for row in rows for x in row))
def identity(model):return sha(canonical(model).encode())

def load(root,private_words,candidates):
    basepath=Path(root)/"fit53_historical/value_edit/inputs/fit_53_A.json.gz"
    raw=basepath.read_bytes()
    need(sha(raw)==candidates["identities"]["A"]["original_gzip_sha256"],"original public baseline gzip")
    decoded=gzip.decompress(raw)
    need(len(decoded)<=1048576 and sha(decoded)==candidates["identities"]["A"]["original_raw_sha256"],"original raw baseline")
    base=json.loads(decoded)
    need(base["schema"]=="joint-policy-v1" and base["family"]=="renewal"
         and base["public_dimensions"]==43 and base["head_dimensions"]==[85,48,4],"frozen exported architecture")
    need(identity(base)==candidates["identities"]["A"]["canonical_sha256"],"baseline canonical identity")
    payload=Path(private_words).read_bytes()
    need(len(payload)<=32768,"bounded private head payload")
    data=json.loads(payload)
    need(set(data)=={"schema","Q26_Q_hex","B35_B_hex"} and data["schema"]=="wsp-fit53-fixed-private-head-words-v1","private words exact schema")
    def decode(items,size):
        need(type(items) is list and len(items)==size and all(type(x) is str and len(x)<=64 for x in items),"fixed word support")
        result=[float.fromhex(x) for x in items]
        need(all(math.isfinite(x) for x in result),"finite stored parameter words")
        return result
    q=decode(data["Q26_Q_hex"],147);b=decode(data["B35_B_hex"],49)
    models={"A":base}
    for arm in ("Q26","B35","Q26_B35"):
        model=copy.deepcopy(base)
        if arm in ("Q26","Q26_B35"):
            for j in range(3):
                model["network"]["w2"][j]=q[49*j:49*j+48]
                model["network"]["b2"][j]=q[49*j+48]
        if arm in ("B35","Q26_B35"):
            model["network"]["w2"][3]=b[:48];model["network"]["b2"][3]=b[48]
        models[arm]=model
    output={}
    base_head=head(base)
    for arm,model in models.items():
        encoded=canonical(model).encode()
        need(sha(encoded)==candidates["identities"][arm]["canonical_sha256"],"fixed complete candidate "+arm)
        roundtrip=json.loads(encoded)
        need(words(head(roundtrip))==words(head(model)),"full serialization roundtrip words")
        restored=copy.deepcopy(roundtrip)
        restored["network"]["w2"]=base["network"]["w2"];restored["network"]["b2"]=base["network"]["b2"]
        need(canonical(restored)==canonical(base),"all content outside head unchanged")
        h=head(roundtrip)
        nq=sum(struct.pack("<d",x)!=struct.pack("<d",y) for a,z in zip(h[:3],base_head[:3],strict=True) for x,y in zip(a,z,strict=True))
        nb=sum(struct.pack("<d",x)!=struct.pack("<d",y) for x,y in zip(h[3],base_head[3],strict=True))
        need((nq,nb)=={"A":(0,0),"Q26":(147,0),"B35":(0,49),"Q26_B35":(147,49)}[arm],"exact actual changed word support")
        models[arm]=roundtrip
        output[arm]={"canonical_sha256":sha(encoded),"actual_changed_Q_words":nq,"actual_changed_B_words":nb,
            "head_binary64_sha256":sha(words(h)),"non_head_canonical_content_unchanged":True,
            "complete_serialization_roundtrip":True}
    need(words(head(models["Q26"])[:3])==words(head(models["Q26_B35"])[:3])
         and words([head(models["B35"])[3]])==words([head(models["Q26_B35"])[3]]),"exact unique Q/B composition")
    return models,{"identities":output,"private_head_payload_sha256":sha(payload),"checkpoint_decodes_or_canonical_roundtrips":4,
        "before_new_schedule_generation":True,"no_new_fit_or_solve_or_weight_selection":True,
        "private_parameter_words_not_in_public_output":True}
