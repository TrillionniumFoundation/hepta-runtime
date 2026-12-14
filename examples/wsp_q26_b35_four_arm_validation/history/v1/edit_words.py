"""Serialize only the two predeclared B substitutions; never fit or rescale."""
from fractions import Fraction as F
import copy, gzip, struct
import numpy as np
from common import bound, canonical, parse, sha

def head_words(artifact):
    w=np.asarray(artifact["network"]["w2"],dtype="<f8")
    b=np.asarray(artifact["network"]["b2"],dtype="<f8")
    if w.shape!=(4,48) or b.shape!=(4,) or not np.isfinite(w).all() or not np.isfinite(b).all():
        raise ValueError("four 49-coordinate physical heads")
    return np.c_[w,b]

def load_checkpoint(path,gzip_sha,canonical_sha):
    raw=bound(path,gzip_sha);model=parse(gzip.decompress(raw))
    if sha(canonical(model).encode())!=canonical_sha:
        raise ValueError("checkpoint canonical identity")
    if model["schema"]!="joint-policy-v1" or model["public_dimensions"]!=43 or model["head_dimensions"]!=[85,48,4]:
        raise ValueError("checkpoint schema")
    head_words(model)
    return raw,model

def assert_Q26(A,Q,p):
    a,q=head_words(A),head_words(Q)
    restored=copy.deepcopy(Q)
    restored["network"]["w2"]=A["network"]["w2"]
    restored["network"]["b2"]=A["network"]["b2"]
    if canonical(restored)!=canonical(A) or not np.array_equal(a[3].view(np.uint64),q[3].view(np.uint64)):
        raise ValueError("Q26 outside-Q or B changes")
    d=[F(float(y))-F(float(x)) for x,y in zip(a[:3].ravel(),q[:3].ravel(),strict=True)]
    observed=dict(actual_delta_linf_exact=str(max(map(abs,d))),
                  actual_delta_squared_exact=str(sum((x*x for x in d),F(0))),
                  changed_words=int(np.count_nonzero(a.view(np.uint64)!=q.view(np.uint64))))
    if any(observed[k]!=p["Q26_word_identity"][k] for k in observed):
        raise ValueError("Q26 exact stored-word identity")
    return observed

def beta_from_witness(witness, protocol):
    if witness["protocol_sha256"]!=protocol["B35"]["protocol_sha256"]:
        raise ValueError("B35 witness protocol")
    v=witness["returned_beta"];words=v["beta_binary64_hex"]
    if len(words)!=49 or any(len(x)!=16 for x in words):
        raise ValueError("B35 stored word extent")
    raw=b"".join(bytes.fromhex(x) for x in words)
    if sha(raw)!=protocol["B35"]["beta_binary64_sha256"]:
        raise ValueError("sole prescribed B35 vector")
    beta=struct.unpack("<49d",raw)
    if not np.isfinite(beta).all() or [str(F(x)) for x in beta]!=v["beta_exact"]:
        raise ValueError("B35 exact word linkage")
    if v["normalization_scale_exact"]!="1":
        raise ValueError("unexpected B35 normalization")
    margins=v["margin_exact"]
    if len(margins)!=1004 or any(F(x)<=0 for x in margins):
        raise ValueError("B35 retained strict certificate extent")
    if sha(canonical(margins).encode())!=protocol["B35"]["signed_margin_vector_sha256"]:
        raise ValueError("B35 retained margin-vector identity")
    return beta

def substitute(parent,beta,path,progress):
    original=canonical(parent)
    old=head_words(parent)
    edited=copy.deepcopy(parent)
    edited["network"]["w2"][3]=list(beta[:48])
    edited["network"]["b2"][3]=beta[48]
    payload=canonical(edited).encode()
    compressed=gzip.compress(payload,mtime=0)
    progress["new_checkpoint_write_attempts"]+=1
    with path.open("xb") as f:f.write(compressed)
    progress["new_checkpoint_writes_completed"]+=1
    loaded=parse(gzip.decompress(path.read_bytes()))
    if canonical(loaded)!=canonical(edited):
        raise ValueError("whole checkpoint serialization round trip")
    new=head_words(loaded);wanted=struct.pack("<49d",*beta)
    if new[3].tobytes()!=wanted:
        raise ValueError("physical B words differ after serialization")
    restored=copy.deepcopy(loaded)
    restored["network"]["w2"][3]=parent["network"]["w2"][3]
    restored["network"]["b2"][3]=parent["network"]["b2"][3]
    if canonical(restored)!=original or not np.array_equal(new[:3].view(np.uint64),old[:3].view(np.uint64)):
        raise ValueError("substitution changed outside B")
    if canonical(parent)!=original:
        raise ValueError("input parent mutated")
    d=[F(float(y))-F(float(x)) for x,y in zip(old[3],new[3],strict=True)]
    receipt=dict(checkpoint_gzip_bytes=len(compressed),checkpoint_gzip_sha256=sha(compressed),
        canonical_checkpoint_sha256=sha(payload),
        B_binary64_sha256=sha(new[3].tobytes()),
        changed_B_words=int(np.count_nonzero(old[3].view(np.uint64)!=new[3].view(np.uint64))),
        actual_B_delta_linf_exact=str(max(map(abs,d))),
        actual_B_delta_squared_exact=str(sum((v*v for v in d),F(0))),
        delta_definition="Fraction(new stored binary64)-Fraction(old stored binary64)",
        outside_B_canonical_content_unchanged=True,Q_words_unchanged=True,
        input_parent_not_mutated=True,serialization_roundtrip_exact=True,
        scaling_applied=False,private_offline_candidate_only=True)
    return loaded,receipt
