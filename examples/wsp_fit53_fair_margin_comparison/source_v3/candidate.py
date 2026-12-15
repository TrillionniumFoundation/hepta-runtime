"""One local candidate carrier per arm. No forward, DP, or adoption pointer."""
import copy
from fractions import Fraction as F
import gzip
import io
from pathlib import Path
from common import Refusal, canonical, identity, parse, regular_bytes, sha, write_raw
from exact import actual_delta, finite, pack_words, project_words

def head(model):
    net = model["network"]
    w, b = net["w2"], net["b2"]
    if not isinstance(w,list) or len(w)!=4 or not isinstance(b,list) or len(b)!=4:
        raise Refusal("head shape")
    if any(not isinstance(row,list) or len(row)!=48 for row in w):
        raise Refusal("head width")
    return [[finite(x) for x in row] + [finite(b[i])] for i,row in enumerate(w)]

def without_Q(model):
    value = copy.deepcopy(model)
    for row in range(3):
        value["network"]["w2"][row] = None
        value["network"]["b2"][row] = None
    return canonical(value)

def create(parent_model, raw_recommendation, packet_parent_q, R, R0, cap, destination, c):
    if len(raw_recommendation)!=147:
        raise Refusal("one 147-word recommendation required")
    before = head(parent_model)
    flat_before = sum(before[:3],[])
    if pack_words(flat_before)!=pack_words(packet_parent_q):
        raise Refusal("parent carrier and optimizer packet Q differ")
    raw = [finite(x) for x in raw_recommendation]
    projected = project_words(raw,R)
    changed_projection_words = sum(pack_words([x])!=pack_words([y]) for x,y in zip(raw,projected,strict=True))
    proposed = [F(x) for x in projected]
    updated = copy.deepcopy(parent_model)
    expected_words = copy.deepcopy(before)
    for row in range(3):
        for column in range(49):
            index=row*49+column
            value=finite(before[row][column]+projected[index])
            expected_words[row][column]=value
            if column<48:
                updated["network"]["w2"][row][column]=value
            else:
                updated["network"]["b2"][row]=value
    if without_Q(updated)!=without_Q(parent_model):
        raise AssertionError("outside-Q canonical content changed")
    encoded=canonical(updated)
    compressed=gzip.compress(encoded,mtime=0)
    c["candidate_files_started"]+=1
    saved=write_raw(destination,compressed)
    reread=regular_bytes(Path(destination).absolute(),2*1024*1024,saved["sha256"])
    with gzip.GzipFile(fileobj=io.BytesIO(reread)) as stream:
        decoded=stream.read(16*1024*1024+1)
    if len(decoded)>16*1024*1024:
        raise Refusal("candidate expanded extent")
    c["candidate_JSON_roundtrips"]+=1
    reloaded=parse(decoded)
    if canonical(reloaded)!=encoded or pack_words(sum(head(reloaded),[]))!=pack_words(sum(expected_words,[])):
        raise AssertionError("canonical/F64 candidate roundtrip")
    if without_Q(reloaded)!=without_Q(parent_model) or pack_words(head(reloaded)[3])!=pack_words(before[3]):
        raise AssertionError("outside support or Belief changed on roundtrip")
    after=sum(head(reloaded)[:3],[])
    actual=actual_delta(flat_before,after)
    norm_squared=sum((x*x for x in actual),F(0))
    c["candidate_files_completed"]+=1
    report={
        "candidate_gzip":saved,"candidate_canonical":identity(encoded),
        "outside_support_canonical_unchanged":True,"Belief_words_unchanged":True,
        "all_196_head_words_roundtrip_exact":True,
        "changed_Q_words":sum(pack_words([x])!=pack_words([y]) for x,y in zip(flat_before,after,strict=True)),
        "raw_recommendation_box_violation":str(max(F(0),max(abs(F(x)) for x in raw)-R)),
        "common_projection_changed_words":changed_projection_words,
        "projected_recommendation_in_work_box":all(abs(x)<=R for x in proposed),
        "actual_delta_linf":str(max(map(abs,actual))),"actual_delta_l2_squared":str(norm_squared),
        "actual_delta_R0_pass":all(abs(x)<=R0 for x in actual),
        "earlier_Frobenius_cap_pass":norm_squared<=cap*cap,
        "exact_stored_word_subtraction":True,
        "original_parent_artifact_written":False,
        "model_forward_or_NDU_quality_evaluated":False,
        "local_acceptance":False
    }
    return proposed,actual,report
