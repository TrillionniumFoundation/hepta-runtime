"""Derive the fixed first-witness two-submit conditional minimax regret.
No rescan, model, optimizer, hidden feature, or checkpoint access.
Private reward magnitudes remain in private_derived_v1.
"""
import hashlib,json,pathlib
from fractions import Fraction
ROOT=pathlib.Path("/home/qian-qi/wsp33_crosslaw_terminal_alias_20261214_5177_v1")
WITNESS_SHA="7c3571bd9e83396178afe256483c7245627d99f6a10653f4aa7185dd0ff2f97e"
RESULT_SHA="94b25487e777a90d688731c629fba0adc48e7c2dc6553c2572e1d6fd40cc23f0"
def sha(b): return hashlib.sha256(b).hexdigest()
def put(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with path.open("xb") as f: f.write(raw)
 return {"bytes":len(raw),"sha256":sha(raw)}
def main():
 wr=(ROOT/"private_v1/FIRST_CONFLICT.json").read_bytes()
 rr=(ROOT/"run_v1/RESULTS.json").read_bytes()
 assert sha(wr)==WITNESS_SHA and sha(rr)==RESULT_SHA
 witness=json.loads(wr); result=json.loads(rr)
 assert witness["public"]==result["first_conflict"]
 assert witness["public"]["global_state_index"]==20
 a=Fraction(witness["exact_submit_gaps"]["learned"])
 negative_b=Fraction(witness["exact_submit_gaps"]["independent"])
 assert a>0 and negative_b<0
 b=-negative_b
 q=a/(a+b); lower=a*b/(a+b)
 assert 0<q<1 and lower>0
 assert a*(1-q)==b*q==lower
 # For any q<=q*, a(1-q)>=a(1-q*)=lower.
 # For any q>=q*, bq>=bq*=lower. Both meet at q*.
 scope="same law-blind input; randomize only between submit0 and submit1; two stored point laws; conditional terminal regret"
 private=ROOT/"private_derived_v1"
 private.mkdir(mode=0o700,exist_ok=False)
 exact={
  "schema":"wsp33-private-first-witness-conditional-regret-v1",
  "witness_sha256":WITNESS_SHA,"scan_results_sha256":RESULT_SHA,
  "first_conflict":result["first_conflict"],"positive_gap_exact":str(a),
  "negative_gap_exact":str(negative_b),"submit1_probability_exact":str(q),
  "minimax_regret_lower_exact":str(lower),
  "submit1_probability_float_for_display_only":float(q),
  "minimax_regret_lower_float_for_display_only":float(lower),
  "both_point_law_conditional_regrets_equal_lower_exact":True,
  "proof_scope":scope,
  "full_policy_or_ndu_regret_bound":False,"new_full_state_scans":0,
  "new_model_or_solver_or_native_calls":0,"private_data_do_not_publish":True}
 private_receipt=put(private/"CONDITIONAL_REGRET.json",exact)
 public={
  "schema":"wsp33-first-witness-conditional-regret-derivation-receipt-v1",
  "scan_results_sha256":RESULT_SHA,"witness_sha256":WITNESS_SHA,
  "first_conflict":result["first_conflict"],
  "source_sha256":sha(pathlib.Path(__file__).read_bytes()),
  "strictly_positive_exact_conditional_minimax_regret_verified":True,
  "formula":{"a":"positive stored submit1-minus-submit0 gap",
    "b":"negative of the other law stored gap, strictly positive",
    "q_submit1_star":"a/(a+b)","minimax_conditional_regret":"a*b/(a+b)",
    "proof":"For q <= q_star, a*(1-q) >= lower. For q >= q_star, b*q >= lower. At q_star both equal lower."},
  "private_derivation":private_receipt,"proof_scope":scope,
  "full_policy_or_ndu_regret_bound":False,"continued_observation_excluded":True,
  "new_full_state_scans":0,"new_model_or_solver_or_native_calls":0,
  "private_reward_magnitudes_published":False}
 pub_receipt=put(ROOT/"derived_v1/CONDITIONAL_REGRET_RECEIPT.json",public)
 print(json.dumps({"public_receipt":pub_receipt,"private_derivation":private_receipt,
   "new_full_state_scans":0,"proof_verified":True}))
if __name__=="__main__": main()
