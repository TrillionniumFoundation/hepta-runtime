"""Freeze the acyclic HIA interval selector and its complete qualification domain."""
import hashlib,json,math,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parent
NAME="wsp_terminal_interval"
def encoded(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def pin(p):
    b=p.read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def oracle(a,l,u):
    if a>5:return 7
    lower,upper=[struct.unpack("<d",struct.pack("<Q",b))[0] for b in (l,u)]
    if not math.isfinite(lower) or not math.isfinite(upper) or not 0<=lower<=1 or not 0<=upper<=1:return 6
    if lower>upper:return 8
    if a<4:return a
    if lower>.5:return 5
    if upper<.5:return 4
    return a
def main():
    ops=[]
    def op(code,args,name,typ="bool",attrs=None):
        ops.append({"op":code,"args":args,"out":[{"name":name,"type":typ}],"attrs":attrs or {}})
    for name,value in [("zero",0),("four",4),("five",5),("bad_probability",6),("bad_action",7),("bad_order",8),
                       ("one_bits",0x3ff0000000000000),("half_bits",0x3fe0000000000000),("negative_zero",1<<63)]:
        op("const",[],name,"u64",{"value":value})
    op("compare.le",["parent_action","five"],"action_valid")
    for p in ("lower","upper"):
        op("compare.le",[p+"_bits","one_bits"],p+"_nonnegative")
        op("compare.eq",[p+"_bits","negative_zero"],p+"_minus_zero")
        op("bool.or",[p+"_nonnegative",p+"_minus_zero"],p+"_valid")
        op("select",[p+"_minus_zero","zero",p+"_bits"],p+"_normalized","u64")
    op("bool.and",["lower_valid","upper_valid"],"bounds_valid")
    op("compare.le",["lower_normalized","upper_normalized"],"ordered")
    op("compare.ge",["parent_action","four"],"terminal")
    op("compare.gt",["lower_normalized","half_bits"],"lower_above_half")
    op("compare.gt",["half_bits","upper_normalized"],"upper_below_half")
    op("select",["upper_below_half","four","parent_action"],"below_or_parent","u64")
    op("select",["lower_above_half","five","below_or_parent"],"terminal_choice","u64")
    op("select",["terminal","terminal_choice","parent_action"],"selected","u64")
    op("select",["ordered","selected","bad_order"],"order_checked","u64")
    op("select",["bounds_valid","order_checked","bad_probability"],"bounds_checked","u64")
    op("select",["action_valid","bounds_checked","bad_action"],"result","u64")
    assert len(ops)==29
    params=[{"name":n,"type":"u64"} for n in ("parent_action","lower_bits","upper_bits")]
    core={"schema":"hepta.hia.program.v8","module":NAME,"exports":[NAME],"functions":[{
        "name":NAME,"params":params,"returns":["u64"],"effects":[],"entry":"entry",
        "blocks":[{"id":"entry","params":params,"ops":ops,"term":{"op":"ret","values":["result"]}}]}]}
    actions=[0,1,2,3,4,5,6,7,1<<63,(1<<64)-1]
    words=[0,1<<63,1,0x000fffffffffffff,0x0010000000000000,0x3fd0000000000000,
           0x3fdfffffffffffff,0x3fe0000000000000,0x3fe0000000000001,0x3fefffffffffffff,
           0x3ff0000000000000,0x3ff0000000000001,0x7fefffffffffffff,0x7ff0000000000000,
           0x7ff0000000000001,0x7ff8000000000000,0xfff0000000000000,0xfff8000000000000,
           0x8000000000000001,0xbfe0000000000000,0xffffffffffffffff]
    assert len(actions)==10 and len(words)==21
    edge={"schema":"hepta.wsp.interval-terminal-frozen-boundaries.v1",
          "actions_hex":[f"{x:016x}" for x in actions],"endpoint_words_hex":[f"{x:016x}" for x in words],
          "full_cartesian_qualification_calls":4410}
    workload={"schema":"hepta.hia.agent.workload.v1","repetitions":1,"warmup_iterations":0,
              "cases":[{"function":NAME,"arguments":[5,l,u],"expected":{"status":"returned","values":[oracle(5,l,u)]}}
                       for l in words for u in words]}
    contract={"schema":"hepta.wsp.interval-terminal-contract.v1","symbol":NAME,
        "ABI":"SysV AMD64 three u64 arguments to one u64 return",
        "arguments":["parent_action","lower IEEE-754 binary64 raw word","upper IEEE-754 binary64 raw word"],
        "rules_in_priority_order":[
          {"when":"parent_action>5","return":7},
          {"when":"any endpoint NaN, infinite, below0 or above1","return":6},
          {"when":"both endpoints individually valid but lower>upper","return":8},
          {"when":"valid ordered interval and parent0..3","return":"parent_action"},
          {"when":"parent4/5 and lower>0.5","return":5},
          {"when":"parent4/5 and upper<0.5","return":4},
          {"when":"remaining valid terminal interval including0.5","return":"parent_action"}],
        "signed_zero":"both signs valid; normalize to zero before ordering and half comparisons",
        "half_point_interval":"preserve parent, including parent5","rejection_codes_are_not_actions":[6,7,8],
        "no_memory_or_float_arithmetic":True,"acyclic_blocks":1,"operations":29,
        "qualification":{"edge_calls":4410,"TRAIN_point_calls":1386,"TRAIN_full_interval_calls":1386,"total":7182,
                         "tool_context_workload":441,"tool_workload_limit":512,
                         "TRAIN_pin":{"bytes":75040,"sha256":"c616a4779b2334b133529c3acd64d3d71f86a75a85e72e10c04fea3d7aeabadd"}},
        "intervals_actually_calibrated":False,"world_coverage_proved_by_kernel":False,
        "new_Actor_calls":0,"new_worlds":0,"new_entropy":0,"GPU_used":False,"model_quality_or_deployment_authority":False}
    objective={"schema":"hepta.hia.agent.objective.v1","metric":"artifact_bytes","allow_unchanged":True,
               "min_improvement_ratio":0.0,"require_net_benefit":False,
               "required_claims":["core_admission","encoding_check","lowering_refinement"]}
    cost={"schema":"hepta.hia.agent.cost-policy.v1","expected_invocations":"0",
          "external_costs":{"discovery_wall_ns":None,"model_tokens":None,"model_wall_ns":None},"external_costs_complete":False}
    docs={"INTERVAL_SELECTOR.core.json":core,"CONTRACT.json":contract,"EDGE_DOMAIN.json":edge,
          "WORKLOAD.json":workload,"OBJECTIVE.json":objective,"COST_POLICY.json":cost}
    for n,x in docs.items():(ROOT/n).write_bytes(encoded(x))
    print(json.dumps({"operations":len(ops),"files":{n:pin(ROOT/n) for n in docs}},sort_keys=True))
if __name__=="__main__":main()
