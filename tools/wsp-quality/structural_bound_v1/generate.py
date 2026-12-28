"""Generate the fixed-n=512 HIA structural-bound primitive and a small service workload."""
import json
from pathlib import Path
from fractions import Fraction as F
ROOT=Path(__file__).resolve().parent
NAME="wsp_structural_calls_lower_q48"
def emit():
    params=[{"name":"successes_k","type":"u64"},{"name":"threshold_j","type":"u64"}]
    ops=[]
    def op(name,args,out,typ="u64",attrs=None):
        ops.append({"op":name,"args":args,"attrs":attrs or {},"out":[{"name":out,"type":typ}]})
    for n,v in [("zero",0),("one",1),("max_k",512),("max_j",20),("ten",10),("fifty",50),("den_base",1536)]:
        op("const",[],n,attrs={"value":v})
    op("compare.gt",["successes_k","zero"],"positive_k","bool")
    op("compare.le",["successes_k","max_k"],"bounded_k","bool")
    op("compare.le",["threshold_j","max_j"],"bounded_j","bool")
    op("bool.and",["positive_k","bounded_k"],"valid_k","bool")
    op("bool.and",["valid_k","bounded_j"],"valid","bool")
    op("select",["valid","successes_k","one"],"safe_k")
    op("select",["valid","threshold_j","zero"],"safe_j")
    op("int.add.wrap",["safe_j","ten"],"A")
    op("int.add.wrap",["A","safe_k"],"A_plus_k")
    op("int.sub.wrap",["A_plus_k","one"],"ceil_numerator")
    op("int.div.checked",["ceil_numerator","safe_k"],"m")
    op("int.add.wrap",["safe_j","m"],"exponent")
    op("int.shl.checked",["safe_k","fifty"],"numerator")
    op("int.shl.checked",["den_base","exponent"],"denominator")
    op("int.div.checked",["numerator","denominator"],"ratio")
    op("select",["valid","ratio","zero"],"answer")
    core={"schema":"hepta.hia.program.v8","module":NAME,"exports":[NAME],"functions":[
      {"name":NAME,"params":params,"returns":["u64"],"effects":["trap"],"entry":"entry",
       "blocks":[{"id":"entry","params":params,"ops":ops,"term":{"op":"ret","values":["answer"]}}]}]}
    raw=json.dumps(core,sort_keys=True,separators=(",",":"))+"\n"
    (ROOT/"STRUCTURAL_BOUND.core.json").write_text(raw)
    def expected(k,j):
        if not 1<=k<=512 or not 0<=j<=20:return 0
        a=0;alpha=F(1,800*(1<<j))
        while F(1,1<<a)>alpha:a+=1
        m=(a+k-1)//k
        q=F(4,1<<j)*F(k,1536)*F(1,1<<m)*(1<<48)
        return q.numerator//q.denominator
    pairs=[(k,j) for j in (0,1,10,19,20) for k in (0,1,2,9,10,29,30,31,511,512)]
    pairs += [(513,0),(512,21),(1,(1<<64)-1),((1<<64)-1,0),((1<<64)-1,(1<<64)-1)]
    cases=[{"function":NAME,"arguments":[k,j],"expected":{"status":"returned","values":[expected(k,j)]}} for k,j in pairs]
    workload={"schema":"hepta.hia.agent.workload.v1","repetitions":1,"warmup_iterations":0,"cases":cases}
    (ROOT/"WORKLOAD_SERVICE.json").write_text(json.dumps(workload,sort_keys=True,separators=(",",":"))+"\n")
    print(json.dumps({"core_operations":len(ops),"service_workload_cases":len(cases)}))
if __name__=="__main__":emit()
