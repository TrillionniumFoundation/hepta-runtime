"""Division-free exact fixed-n kernel; preserve the v1 ABI and numeric specification."""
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
    for n,v in [("zero",0),("one",1),("max_k",512),("max_j",20),("nine",9),
                ("step16",16),("step8",8),("step4",4),("step2",2),
                ("quotient_constant",733007751850),("correction_multiplier",1366),("eleven",11)]:
        op("const",[],n,attrs={"value":v})
    op("compare.gt",["successes_k","zero"],"positive_k","bool")
    op("compare.le",["successes_k","max_k"],"bounded_k","bool")
    op("compare.le",["threshold_j","max_j"],"bounded_j","bool")
    op("bool.and",["positive_k","bounded_k"],"valid_k","bool")
    op("bool.and",["valid_k","bounded_j"],"valid","bool")
    op("select",["valid","successes_k","one"],"safe_k")
    op("select",["valid","threshold_j","zero"],"safe_j")
    op("int.add.wrap",["safe_j","nine"],"remainder0")
    remainder="remainder0";quotient="one"
    # floor((j+9)/k) lies in [0,29], so five quotient bits suffice.
    for i,step in enumerate(["step16","step8","step4","step2"]):
        op("int.mul.wrap",["safe_k",step],"threshold"+str(i))
        op("compare.ge",[remainder,"threshold"+str(i)],"take"+str(i),"bool")
        op("int.sub.wrap",[remainder,"threshold"+str(i)],"sub"+str(i))
        op("select",["take"+str(i),"sub"+str(i),remainder],"remainder"+str(i+1))
        op("int.add.wrap",[quotient,step],"add"+str(i))
        op("select",["take"+str(i),"add"+str(i),quotient],"quotient"+str(i))
        remainder="remainder"+str(i+1);quotient="quotient"+str(i)
    op("compare.ge",[remainder,"safe_k"],"take_last","bool")
    op("int.add.wrap",[quotient,"one"],"add_last")
    op("select",["take_last","add_last",quotient],"m")
    op("int.add.wrap",["safe_j","m"],"exponent")
    # 2^41 = 3*C+2; for 0<=k<=512, floor(2*k/3)=(1366*k)>>11.
    op("int.mul.wrap",["safe_k","quotient_constant"],"main_product")
    op("int.mul.wrap",["safe_k","correction_multiplier"],"correction_product")
    op("int.shr.checked",["correction_product","eleven"],"correction")
    op("int.add.wrap",["main_product","correction"],"division_by_three")
    op("int.shr.checked",["division_by_three","exponent"],"ratio")
    op("select",["valid","ratio","zero"],"answer")
    core={"schema":"hepta.hia.program.v8","module":NAME,"exports":[NAME],"functions":[
      {"name":NAME,"params":params,"returns":["u64"],"effects":["trap"],"entry":"entry",
       "blocks":[{"id":"entry","params":params,"ops":ops,"term":{"op":"ret","values":["answer"]}}]}]}
    (ROOT/"STRUCTURAL_BOUND.core.json").write_text(json.dumps(core,sort_keys=True,separators=(",",":"))+"\n")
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
