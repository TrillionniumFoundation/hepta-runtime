"""Rebind immutable full90 row evidence; never recompute logits, gradients or exponentials."""
from array import array
from fractions import Fraction as F
import gzip,io,math
from common import need,checked,fraction,record,bound,parse
RHO=F(1)
TAU=F(1,1048576)
N_R=6792
LAYOUT={"R":[0,61128],"E":[61128,61137],"CE":[61137,67929]}
PREFIX_CHUNKS=(15,18,22)
PREFIX_RANKS=(2002,2319,2829)

def pair_coefficients(feature,y,j):
    for k,a in enumerate(feature):
        yield k*10+y,a
        yield k*10+j,-a

def gradient_coefficients(item):
    for k,a in enumerate(item["feature"]):
        for j,b in enumerate(item["CE"]["class_coefficients"]):
            yield k*10+j,checked(a*b)

def decode_geometry(item,budget,target=False):
    y=item["label"]
    need(type(y) is int and 0<=y<10,"Fixed one-hot label")
    phi=list(map(fraction,item["feature"]))
    z=list(map(fraction,item["parent_logits"]))
    comparators=item["comparator_classes"]
    margins=list(map(fraction,item["original_margins"]))
    need(len(phi)==9 and phi[-1]==1 and len(z)==10,"Cached affine geometry dimensions")
    need(comparators==[j for j in range(10) if j!=y] and len(margins)==9,"Class comparator layout")
    for j,m in zip(comparators,margins):
        budget.add("cached_margin_consistency_checks")
        need(m==checked(z[y]-z[j]),"Original margin versus cached exact logits")
    result={"label":y,"feature":phi,"comparators":comparators,"margins":margins,
            "original_row_id":item["original_row_id"],
            "concatenated_position":item["concatenated_position"]}
    if target:
        need(y==8 and item["original_row_id"]==0 and item["concatenated_position"]==0,
             "No new target selection")
        need(fraction(item["radius"])==RHO and fraction(item["tau"])==TAU,"Original radius and tau")
    return result

class CachedRows:
    def __init__(self,plan,budget,audit):
        self.plan=plan;self.budget=budget;self.audit=audit
        self.rows=[None]*N_R;self.loaded=set()
        self.specs=plan["inputs"]["R_chunks"]
        need(len(self.specs)==54 and [x["name"] for x in self.specs]==
             ["R_ROWS_%03d.jsonl.gz"%i for i in range(54)],"Exactly the old 54 chunks")
        original=parse(bound(plan["inputs"]["old_results"],audit))
        need(original["controller_complete"] and original["failure"] is None,
             "Previous joint experiment completed")
        need(all(original[key]==plan["previous_run"][key] for key in
             ("source_sha256","plan_sha256","proposal_sha256")),"Exact previous frozen source/plan/proposal")
        need(original["counts"]["R_rows"]==6792 and original["counts"]["CE_cuts"]==6792
             and original["solver"]["run_calls"]==1,"Original completed evidence dimensions")
        table={x["name"]:x for x in original["private_artifacts"]}
        for spec in self.specs+[plan["inputs"][key] for key in
                ("target","old_CE_dual","old_multiplier_witness")]:
            need(spec["name"] in table and all(spec[k]==table[spec["name"]][k] for k in
                 ("bytes","sha256")),"Frozen evidence transitively bound to actual RESULTS")
        self.budget.add("cached_target_rows")
        target_raw=bound(plan["inputs"]["target"],audit)
        self.target=decode_geometry(parse(target_raw),budget,True)
        self.target_source=plan["inputs"]["target"]
        self.old_dual=parse(bound(plan["inputs"]["old_CE_dual"],audit))
        self.old_witness=parse(bound(plan["inputs"]["old_multiplier_witness"],audit))

    def load_chunk(self,index):
        need(type(index) is int and 0<=index<54 and index not in self.loaded,
             "Each fixed compressed chunk opened at most once")
        self.loaded.add(index)
        self.budget.add("chunks_opened")
        spec=self.specs[index]
        raw=bound(spec,self.audit)
        self.budget.add("compressed_input_bytes",len(raw))
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            expanded=stream.read(8388609)
        need(len(expanded)<=8388608 and expanded.endswith(b"\n"),"Bounded complete JSONL chunk")
        lines=expanded.splitlines()
        count=8 if index==53 else 128
        need(len(lines)==count and all(0<len(line)<=65536 for line in lines),"Fixed complete row framing")
        for offset,line in enumerate(lines):
            rank=128*index+offset
            self.budget.add("gzip_rows_decoded")
            item=parse(line)
            need(item["protected_rank"]==rank and self.rows[rank] is None
                 and item["status"]=="REQUIRED_CE_CUT_COMPLETE","Unchanged protected rank/completion")
            position=item["concatenated_position"]
            need(type(position) is int and 0<position<7494,"Protected original concatenated position")
            split,within=("fit",position) if position<5999 else ("development",position-5999)
            need(item["split"]==split and item["position"]==within,"Original split layout")
            row=decode_geometry(item,self.budget)
            c=item["CE_cut"]
            need(c["dyadic_precision_bits"]==192 and item["exponential_precision_bits"]==256,
                 "Reuse original interval/cut precisions")
            coeff=[checked(F(int(v),1<<192)) for v in c["class_dyadic_numerators"]]
            rhs=checked(F(int(c["rhs_dyadic_numerator"]),1<<192))
            class_error=fraction(c["class_error_l1"])
            error=fraction(c["original_error_bound"])
            need(len(coeff)==10 and class_error>=0 and rhs>=error>=0
                 and error==checked(RHO*sum(map(abs,row["feature"]),F())*class_error),
                 "Original conservative CE RHS and cached error propagation")
            row.update(protected_rank=rank,CE={"class_coefficients":coeff,"rhs":rhs})
            self.rows[rank]=row
            self.budget.add("cached_CE_rows")

    def prefix(self):
        for index in PREFIX_CHUNKS:self.load_chunk(index)
        need(all(self.rows[i] is not None for i in PREFIX_RANKS),"Fixed sparse CE support present")

    def complete(self):
        for index in range(54):
            if index not in self.loaded:self.load_chunk(index)
        need(len(self.loaded)==54 and all(x is not None for x in self.rows),"All original protected rows")
        positions=[x["concatenated_position"] for x in self.rows]
        need(positions==sorted(set(positions)),"Original protected order and uniqueness")
        need(self.budget.counts["cached_CE_rows"]==N_R,"No omitted or added protected CE cut")
        return {"R":self.rows,"E":self.target}

def numerical_proposal(problem,budget):
    """Floating matrix proposes multipliers. It is not asserted to be a relaxation."""
    import numpy as np
    from scipy.sparse import csr_matrix
    data=array("d");indices=array("i");indptr=array("i",[0]);lower=[]
    dropped_l1=F();dropped_max=F()
    def append_row(coefficients,rhs):
        nonlocal dropped_l1,dropped_max
        need(isinstance(rhs,F),"Original exact RHS")
        budget.add("numeric_matrix_rows")
        for col,exact in coefficients:
            budget.add("numeric_coefficient_visits")
            need(type(col) is int and 0<=col<91 and isinstance(exact,F),"Exact coefficient schema")
            if not exact:continue
            value=float(exact)
            need(math.isfinite(value),"Finite floating coefficient")
            if abs(value)<=1e-12:
                budget.add("numeric_nonzero_coefficients_dropped")
                dropped_l1=checked(dropped_l1+abs(exact));dropped_max=max(dropped_max,abs(exact))
                continue
            data.append(value);indices.append(col);budget.add("numeric_coefficients_kept")
        value=float(rhs);need(math.isfinite(value),"Finite proposal RHS")
        lower.append(value);indptr.append(len(data))
    for item in problem["R"]:
        for j,m in zip(item["comparators"],item["margins"]):
            append_row(pair_coefficients(item["feature"],item["label"],j),-m)
    need(len(lower)==61128,"R layout")
    target=problem["E"]
    for j,m in zip(target["comparators"],target["margins"]):
        append_row(list(pair_coefficients(target["feature"],target["label"],j))+[(90,F(-1))],-m)
    need(len(lower)==61137,"E layout")
    for item in problem["R"]:
        append_row(((col,-v) for col,v in gradient_coefficients(item)),-item["CE"]["rhs"])
    need(len(lower)==67929,"No Brier rows in this independently assembled LP")
    matrix=csr_matrix((np.asarray(data,dtype=np.float64),np.asarray(indices,dtype=np.int32),
                       np.asarray(indptr,dtype=np.int32)),shape=(67929,91))
    c=np.zeros(91);c[-1]=-1.
    cl=np.r_[np.full(90,-1.),-np.inf];cu=np.r_[np.full(90,1.),np.inf]
    summary={"rows":67929,"columns":91,"row_layout":LAYOUT,"Brier_rows":0,
        "nonzero_entries_before_adapter":len(data),
        "small_coefficient_rule":"Drop only in proposal matrix if abs(float(exact)) <= 1e-12",
        "original_abs_dropped_sum":record(dropped_l1),"original_abs_dropped_max":record(dropped_max),
        "proposal_matrix_is_not_claimed_outer_or_inner":True,"signed_t":True,
        "dual_uses_original_exact_coefficients_and_RHS":True}
    return c,matrix,np.asarray(lower,dtype=np.float64),cl,cu,summary
