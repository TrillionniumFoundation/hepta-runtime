"""Read only fixed retained R and E; never open original training/test loaders."""
from fractions import Fraction as F
import ast,io,math,struct,zipfile
from common import need,checked,fraction,bound,parse

PARENT="trained_anchored_folded"
SPLITS=(("fit",5999),("development",1495))
ARRAY_KEYS=("features","logits","labels","row_ids","prediction","correct","ce","brier")
READ_KEYS=("features","labels","row_ids","prediction","correct")

def npy_view(body,shape,descr):
    need(len(body)>=10 and body[:6]==b"\x93NUMPY","Bad NPY magic")
    version=tuple(body[6:8]);need(version in ((1,0),(2,0),(3,0)),"Unsupported NPY version")
    n=2 if version==(1,0) else 4
    size=int.from_bytes(body[8:8+n],"little");start=8+n
    need(size<=65536 and start+size<=len(body),"NPY header bounds")
    header=ast.literal_eval(body[start:start+size].decode("utf-8" if version==(3,0) else "latin1"))
    need(set(header)=={"descr","fortran_order","shape"} and header["descr"]==descr
         and header["fortran_order"] is False and header["shape"]==shape,"NPY shape/dtype/order")
    data=memoryview(body)[start+size:];width=1 if descr=="|b1" else 8
    need(len(data)==math.prod(shape)*width,"NPY payload length")
    return {"data":data,"shape":shape,"descr":descr}

def baseline_views(raw):
    result={};payloads=[]
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        expected={s+"__"+k+".npy" for s,n in SPLITS for k in ARRAY_KEYS}
        names=[v.filename for v in infos]
        need(len(names)==16 and len(set(names))==16 and set(names)==expected,"NPZ exact member inventory")
        need(sum(v.file_size for v in infos)<=16777216,"NPZ expansion cap")
        need(all(not v.is_dir() and not(v.flag_bits&1) and v.compress_type in
             (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) for v in infos),"NPZ member encoding")
        for split,n in SPLITS:
            result[split]={}
            for key in READ_KEYS:
                name=split+"__"+key+".npy";payloads.append(name)
                shape=(n,8) if key=="features" else (n,)
                descr="<f8" if key=="features" else "|b1" if key=="correct" else "<i8"
                result[split][key]=npy_view(archive.read(name),shape,descr)
    need(len(payloads)==10,"Fixed NPZ payload budget")
    return result,payloads

class RetainedRows:
    def __init__(self,views,budget):
        self.views=views;self.budget=budget;self.visited=set()
        self.numeric_rows_by_member={s+"__"+k:0 for s,n in SPLITS for k in READ_KEYS}
    def get(self,position):
        need(type(position) is int and 0<=position<7494 and position not in self.visited,
             "Retained row range/duplicate")
        self.visited.add(position);self.budget.add("retained_rows")
        split,offset=("fit",position) if position<5999 else ("development",position-5999)
        item={"concatenated_position":position,"split":split,"position":offset}
        for key in READ_KEYS:
            self.numeric_rows_by_member[split+"__"+key]+=1
            data=self.views[split][key]["data"]
            if key=="features":
                values=struct.unpack_from("<8d",data,offset*64)
                need(all(math.isfinite(v) for v in values),"Nonfinite retained feature")
                item["feature"]=[checked(F(v)) for v in values]+[F(1)]
            elif key=="correct":
                value=data[offset];need(value in (0,1),"Noncanonical bool")
                item["stored_correct"]=bool(value)
            else:
                value=struct.unpack_from("<q",data,offset*8)[0]
                item[{"labels":"label","row_ids":"row_id","prediction":"prediction"}[key]]=value
        need(0<=item["label"]<10 and 0<=item["prediction"]<10 and 0<=item["row_id"]<7494,
             "Retained label/prediction/row ID range")
        need(item["stored_correct"]==(item["label"]==item["prediction"]),"Retained correctness identity")
        return item

def exact_logits(feature,theta,budget):
    need(len(feature)==9 and len(theta)==90,"Head dimensions")
    budget.add("new_parent_logit_rows")
    logits=[]
    for j in range(10):
        total=F(0)
        for k in range(9):total=checked(total+checked(feature[k]*theta[k*10+j]))
        logits.append(total)
    return logits

def verify_root_reuse(proposal,metadata,raw_witnesses):
    audit=parse(metadata["root_audit_result"])
    need(audit["status"]=="PASS" and audit["source_sha256"]==
         "3eba2b9ec7d6be16682020ab9b7dfa7de6717109eefeedaec0df99c1cd56ba02","Existing root audit identity")
    need(audit["arithmetic_verification_counts"]["records"]==32 and
         audit["arithmetic_verification_counts"]["exponential_intervals"]==320 and
         audit["input_archive"]["sha256"]==
         "87f85dbcfc08781e67e4b5a9046960cf9b2df1a9e28e943d60412a215d8df5ea","Root audit coverage")
    verified={v["file"]:v for v in audit["verified_certificates"]}
    need(len(verified)==32,"Root witness coverage count")
    old=parse(metadata["ce_ray_input_binding"])
    old_inputs={v["name"]:v for v in old["inputs"]}
    for name in ("baseline","selection","parent","scientific_protocol"):
        expected=proposal["inputs"][name]
        need(old_inputs[name]["bytes"]==expected["bytes"] and
             old_inputs[name]["sha256"]==expected["sha256"],"Prior executor provenance changed")
    reuse={}
    for rank,(binding,raw) in enumerate(zip(proposal["reused_probability_evidence"],raw_witnesses)):
        need(binding["name"]=="row_%02d_exact_parent.json"%rank,"Frozen witness order")
        need(verified[binding["name"]]["sha256"]==binding["sha256"],"Unverified reused witness identity")
        witness=parse(raw)
        need(witness["selection_rank"]==rank and
             witness["family"]=="exact_rational_parent_head_product","Reused witness family/rank")
        need(witness["status"]==verified[binding["name"]]["status"] and
             witness["status"] in ("CERTIFIED_POSITIVE_DERIVATIVE","CERTIFIED_NONPOSITIVE_DERIVATIVE"),
             "Unresolved or changed reused witness")
        position=witness["fit_position"]
        need(type(position) is int and 0<=position<5999 and position not in reuse,
             "Reused witness original position")
        reuse[position]={"witness":witness,"identity":binding}
    need(len(reuse)==16,"Every frozen witness reused including the nonpositive row")
    return reuse

def reused_logits_and_exp(item,reuse,budget):
    witness=reuse["witness"]
    need(item["split"]=="fit" and item["position"]==witness["fit_position"] and
         item["row_id"]==witness["original_row_id"] and item["label"]==witness["label"],
         "Reused witness row binding")
    features=[fraction(v) for v in witness["features_with_bias"]]
    need(features==item["feature"],"Reused witness feature identity")
    logits=[fraction(v) for v in witness["logits"]]
    need(len(logits)==10 and max(logits)==fraction(witness["maximum_intercept"]),"Reused maximum shift")
    exponentials=[]
    need(len(witness["exp_intervals"])==10,"Reused exponential count")
    for j,entry in enumerate(witness["exp_intervals"]):
        need(entry["class_index"]==j and fraction(entry["argument"])==checked(logits[j]-max(logits)),
             "Reused exponential argument identity")
        lo,hi=fraction(entry["lower"]),fraction(entry["upper"])
        need(0<=lo<=hi<=1,"Reused exponential range")
        if entry["argument"]["numerator"]=="0":need(lo==hi==1,"Reused exact-zero exponential")
        exponentials.append((lo,hi))
    budget.add("reused_parent_rows")
    return logits,exponentials

def load_fixed(proposal,plan,audit,budget):
    need(len(proposal["inputs"])==6 and len(proposal["reused_probability_evidence"])==16,"Fixed input counts")
    raw={key:bound(binding,audit) for key,binding in proposal["inputs"].items()}
    metadata={key:bound(binding,audit) for key,binding in plan["provenance_files"].items()}
    need(len(metadata)==3,"Exactly source audit, audit result and prior input binding")
    witness_raw=[bound(v,audit) for v in proposal["reused_probability_evidence"]]
    original=parse(raw["scientific_protocol"])
    need(original["tau"]=="1/1048576" and original["physical_linf_radius"]=="1"
         and original["target_original_row_ids"][PARENT]==0,"Original domain changed")
    selection=parse(raw["selection"])
    positions=selection["protected_concatenated_positions"]
    ids=selection["protected_original_row_ids"]
    need(len(positions)==len(ids)==6792 and all(type(x) is int and 0<=x<7494 for x in positions+ids),
         "Original R dimensions/range")
    need(len(set(positions))==len(set(ids))==6792 and positions==sorted(positions),"Original R order/uniqueness")
    need(selection["target_fit_position"]==selection["target_original_row_id"]==0 and 0 not in positions,
         "Original fixed target")
    need(selection["baseline_exact_prediction_disagreement_positions"]==[],"Prior affine qualification absent")
    need(len(raw["parent"])==1526,"Parent size")
    values=struct.unpack("<90d",raw["parent"][806:])
    need(all(math.isfinite(x) for x in values),"Nonfinite parent word")
    theta=[checked(F(x)) for x in values]
    reuse=verify_root_reuse(proposal,metadata,witness_raw)
    need(set(reuse)<=set(positions),"Reused probability witnesses outside original R")
    views,payloads=baseline_views(raw["baseline"])
    reader=RetainedRows(views,budget)
    return {"theta":theta,"positions":positions,"row_ids":ids,"reuse":reuse,"reader":reader,
            "npz_inventory_members":16,"npz_payloads":payloads,"input_file_bindings":len(raw)+len(metadata)+len(witness_raw),
            "input_bytes":sum(map(len,raw.values()))+sum(map(len,metadata.values()))+sum(map(len,witness_raw)),
            "prior_root_audit_reexecuted":False,"provenance_scope":
            "Reused exact logits/exp intervals use the prior executor chain plus independently audited arithmetic; no new product or exp evaluation for these 16."}
