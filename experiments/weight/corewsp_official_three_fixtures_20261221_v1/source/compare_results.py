"""Compare retained networks; this module never calls build, forward or AUC."""
import hashlib,json,math,struct
ABS_TOL=1e-12
def need(v,m):
 if not v:raise ValueError(m)
def digest(b):return hashlib.sha256(b).hexdigest()
def word(v):return struct.pack("<d",float(v)).hex()
def numeric(v):return isinstance(v,(int,float)) and not isinstance(v,bool)
def compare_pre(actual,expected):
 mismatches=[];numbers=0;bit_differences=0;maximum=0.0;shape=True;near=True
 def walk(a,b,path):
  nonlocal numbers,bit_differences,maximum,shape,near
  if numeric(a) and numeric(b):
   numbers+=1;af=float(a);bf=float(b);finite=math.isfinite(af) and math.isfinite(bf)
   delta=abs(af-bf) if finite else None;equal=word(af)==word(bf)
   close=bool(finite and delta<=ABS_TOL)
   if not equal:
    bit_differences+=1
    mismatches.append({"path":path,"actual_f64le":word(af),"official_f64le":word(bf),"absolute_difference":delta,"within_abs_tolerance":close})
   if delta is not None:maximum=max(maximum,delta)
   near=near and close
  elif isinstance(a,dict) and isinstance(b,dict):
   if set(a)!=set(b):
    shape=False;near=False;mismatches.append({"path":path,"structural_mismatch":"dictionary keys","actual":sorted(a),"official":sorted(b)})
   for k in sorted(set(a)&set(b)):walk(a[k],b[k],path+"/"+str(k))
  elif isinstance(a,list) and isinstance(b,list):
   if len(a)!=len(b):
    shape=False;near=False;mismatches.append({"path":path,"structural_mismatch":"list length","actual":len(a),"official":len(b)})
   for i in range(min(len(a),len(b))):walk(a[i],b[i],path+"/"+str(i))
  elif type(a) is not type(b) or a!=b:
   shape=False;near=False;mismatches.append({"path":path,"structural_mismatch":"non-numeric literal","actual":a,"official":b})
 walk(actual,expected,"pre")
 return {"structure_equal":shape,"numeric_values":numbers,"numeric_bit_differences":bit_differences,
         "max_absolute_difference":maximum,"numeric_abs_tolerance_passed":near,
         "all_numeric_f64_words_equal":shape and bit_differences==0,"differences":mismatches}
def compare_network(np,actual,locked,actual_size,summary):
 ap=json.loads(json.dumps(actual["pre"],default=float,allow_nan=False))
 lp=json.loads(json.dumps(locked["pre"],default=float,allow_nan=False))
 pre=compare_pre(ap,lp)
 layer_shape=len(actual["layers"])==len(locked["layers"])
 rows=[];bit_all=True;near_all=True;words=0;maximum=0.0
 for i in range(min(len(actual["layers"]),len(locked["layers"]))):
  for name in ("W","b"):
   a=np.asarray(actual["layers"][i][name],dtype=np.float64)
   b=np.asarray(locked["layers"][i][name],dtype=np.float64)
   ab=np.ascontiguousarray(a,dtype="<f8").tobytes();bb=np.ascontiguousarray(b,dtype="<f8").tobytes()
   row={"layer":i,"component":name,"actual_shape":list(a.shape),"official_shape":list(b.shape),
        "actual_f64_sha256":digest(ab),"official_f64_sha256":digest(bb)}
   same=a.shape==b.shape;row["shape_equal"]=same
   if same:
    words+=a.size;need(a.size<=10000,"bounded returned component")
    deltas=np.abs(a-b);finite=bool(np.isfinite(a).all() and np.isfinite(b).all())
    mx=float(deltas.max()) if a.size else 0.0;maximum=max(maximum,mx)
    row.update(words=int(a.size),bit_equal=ab==bb,max_absolute_difference=mx,
               within_abs_tolerance=finite and mx<=ABS_TOL)
    differences=[]
    for j in range(a.size):
     av=ab[8*j:8*j+8];bv=bb[8*j:8*j+8]
     if av!=bv:differences.append({"flat_index":j,"actual_f64le":av.hex(),"official_f64le":bv.hex(),"absolute_difference":float(deltas.reshape(-1)[j])})
    row["word_differences"]=differences
    bit_all=bit_all and ab==bb;near_all=near_all and row["within_abs_tolerance"]
   else:
    layer_shape=False;bit_all=False;near_all=False
   rows.append(row)
 size_equal=actual_size==summary["network"]
 return {"absolute_tolerance":ABS_TOL,"locked_network_is_not_run":True,
         "build_or_forward_calls":0,"parameter_words_compared":int(words),
         "layer_shapes_equal":layer_shape,"official_size_dictionary_equal":size_equal,
         "actual_size":actual_size,"official_size":summary["network"],"preprocessing":pre,
         "components":rows,"max_parameter_absolute_difference":maximum,
         "all_parameter_words_equal":layer_shape and bit_all,
         "structure_and_all_numeric_words_equal":size_equal and layer_shape and bit_all and pre["all_numeric_f64_words_equal"],
         "structure_and_abs_tolerance_passed":size_equal and layer_shape and near_all and pre["numeric_abs_tolerance_passed"]}
def compare_auc(actual,official):
 rows=[];bit_all=True;near_all=True
 for key in ("cv_auc","pooled_auc","fold_auc"):
  aa=actual[key] if key=="fold_auc" else [actual[key]]
  bb=official[key] if key=="fold_auc" else [official[key]]
  need(len(aa)==len(bb)==(5 if key=="fold_auc" else 1),"fixed AUC fields")
  for i,(a,b) in enumerate(zip(aa,bb)):
   a=float(a);b=float(b);delta=abs(a-b);eq=word(a)==word(b)
   close=math.isfinite(a) and math.isfinite(b) and delta<=ABS_TOL
   rows.append({"field":key,"index":i,"actual":a,"official":b,"actual_f64le":word(a),"official_f64le":word(b),"bit_equal":eq,"absolute_difference":delta,"within_abs_tolerance":close})
   bit_all=bit_all and eq;near_all=near_all and close
 return {"all_f64_words_equal":bit_all,"abs_tolerance_passed":near_all,"absolute_tolerance":ABS_TOL,"rows":rows,
         "comparison_only_no_additional_auc_calls":True,"timing_fields_not_accuracy_targets":True}

