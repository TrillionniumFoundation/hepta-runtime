# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Supplementary differential inputs for the unchanged original ELF evidence admission."""
import copy,json,pathlib,sys
PATH="/work/artifact.elf";DIGEST="a"*64
BASE={"artifact":{"path":PATH,"sha256":DIGEST,"bytes":4096},
      "tables":[{"location":{"offset":0,"bytes":16}},{"location":{"offset":4096,"bytes":0}}],
      "entries":[{"location":{"offset":64,"bytes":32},"descriptor":{"location":{"offset":80,"bytes":16}}}],
      "coverage":{"examined_entries":1},"machine":62,"limitations":[]}
INPUT={"path":PATH,"max_file_bytes":67108864,"max_entries":32}
MISSING=object()
VALUES=[MISSING,None,False,True,"","0",[],[0],{},{"offset":0,"bytes":0},-1,-0.0,0.0,0,1,2,16,4095,4096,4097,9007199254740991,9007199254740992,18446744073709551615,18446744073709551616,1.5,1e20,1e300]
def encode(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def make_cases():
 rows=[]
 def add(label,result,*,input=None,digest=DIGEST,length=4096,raw=None,failure=False,fragmented=False):
  rows.append({"ordinal":len(rows),"label":label,"input":copy.deepcopy(INPUT if input is None else input),"digest":digest,"length":length,
   "result_json":encode(result)if raw is None else raw,"worker_failure_field":failure,"fragmented":fragmented})
 def mutate(path,value):
  value_copy=copy.deepcopy(BASE);p=value_copy
  for name in path[:-1]:p=p[name]
  if value is MISSING:p.pop(path[-1],None)
  else:p[path[-1]]=copy.deepcopy(value)
  return {"report":value_copy}
 add("baseline",{"report":BASE},fragmented=True)
 for n,v in enumerate(VALUES[1:]):
  add("worker-root-%d"%n,v)
  add("report-root-%d"%n,{"report":v})
 add("report-absent",{})
 for path in [("tables",),("entries",),("artifact",),("artifact","path"),("artifact","sha256"),("artifact","bytes"),
              ("coverage",),("coverage","examined_entries"),("machine",),("limitations",),
              ("tables",0,"location"),("tables",0,"location","offset"),("tables",0,"location","bytes"),
              ("entries",0,"location"),("entries",0,"location","offset"),("entries",0,"location","bytes"),
              ("entries",0,"descriptor"),("entries",0,"descriptor","location"),
              ("entries",0,"descriptor","location","offset"),("entries",0,"descriptor","location","bytes")]:
  for n,v in enumerate(VALUES):
   add("mutate-"+"-".join(map(str,path))+"-%d"%n,mutate(path,v),fragmented=n in(0,15)and len(path)==1)
 for machine in [3,62,8,20,40,164,183,243,0,1,65535,18446744073709551615,3.0,62.0,183.0]:
  add("architecture-"+str(machine),mutate(("machine",),machine))
 for count in [0,1,31,32,33,255,256,257]:
  report=copy.deepcopy(BASE);report["entries"]=copy.deepcopy(BASE["entries"])*count;report["coverage"]["examined_entries"]=count
  for limit in [1,32,256]:
   inp=copy.deepcopy(INPUT);inp["max_entries"]=limit;add("entry-count-%d-limit-%d"%(count,limit),{"report":report},input=inp)
 for count in [0,1,2,32,256,257]:
  report=copy.deepcopy(BASE);report["tables"]=copy.deepcopy(BASE["tables"][:1])*count;add("table-count-%d"%count,{"report":report})
 for length in [0,1,63,64,4095,4096,4097,67108864,536870911,536870912,536870913,18446744073709551615]:
  report=copy.deepcopy(BASE);report["artifact"]["bytes"]=length;report["tables"]=[];report["entries"]=[];report["coverage"]["examined_entries"]=0
  inp=copy.deepcopy(INPUT);inp["max_file_bytes"]=536870912
  add("snapshot-length-%d"%length,{"report":report},input=inp,length=length)
  if length<=536870912:
   for offset,amount in [(0,length),(length,0),(length,1),(length+1,0),(18446744073709551615,1)]:
    r=copy.deepcopy(report);r["tables"]=[{"location":{"offset":offset,"bytes":amount}}]
    add("range-%d-%d-%d"%(length,offset,amount),{"report":r},input=inp,length=length)
 for text in ["/","/a","/a/","/a/.","/a/..","//a///b//","/é/文件🙂","/"+("p"*4096),"/\u2028/\ue000/𐀀"]:
  report=copy.deepcopy(BASE);report["artifact"]["path"]=text;inp=copy.deepcopy(INPUT);inp["path"]=text
  add("path-"+str(len(rows)),{"report":report},input=inp,fragmented=len(text)<50)
 for digest in ["","A"*64,"0"*63,"z"*64,"0"*64,"🙂"]:
  report=copy.deepcopy(BASE);report["artifact"]["sha256"]=digest;add("digest-"+str(len(rows)),{"report":report},digest=digest)
 for limitations in [None,[],[""],["x","y"],[0],[None],[{}],[[]],["x",1]]:
  add("limitations-"+str(len(rows)),mutate(("limitations",),limitations))
 for failure in [None,False,[],{},{"kind":"format"},{"kind":"unsupported","message":"x"},
                 {"kind":"entry_budget","message":"capacity"},{"kind":"text_budget"},{"kind":"section_names_budget","minimum_required_bytes":"128"},
                 {"kind":"section_names_budget","minimum_required_bytes":"340282366920938463463374607431768211456"},{"kind":"unknown"}]:
  add("failure-present-"+str(len(rows)),{"failure":failure,"report":BASE},failure=True)
 key="$serde_json::private::RawValue"
 add("rawvalue-worker-root",None,raw=encode({key:encode({"report":BASE})}),fragmented=True)
 add("rawvalue-report",{"report":{key:encode(BASE)}},fragmented=True)
 report=copy.deepcopy(BASE);report["tables"]=[{key:encode(BASE["tables"][0])}];report["entries"]=[{key:encode(BASE["entries"][0])}]
 add("rawvalue-table-entry",{"report":report},fragmented=True)
 add("duplicate-last-report",None,raw='{"report":null,"report":'+encode(BASE)+'}')
 add("duplicate-null-report",None,raw='{"report":'+encode(BASE)+',"report":null}')
 duplicate=encode(BASE).replace('"machine":62','"machine":3,"machine":62')
 add("duplicate-machine",None,raw='{"report":'+duplicate+'}')
 missing=copy.deepcopy(BASE);missing.pop("tables");missing["entries"]=None;missing["artifact"]=None
 add("error-order-tables-first",{"report":missing})
 missing=copy.deepcopy(BASE);missing["entries"]=None;missing["artifact"]=None
 add("error-order-entries-second",{"report":missing})
 return rows
def main():
 out=pathlib.Path(sys.argv[1]);rows=make_cases();out.write_text("".join(encode(row)+"\n"for row in rows))
 print(json.dumps({"cases":len(rows),"fragmented":sum(row["fragmented"]for row in rows)}))
if __name__=="__main__":main()
