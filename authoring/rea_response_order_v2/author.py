"""Author the original closed ELF RecordOrder resolver over immutable Values."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,struct,sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);a=p.parse_args()
 B=ROOT/"authoring/rea_response_order_v2"
 names=["authoring/rea_response_order_v2/author.py","authoring/rea_response_order_v2/engine.pseudo","authoring/rea_response_order_v2/schema.ordered.json","authoring/rea_response_order_v2/original.rs","authoring/public_publication_v1/source_support.py","native/binary_codec.hepta","native/binary_codec_composition.json"]
 def read(n):
  q=ROOT/n;s=q.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1 and q.resolve(strict=True)==q
  return q.read_bytes()
 captured={n:read(n)for n in names}
 assert sha(captured[names[2]])=="715902558c25ce896311b8e889bdaf2505a339ccfb5f0808755ebcf605e58955"
 assert sha(captured[names[3]])=="d92259030202dd3df3cfe4ebb616f9ef94235946c481cd810e3e8abf178e9e08"
 schema=json.loads(captured[names[2]])
 nodes=[];interned={};disjoint=[]
 def finite_literals(x):
  if isinstance(x,dict)and isinstance(x.get("$ref"),str):return finite_literals(schema["$defs"][x["$ref"].split("/")[-1]])
  if isinstance(x,dict):
   if "const"in x:return {json.dumps(x["const"],sort_keys=True)}
   if "enum"in x:return {json.dumps(v,sort_keys=True)for v in x["enum"]}
  return None
 def different(left,right):
  if left.get("type")!=right.get("type")and "type"in left and "type"in right:return True
  if left.get("type")=="object"and right.get("type")=="object":
   for key in set(left.get("required",[]))&set(right.get("required",[])):
    la=finite_literals(left.get("properties",{}).get(key));ra=finite_literals(right.get("properties",{}).get(key))
    if la is not None and ra is not None and la.isdisjoint(ra):return True
  return False
 def add(x):
  key=json.dumps(x,sort_keys=True,separators=(",",":"))
  if key in interned:return interned[key]
  index=len(nodes);interned[key]=index;nodes.append(x);return index
 any_id=add({"type":"any"})
 false_id=add({"type":"false"})
 def norm(x,trail=()):
  if isinstance(x,bool):return any_id if x else false_id
  assert isinstance(x,dict)
  if not x:return any_id
  if "$ref"in x:
   assert set(x)<={"$ref","description"}
   ref=x["$ref"];assert ref.startswith("#/$defs/")and ref not in trail
   return norm(schema["$defs"][ref.split("/")[-1]],trail+(ref,))
  union=[n for n in ("anyOf","oneOf")if n in x]
  if union:
   assert len(union)==1 and set(x)==set(union)
   kind=union[0];choices=x[kind]
   if kind=="oneOf":
    for j,left in enumerate(choices):
     for right in choices[j+1:]:assert different(left,right),(left,right)
    disjoint.append(dict(choices=len(choices),proof="required finite literal discriminator or disjoint JSON type",source_sha256=sha(json.dumps(x,sort_keys=True,separators=(",",":")).encode())))
   ids=[norm(c,trail)for c in choices]
   return add({"type":"union","choices":ids})
  allowed={"type","const","enum","minimum","maximum","exclusiveMinimum","exclusiveMaximum","required","properties","additionalProperties","items","prefixItems","minItems","maxItems","x-hepta-object-order","pattern","minLength","$schema","$id","$defs","description"}
  assert set(x)<=allowed,set(x)-allowed
  result={"type":x.get("type","any")}
  for k in("const","enum","minimum","maximum","exclusiveMinimum","exclusiveMaximum","required","minItems","maxItems","x-hepta-object-order"):
   if k in x:result[k]=x[k]
  if "properties"in x:result["properties"]={k:norm(v,trail)for k,v in sorted(x["properties"].items())}
  if "additionalProperties"in x:result["additionalProperties"]=norm(x["additionalProperties"],trail)
  if "items"in x:result["items"]=norm(x["items"],trail)
  if "prefixItems"in x:result["prefixItems"]=[norm(v,trail)for v in x["prefixItems"]]
  if "x-hepta-object-order"in result:assert set(result["x-hepta-object-order"])==set(result.get("properties",{}))and len(result["x-hepta-object-order"])==len(result.get("properties",{}))
  return add(result)
 root_id=norm(schema)
 pool=bytearray();literals={}
 def lit(s):
  assert isinstance(s,str)
  if s not in literals:
   raw=s.encode();literals[s]=(65536+len(pool),len(raw));pool.extend(raw)
  return literals[s]
 for text in ("operation","inspect_elf_notes","parameters","path","max_file_bytes","max_entries"):lit(text)
 for node in nodes:
  for k in node.get("properties",{}):lit(k)
  for k in node.get("required",[]):lit(k)
  for k in node.get("x-hepta-object-order",[]):lit(k)
  if "const"in node:
   assert isinstance(node["const"],str);lit(node["const"])
  for item in node.get("enum",[]):assert isinstance(item,str);lit(item)
 assert 65536+len(pool)<98304
 generated=[]
 def emit(code):generated.append(code)
 def checkeq(value):
  at,size=lit(value);return f"equal(i, w, load(i, node + 56), load(i, node + 64), {at}, {size})"
 def pending():return "    if get(w, 40) != 0:\n        return 0\n"
 type_kinds={"null":0,"boolean":-1,"number":3,"integer":3,"string":4,"array":5,"object":6}
 for index,n in enumerate(nodes):
  code=f"def shape_{index}(i:readbuf, w:mutbuf, node:u64) -> u64:\n"
  typ=n["type"]
  if typ=="false":code+="    return 0\n";emit(code);continue
  if typ=="union":
   code+="    matched = 0\n"
   for child in n["choices"]:
    code+=f"    answer = shape_{child}(i, w, node)\n"+pending()+"    if answer != 0:\n        matched = 1\n"
   code+="    return matched\n";emit(code);continue
  if n=={"type":"any"}:code+="    return 1\n";emit(code);continue
  assert typ != "any", n
  code+="    node = resolve(i, w, node)\n    kind = resolved_kind(i, node)\n"
  if typ=="boolean":code+="    if kind != 1 and kind != 2:\n        return 0\n"
  elif typ!="any":
   assert typ in type_kinds
   code+=f"    if kind != {type_kinds[typ]}:\n        return 0\n"
  if typ in("number","integer")or any(k in n for k in("minimum","maximum","exclusiveMinimum","exclusiveMaximum")):
   code+="    if kind == 3:\n        bits = number(i, w, node)\n        if get(w, 40) != 0:\n            return 0\n"
   if typ=="integer":code+="        if integer(bits) == 0:\n            return 0\n"
   for key,lower,exclusive in (("minimum",True,False),("maximum",False,False),("exclusiveMinimum",True,True),("exclusiveMaximum",False,True)):
    if key in n:
     bits=struct.unpack("<Q",struct.pack("<d",float(n[key])))[0]
     code+=f"        comparison = compare_float(bits, {bits})\n"
     cond="comparison == 1"if lower else"comparison == 2"
     if exclusive:cond+=" or comparison == 0"
     code+=f"        if {cond}:\n            return 0\n"
  if "const"in n:
   code+=f"    if kind != 4 or {checkeq(n['const'])} == 0:\n        return 0\n"
  if "enum"in n:
   checks=" and ".join(checkeq(v)+" == 0"for v in n["enum"])
   code+=f"    if kind != 4:\n        return 0\n    if {checks}:\n        return 0\n"
  if "required"in n or"properties"in n or"additionalProperties"in n:
   code+="    if kind == 6:\n"
   if n.get("required"):
    assert set(n["required"])<=set(n.get("properties",{}))
    code+=f"        if required(i, w, node, {index}) == 0:\n            return 0\n"
   props=n.get("properties",{});additional=n.get("additionalProperties",any_id)
   if props or additional!=any_id:
    code+="        current = load(i, node + 24)\n        while current != 0:\n            answer = 0\n"
    for j,(key,child)in enumerate(props.items()):
     at,size=lit(key);kw="if"if j==0 else"elif"
     code+=f"            {kw} equal(i, w, load(i, current + 40), load(i, current + 48), {at}, {size}) != 0:\n                answer = shape_{child}(i, w, current)\n"
    if props:code+=f"            else:\n                answer = shape_{additional}(i, w, current)\n"
    else:code+=f"            answer = shape_{additional}(i, w, current)\n"
    code+="            if answer == 0 or get(w, 40) != 0:\n                return 0\n            current = load(i, current + 16)\n"
   elif not n.get("required"):code+="        kind = kind\n"
  if "minItems"in n or"maxItems"in n or"prefixItems"in n:
   code+="    if kind == 5:\n"
   if "minItems"in n or"maxItems"in n:
    bound=n.get("maxItems",n.get("minItems",0))+1
    code+=f"        current = load(i, node + 24)\n        count = 0\n        while current != 0 and count < {bound}:\n            current = load(i, current + 16)\n            count = count + 1\n"
    if "minItems"in n:code+=f"        if count < {n['minItems']}:\n            return 0\n"
    if "maxItems"in n:code+=f"        if count > {n['maxItems']}:\n            return 0\n"
   if n.get("prefixItems"):
    code+="        current = load(i, node + 24)\n"
    for child in n["prefixItems"]:
     code+=f"        if current != 0:\n            if shape_{child}(i, w, current) == 0 or get(w, 40) != 0:\n                return 0\n            current = load(i, current + 16)\n"
  code+="    return 1\n";emit(code)
 emit("def resolved_kind(i:readbuf, node:u64) -> u64:\n    if node == 0:\n        return 18446744073709551615\n    return load(i, node)\n")
 emit("def shape(i:readbuf, w:mutbuf, schema:u64, node:u64) -> u64:\n"+"".join(f"    if schema == {j}:\n        return shape_{j}(i, w, node)\n"for j in range(len(nodes)))+"    return 0\n")
 def leaves(index):
  n=nodes[index]
  if n["type"]=="union":return [leaf for c in n["choices"]for leaf in leaves(c)]
  return [index]
 table=bytearray(len(nodes)*40)
 def append_data(raw):
  offset=32768+len(table);table.extend(raw);return offset
 for j,n in enumerate(nodes):
  selections=leaves(j);leaf_at=append_data(bytes(selections))
  props=n.get("properties",{});pwords=bytearray();required_mask=0
  assert len(props)<=32
  for position,(name,child)in enumerate(props.items()):
   pwords.extend(struct.pack("<IIB",*lit(name),child))
   if name in n.get("required",[]):required_mask|=1<<position
  props_at=append_data(pwords)
  prefix=n.get("prefixItems",[]);prefix_at=append_data(struct.pack("<I",len(prefix))+bytes(prefix))
  order_at=0
  if "x-hepta-object-order"in n:
   names_order=n["x-hepta-object-order"];owords=bytearray(struct.pack("<I",len(names_order)))
   for name in names_order:owords.extend(struct.pack("<II",*lit(name)))
   order_at=append_data(owords)
  record=[leaf_at,len(selections),props_at,len(props),n.get("additionalProperties",any_id),n.get("items",any_id),prefix_at,order_at,required_mask,0]
  struct.pack_into("<10I",table,j*40,*record)
 table.extend(b"\0"*((-len(table))%8+8))
 assert len(table)<32768
 emit("""def table32(w:mutbuf, at:u64) -> u64:
    return load(w, at) & 4294967295

def leaf_count(w:mutbuf, schema:u64) -> u64:
    return table32(w, 32768 + schema * 40 + 4)

def leaf(w:mutbuf, schema:u64, index:u64) -> u64:
    return byte(w, table32(w, 32768 + schema * 40) + index)

def required(i:readbuf, w:mutbuf, node:u64, schema:u64) -> u64:
    record = 32768 + schema * 40
    properties = table32(w, record + 8)
    count = table32(w, record + 12)
    mask = table32(w, record + 32)
    index = 0
    while index < count:
        if ((mask >> index) & 1) != 0:
            at = properties + index * 9
            if member(i, w, node, table32(w, at), table32(w, at + 4)) == 0:
                return 0
        index = index + 1
    return 1

def child_schema(i:readbuf, w:mutbuf, schema:u64, container:u64, child:u64) -> u64:
    record = 32768 + schema * 40
    if load(i, container) == 5:
        prefix = table32(w, record + 24)
        count = table32(w, prefix)
        current = load(i, container + 24)
        index = 0
        while index < count:
            if current == child:
                return byte(w, prefix + 4 + index)
            if current != 0:
                current = load(i, current + 16)
            index = index + 1
        return table32(w, record + 20)
    if load(i, container) == 6:
        properties = table32(w, record + 8)
        count = table32(w, record + 12)
        index = 0
        while index < count:
            at = properties + index * 9
            if equal(i, w, load(i, child + 40), load(i, child + 48), table32(w, at), table32(w, at + 4)) != 0:
                return byte(w, at + 8)
            index = index + 1
    return table32(w, record + 16)

def order_count(w:mutbuf, schema:u64) -> u64:
    at = table32(w, 32768 + schema * 40 + 28)
    if at == 0:
        return 18446744073709551615
    return table32(w, at)

def ordered_member(i:readbuf, w:mutbuf, schema:u64, node:u64, index:u64) -> u64:
    at = table32(w, 32768 + schema * 40 + 28)
    at = at + 4 + index * 8
    return member(i, w, node, table32(w, at), table32(w, at + 4))
""")
 maxkeys=max(len(n.get("x-hepta-object-order",[]))for n in nodes)
 for batch in range(0,len(table),1024):
  code=f"def table_{batch//1024}(w:mutbuf) -> u64:\n"
  for at in range(batch,min(batch+1024,len(table)),8):code+=f"    put(w, {32768+at}, {int.from_bytes(table[at:at+8],'little')})\n"
  code+="    return 0\n";emit(code)
 rawpool=bytes(pool)+b"\0"*((-len(pool))%8)
 for batch in range(0,len(rawpool),512):
  code=f"def literals_{batch//512}(w:mutbuf) -> u64:\n"
  for at in range(batch,min(batch+512,len(rawpool)),8):code+=f"    put(w, {65536+at}, {int.from_bytes(rawpool[at:at+8],'little')})\n"
  code+="    return 0\n";emit(code)
 emit("def literals(w:mutbuf) -> u64:\n"+"".join(f"    table_{j}(w)\n"for j in range((len(table)+1023)//1024))+"".join(f"    literals_{j}(w)\n"for j in range((len(rawpool)+511)//512))+"    return 0\n")
 constants={k:int.from_bytes(v.encode(),"little")for k,v in dict(REQUEST="HREOQ001",RESPONSE="HREOR001",STATE="HREOW001",ARENA_STATE="HRAVDW01",NUMBER_REPLY="HRJSCR01").items()}
 constants.update(INVALID=0xffffffff,CAPACITY=0xfffffffe,PENDING=0xfffffff0,ARENA=77824,CACHE=98304,PATH=4096,SAVEDPATH=20480,PATH_CAP=256,CAND_A=8192,CAND_B=12288,KEYS=16384,TEMP=18432,SCHEMAS=len(nodes),ROOT_SCHEMA=root_id,MAX_KEYS=maxkeys)
 for key,name in (("operation","OPERATION"),("inspect_elf_notes","ELF_OPERATION"),("parameters","PARAMETERS"),("path","PARAM_PATH"),("max_file_bytes","PARAM_BYTES"),("max_entries","PARAM_ENTRIES")):
  constants[name+"_AT"],constants[name+"_SIZE"]=lit(key)
 assert len(nodes)<=256 and maxkeys<=128
 pseudo=captured[names[1]].decode()+"\n\n"+"\n\n".join(generated)
 (B/"generated.pseudo").write_text(pseudo)
 metadata=dict(normalized=nodes,root=root_id,literals={k:list(v)for k,v in literals.items()},oneof_disjoint_proofs=disjoint,ignored_scalar_annotations=["pattern","minLength"],maximum_annotation_members=maxkeys)
 (B/"schema-table.json").write_text(json.dumps(metadata,sort_keys=True,indent=2)+"\n")
 spec=importlib.util.spec_from_file_location("_rea_response_order_support",ROOT/names[4]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);codec=json.loads(captured[names[6]]);assert sha(captured[names[5]])==codec["composed_source_sha256"]
 original_check=support.checked_program
 def diagnostic_check(api,document):
  stats=[dict(function=f["name"],blocks=len(f["blocks"]),operations=sum(len(b["ops"])for b in f["blocks"]))for f in document["functions"]]
  (B/"author-function-statistics.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
  return original_check(api,document)
 support.checked_program=diagnostic_check
 raw,aliases,proof=support.compile_new(api,captured[names[5]],{"load":"f13","put":"f22"},pseudo,constants,"runtime_rea_response_order_elf_retained")
 proof.update(schema="hepta.runtime.rea-response-order-elf.v1",constants=constants,aliases=aliases,inputs={n:dict(bytes=len(v),sha256=sha(v))for n,v in captured.items()},normalized_schema=metadata,generated_pseudo=dict(bytes=len(pseudo.encode()),sha256=sha(pseudo.encode())),domain="original ELF NativeTool RecordOrder on immutable owned Value; path supplied by actual immutable visitor",numeric_cache_scope="one immutable owned Value between init and destruction",query_preserves_f64_cache=True,native_executed=False,public_qualified=False,whole_runtime_qualified=False)
 for n,v in captured.items():assert read(n)==v,n
 out=ROOT/"native/rea_response_order_elf_retained.hepta";meta=out.with_suffix(".composition.json");assert not out.exists()and not meta.exists()
 out.write_bytes(raw);meta.write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 for n,v in captured.items():assert read(n)==v,n
 print(json.dumps(dict(bytes=len(raw),sha256=sha(raw),functions=proof["functions"],blocks=proof["blocks"],operations=proof["operations"],schemas=len(nodes),oneof_proofs=len(disjoint))),flush=True)
if __name__=="__main__":main()
