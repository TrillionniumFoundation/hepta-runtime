"""Frozen QA inputs for original general verify_record; expected output comes only from Rust."""
from pathlib import Path
import argparse,copy,hashlib,json,math,struct
def base_record():
    return {"subject":{"name":"demo","digest":{"sha256":"a"*64},"local_path":"/tmp/first","format":"elf","architecture":"x86_64"},"provider":{"id":"test","name":"test","version":None},"analysis_profile":None,"predicate_type":"rea.analysis","operation":"inspect_test","parameters":{"k":1},"raw_result":None,"normalized_result":{"items":[],"value":True},"confidence":"observed","authority":"shipped-artifact","environment":None,"limitations":[],"relationship_coverage":None,"locations":[],"evidence_links":[],"evidence_id":"ev_810ade79c277c37e86e4fdf3dbc917ff699f83a7b162d13373967232dbf1a6fc"}
def make_cases(spec):
    rows=[];base=base_record()
    def add(label,record,sign=True,profile_sign=False,expect=None,projection_record=None):
        row={"ordinal":len(rows),"label":label,"record":copy.deepcopy(record),"sign_semantic":sign,"sign_profile":profile_sign}
        if expect is not None:row["expect"]=expect
        if projection_record is not None:row["projection_record"]=copy.deepcopy(projection_record)
        rows.append(row)
    def changed(path,value,seed=None):
        x=copy.deepcopy(base if seed is None else seed);p=x
        for k in path[:-1]:p=p[k]
        p[path[-1]]=copy.deepcopy(value);return x
    add("original-node-reference",base,False,expect="ok")
    r=changed(["subject","name"],"renamed");r["subject"]["local_path"]="/different/place";r["caller_input_path"]="/original/request";add("original-display-paths",r,False,expect="ok")
    r=changed(["parameters"],{"𐀀":1,"\ue000":2});r["evidence_id"]="ev_42e38ac024ee19a3bd0a88c683bf31a6b2347f59b753458ed9e937c49a5e4abc";add("original-node-utf16",r,False,expect="ok")
    add("original-normalized-tamper",changed(["normalized_result","value"],False),False,expect="error")
    add("original-legacy-coverage-hash",changed(["evidence_id"],"ev_3bcefced5a4b4678a49ff1deffd317ae68660c5be7a6e567c09e321536f55d11"),False,expect="error")
    add("original-fraction-tamper",changed(["parameters"],{"fraction":0.25}),False,expect="error")
    add("original-unsafe-tamper",changed(["parameters"],{"unsafe_integer":9007199254740993}),False,expect="error")
    for n,v in enumerate([None,False,True,0,-0.0,"",[],[base]]):add("root-type-"+str(n),v,False,expect="error")
    for key in spec["keys"][:16]:
        r=copy.deepcopy(base);del r[key];add("root-missing-"+key,r,False,expect="error")
    invalid_types=[None,False,0,"",[],{},["x"],{"x":1}]
    for key in spec["keys"][:16]+["caller_input_path"]:
        for n,value in enumerate(invalid_types):
            add("root-value-"+key+"-"+str(n),changed([key],value),sign=key!="evidence_id")
    for key in ["injected","", "\0", "\ue000", "𐀀", '"\\\n\t', "🧭"*35000]:
        r=copy.deepcopy(base);r[key]=True;add("root-extra-"+str(len(rows)),r,False,expect="error")
    r=copy.deepcopy(base);r["𐀀"]=1;r["\ue000"]=2;add("extra-utf8-first",r,False,expect="error")
    for n,v in enumerate(["ev_","ev_"+"0"*63,"ev_"+"a"*65,"ev_"+"A"*64,"EV_"+"a"*64,"xx_"+"0"*64,"sha_"+"a"*64,"ev_"+"g"*64,"ev_"+"0"*63+"\0","ev_"+"0"*64]):
        add("identity-shape-"+str(n),changed(["evidence_id"],v),False,expect="error")
    object_seeds={
      "subject":base["subject"],"provider":base["provider"],
      "analysis_profile":{"provider":{"id":"test","name":"test","version":"1"},"parameters":{},"digest":"0"*64},
      "environment":{"id":"a","platform":"b","architecture":"c","isolation":"none"},
      "relationship_coverage":{"status":"partial","limitations":["known"],"limited_directions":["callers","callees"],"diagnostics":["d"]}}
    for name,value in object_seeds.items():
        seed=changed([name],value)
        if name=="analysis_profile":seed["provider"]["version"]="1"
        required={"subject":["name","local_path","digest","format","architecture"],"provider":["id","name","version"],"analysis_profile":["provider","parameters","digest"],"environment":["id","platform","architecture","isolation"],"relationship_coverage":["status","limitations"]}[name]
        for key in required:
            r=copy.deepcopy(seed);del r[name][key];add(name+"-missing-"+key,r,expect="error")
        for key in ["", "\ue000","𐀀","unexpected"]:
            r=copy.deepcopy(seed);r[name][key]=1;add(name+"-extra-"+str(len(rows)),r,expect="error")
        for key in value:
            for n,v in enumerate(invalid_types):
                add(name+"-field-"+key+"-"+str(n),changed([name,key],v,seed))
    formats=spec["groups"]["1"];arches=spec["groups"]["2"]+[None,"","unknown",0]
    for fmt in formats:
        for n,arch in enumerate(arches):
            r=changed(["subject","format"],fmt);r["subject"]["architecture"]=arch
            add("format-"+fmt+"-architecture-"+str(n),r)
    for n,v in enumerate([None,False,0,"",[],{},{"sha256":"a"*64,"extra":1},{"sha256":""},{"sha256":"A"*64},{"sha256":"a"*63},{"sha256":"a"*65},{"sha256":None},{"sha256":3}]):add("subject-digest-"+str(n),changed(["subject","digest"],v))
    for n,v in enumerate(["","x\0y","路径/🧭",None,0,[],{}]):add("subject-path-"+str(n),changed(["subject","local_path"],v))
    for n,version in enumerate([None,"","1",0,False,{},[]]):
        owner={"id":"test","name":"test","version":version}
        r=changed(["provider"],owner);add("ordinary-provider-version-"+str(n),r)
        r["analysis_profile"]={"provider":owner,"parameters":{},"digest":"0"*64}
        add("profile-version-"+str(n),r,profile_sign=True)
    good=copy.deepcopy(base);good["provider"]["version"]="1";good["analysis_profile"]={"provider":copy.deepcopy(good["provider"]),"parameters":{"𐀀":1,"\ue000":2,"n":-0.0},"digest":"0"*64}
    add("committed-profile-valid",good,profile_sign=True,expect="ok")
    for path in [["provider","id"],["provider","name"],["provider","version"]]:
        r=changed(["analysis_profile"]+path,"different",good);add("profile-owner-mismatch-"+path[-1],r,profile_sign=True,expect="error")
    for n,v in enumerate([None,"","x","a"*64,"A"*64,"a"*63,"a"*65,0,False,[],{}]):
        add("profile-checksum-"+str(n),changed(["analysis_profile","digest"],v,good))
    for n,params in enumerate([{},{"a":1},{"n":0.25},{"𐀀":["\u2028",9007199254740993],"\ue000":-1e21},{"long":"x"*65540},{"$serde_json::private::RawValue":"{\"n\":1}"}]):
        r=changed(["analysis_profile","parameters"],params,good);add("profile-parameters-"+str(n),r,profile_sign=True)
    for k in ["environment","relationship_coverage"]:
        r=copy.deepcopy(good);r[k]=copy.deepcopy(object_seeds[k]);r[k]["𐀀"]=1;r[k]["\ue000"]=2
        add("after-profile-extra-utf8-"+k,r,profile_sign=True,expect="error")
    for n,v in enumerate(spec["groups"]["3"]+["","unknown",0,None,[]]):add("confidence-"+str(n),changed(["confidence"],v))
    for n,v in enumerate(spec["groups"]["4"]+["","unknown",0,None,[]]):add("authority-"+str(n),changed(["authority"],v))
    for n,v in enumerate([[],[""],["a",""],[None],[1],["ok",None],{},False,None]):add("limitations-"+str(n),changed(["limitations"],v))
    location_seeds=[{"kind":"address","address":"0x1"},{"kind":"address-range","start":"a","end":"z"},{"kind":"artifact-path","path":"p"},{"kind":"file-offset","offset":0},{"kind":"file-offset-range","start":0,"end":1}]
    for idx,loc in enumerate(location_seeds):
        add("location-valid-"+str(idx),changed(["locations"],[loc]),expect="ok")
        for key in loc:
            r=copy.deepcopy(loc);del r[key];add("location-"+str(idx)+"-missing-"+key,changed(["locations"],[r]),expect="error")
            for n,v in enumerate(invalid_types):add("location-"+str(idx)+"-"+key+"-"+str(n),changed(["locations"],[dict(loc,**{key:v})]))
        for extra in ["", "\ue000", "𐀀"]:
            r=dict(loc);r[extra]=0;add("location-extra-"+str(len(rows)),changed(["locations"],[r]),expect="error")
    nums=[0,-0.0,1,1.0,-1,-0.25,0.25,3.5,9007199254740990,9007199254740991,9007199254740992,9007199254740993,18446744073709551615,-9223372036854775808,1e-7,1e21,1.7976931348623155e308,5e-324,4503599627370495.5,4503599627370496.0,False,True,None,"0",{},[]]
    for bits in [0x3fefffffffffffff,0x3ff0000000000000,0x3ff0000000000001,0x432fffffffffffff,0x4330000000000000,0x433fffffffffffff,0x4340000000000000,0x8000000000000000]:
        nums.append(struct.unpack("<d",struct.pack("<Q",bits))[0])
    for n,value in enumerate(nums):
        for variant in ["offset","start","end"]:
            loc={"kind":"file-offset","offset":value}if variant=="offset"else{"kind":"file-offset-range","start":value if variant=="start"else 0,"end":value if variant=="end"else 1}
            add("safe-number-"+str(n)+"-"+variant,changed(["locations"],[loc]))
    for n,value in enumerate([None,False,0,"",{},[None],["x"],[{}],[{"kind":"unknown"}],[{"kind":""}]]):add("locations-type-"+str(n),changed(["locations"],value))
    add("location-order-shortcircuit",changed(["locations"],[{"kind":"file-offset-range","start":-1,"end":None},{"kind":"unknown"}]),expect="error")
    add("all-location-kinds",changed(["locations"],location_seeds),expect="ok")
    for n,v in enumerate([[],["ev_"+"0"*64],[""],["ev_"+"A"*64],["ev_"+"0"*63],[None],[0],[False],["ev_"+"a"*64,None],{},None]):add("evidence-links-"+str(n),changed(["evidence_links"],v))
    covers=[None,{},{"status":"complete"},{"status":"partial","limitations":["a"]},{"status":"unknown","reason":"r"},{"status":"unknown","reason":""},{"status":"invalid"}]
    for st in ["complete","partial","unknown"]:
        c={"status":st}
        if st=="partial":c["limitations"]=["a"]
        if st=="unknown":c["reason"]="r"
        for key in ["limitations","reason","limited_directions","diagnostics"]:
            for v in [None,[],[""],["callers"],["callees"],["callers","callees"],["callees","callers"],["callers","callers"],["callers","callees","callers"],[None],{},0,""]:
                cc=dict(c);cc[key]=v;covers.append(cc)
    for n,v in enumerate(covers):add("coverage-matrix-"+str(n),changed(["relationship_coverage"],v))
    for n,v in enumerate(spec["groups"]["8"]+["","unknown",None,0,False,[],{}]):
        e=dict(object_seeds["environment"]);e["isolation"]=v;add("isolation-"+str(n),changed(["environment"],e))
    for n,v in enumerate(["","original","a\0b","🧭"*1024,None,0,False,[],{}]):add("caller-path-"+str(n),changed(["caller_input_path"],v))
    # The Value transport's already-qualified RawValue wrappers are deliberately
    # distinct from the separate public UniqueJson parser.
    rawkey="$serde_json::private::RawValue"
    add("rawvalue-root",{rawkey:json.dumps(base,ensure_ascii=False,separators=(",",":"))},False,expect="ok",projection_record=base)
    for field in ["subject","provider","parameters","normalized_result","limitations","locations","evidence_links"]:
        r=copy.deepcopy(base);r[field]={rawkey:json.dumps(base[field],ensure_ascii=False,separators=(",",":"))}
        add("rawvalue-"+field,r,False,expect="ok",projection_record=base)
    for n,params in enumerate([{"escape":"\0\b\t\n\f\r\"\\\u2028\u2029🧭"},{"number":1.7976931348623155e308},{"n":1497790137415200.2},{"big":"λ"*65540},{"array":[{"k":i}for i in range(128)]}]):
        add("semantic-content-"+str(n),changed(["parameters"],params),expect="ok")
    for key in spec["keys"][:16]:
        r=copy.deepcopy(good);del r[key];r["extra"]=1
        add("root-missing-before-extra-"+key,r,False,expect="error")
    labels=[r["label"]for r in rows];assert len(labels)==len(set(labels))
    return rows
def main():
    p=argparse.ArgumentParser();p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    a.output.mkdir(mode=0o700,exist_ok=False)
    spec=json.loads((a.runtime/"scripts/rea_evidence_verify_tables.json").read_bytes());rows=make_cases(spec)
    raw=b"".join((json.dumps(r,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()for r in rows)
    (a.output/"cases.pending.jsonl").write_bytes(raw);(a.output/"generator.py").write_bytes(Path(__file__).read_bytes());(a.output/"tables.json").write_bytes((a.runtime/"scripts/rea_evidence_verify_tables.json").read_bytes())
    result={"schema":"hepta.runtime.general-verify-case-corpus.v1","cases":len(rows),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"expected_outputs":"actual original verify_record and canonical_digest only","native_pass_claim":False}
    (a.output/"manifest.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result))
if __name__=="__main__":main()
