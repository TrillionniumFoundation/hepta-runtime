import ast,hashlib,importlib.util,json,pathlib
root=pathlib.Path("/home/qq/hia-source-map-cf09-admission-v4")
names=["admission.pseudo","admission_vectors.py","qualify_admission.py","reference/admission-v3.pseudo","reference/admission_vectors_v3.py","reference/qualify_admission_v3.py","author_admission.py","build_admission.py","build_admission_oracle.py","verify_admission_oracle.py","application_probe.py","oracle-admission-parent.rs.append","oracle-admission-parser.rs.append","evidence/official09-inputs.json"]
originals={"reference/admission-v3.pseudo":"4d0c425f667c57b62493fd5386c3bbad7ca285e7","reference/admission_vectors_v3.py":"1ced4c45f35ae2260cdbb4799de6be98371b2ebd","reference/qualify_admission_v3.py":"440759269dfe702958d02fc197c9e3b836267bc9","author_admission.py":"33f87075766d3e786b04fdeb4d7c28e5b1ed90f4","build_admission.py":"ea4b877cb190571ed9869e3985b75f8485166e38","build_admission_oracle.py":"837620ca69b223433ca5e6d9331340c43feec616","verify_admission_oracle.py":"9c0790fa320dfad614adf1bfdf589169bc5ff8ed","application_probe.py":"9ca6451542da38d5097bca5c3233b67ae12d6143","oracle-admission-parent.rs.append":"7eaf2f0489ced75863105ccb6a989f11cae3d887","oracle-admission-parser.rs.append":"953af8d48df562e92f904d07a6d24a8fd2ce2ed0","evidence/official09-inputs.json":"9e61ec93efef0c0a000bc3110658f6f649cf0cc7"}
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
for name in names:
 b=(root/name).read_bytes()
 if name in originals:assert blob(b)==originals[name],name
 if name.endswith(".py") or name.endswith(".pseudo"):ast.parse(b,filename=name)
def module(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
old=module("old_vectors",root/"reference/admission_vectors_v3.py").fixtures()
new=module("new_vectors",root/"admission_vectors.py").fixtures()
assert len(old)==269 and len(new)==276 and new[:len(old)]==old
a=ast.parse((root/"reference/admission-v3.pseudo").read_bytes());b=ast.parse((root/"admission.pseudo").read_bytes())
oldnodes={x.name:ast.dump(x,include_attributes=False) for x in a.body};newnodes={x.name:ast.dump(x,include_attributes=False) for x in b.body}
assert oldnodes.keys()==newnodes.keys()
changed=[n for n in oldnodes if oldnodes[n]!=newnodes[n]]
assert sorted(changed)==["parse_sequence","typed_array"]
oldq=(root/"reference/qualify_admission_v3.py").read_bytes()
newq=(root/"qualify_admission.py").read_bytes()
assert newq.replace(b"generated-v4/",b"generated-v3/").replace(b"native-v4/",b"native-v3/")==oldq
pin=lambda x:dict(bytes=len(x),sha256=hashlib.sha256(x).hexdigest())
review={"schema":"hepta.runtime.source-map-admission.v4.source-review.v1","changed_functions":changed,
"old_corpus":len(old),"new_corpus":len(new),"all_old_fixture_dicts_preserved":True,
"qualification_changes_only":["generated-v3 to generated-v4","native-v3 to native-v4"],
"old_admission_package_tree":"d1571d04f77f9221496c5b44be3fc2d0f4292e93",
"files":{n:pin((root/n).read_bytes()) for n in names},
"semantic_validation_pending":True,"production_activated":False,"old_stack_removal_qualified":False}
p=root/"SOURCE_REVIEW.json";assert not p.exists();p.write_text(json.dumps(review,sort_keys=True,indent=2)+"\n")
print(json.dumps({k:v for k,v in review.items() if k!="files"},sort_keys=True))
