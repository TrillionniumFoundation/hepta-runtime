# Metadata preparation only: no SDK import, Core parser, VM, native, oracle or model.
import ast,hashlib,json,os,time
from pathlib import Path
ROOT=Path("/dev/shm/bd719729_wsp/native_norm90/package_r4")
started=time.monotonic_ns()
def need(v,c):
    if not v:raise ValueError(c)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def create(path,raw):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
    finally:os.close(fd)
    return {"path":str(path.relative_to(ROOT)),"bytes":len(raw),"sha256":sha(raw)}
phase=(ROOT/"history/r3_source_norm90_phase.py").read_bytes()
session=(ROOT/"review_sources/official_329f_qualification_session.py").read_bytes()
need(sha(phase)=="739fd2c51d895d337ca92d927b59de744b960be495de71cd4c59cd0ecb3518b0","PHASE")
need(sha(session)=="8662766865f7efbd97801bdf7037c3c253d7db4d0c80e640322737822bd159ce","SESSION")
names={"decode_hex","fixtures","workload"}
module=ast.parse(phase)
chosen=[n for n in module.body if isinstance(n,ast.FunctionDef) and n.name in names]
need(len(chosen)==3,"THREE_ORIGINAL_METADATA_FUNCTIONS")
constants={}
for n in module.body:
    if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in {"FIXTURE_REL","FIXTURE_SHA","FIXTURE_BYTES","SUBJECTS"}:
        constants[n.targets[0].id]=ast.literal_eval(n.value)
snodes=[n for n in ast.parse(session).body if isinstance(n,ast.FunctionDef) and n.name=="json_bytes"]
need(len(snodes)==1,"ORIGINAL_CANONICAL_JSON_ONLY")
ns={"json":json,"need":need,"sha":sha,**constants}
exec(compile(ast.Module(body=chosen+snodes,type_ignores=[]),"<frozen-metadata-functions>","exec"),ns)
class B:
    source_root=ROOT
    counts={"fixture_records_loaded":0,"fixture_input_bytes_decoded":0,"fixture_initial_output_bytes_decoded":0,"fixture_expected_output_bytes_decoded":0}
    def due(self):pass
    def bytes(self,p):
        need(p==ROOT/constants["FIXTURE_REL"],"ONLY_PUBLIC_FIXED_JSON")
        return p.read_bytes()
b=B();groups=ns["fixtures"](b);records=[]
for spec in constants["SUBJECTS"]:
    raw=ns["json_bytes"](ns["workload"](spec,groups[spec["label"]]))
    need(raw.isascii() and 0<len(raw)<=262144,"BOUNDED_ASCII_WORKLOAD")
    records.append(create(ROOT/(spec["label"]+".WORKLOAD.canonical.json"),raw))
receipt={"schema":"hepta.future-exact-norm.path-transport-preparation.v1","status":"completed_metadata_only","phase_source_sha256":sha(phase),"session_source_sha256":sha(session),"fixture_file_sha256":constants["FIXTURE_SHA"],"original_metadata_functions":["decode_hex","fixtures","workload","json_bytes"],"original_metadata_function_bodies_AST_copied":True,"SDK_imports":0,"subject_Core_parse_verify":0,"VM":0,"native":0,"norm_reference_recomputations":0,"models":0,"scientific_samples":0,"workload_serializations":2,"fixture_read_counts":b.counts,"files":records,"wall_seconds_prefix":(time.monotonic_ns()-started)/1e9}
create(ROOT/"preparation_receipts/R4_CANONICAL_TRANSPORT_PREPARATION.json",(json.dumps(receipt,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps(receipt,sort_keys=True))

