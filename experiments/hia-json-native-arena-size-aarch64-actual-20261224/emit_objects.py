from pathlib import Path
import hashlib,json,sys
root,source,out=map(Path,sys.argv[1:4]);sys.path.insert(0,str(root.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
report={}
for name,path,export in [('decoder',root/'examples/hia_bootstrap/json_decode.hepta','f0'),('size',source,'json_arena_size')]:
 p=assemble_program(path.read_bytes());im=emit_program_aarch64_direct(p,foreign_buffer_exports=((export,1<<20),));blob=im.object_bytes;(out/(name+'.o')).write_bytes(blob);report[name]={'source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'core_sha256':p.sha256,'object_sha256':hashlib.sha256(blob).hexdigest(),'bytes':len(blob)}
print(json.dumps(report,sort_keys=True))
