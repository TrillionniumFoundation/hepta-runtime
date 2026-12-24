from pathlib import Path
import sys,hashlib,json
CORE,CLASSIFIER,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
for name,path,export in [('parse',CORE/'examples/hia_bootstrap/agent_binary64.hepta','f0'),('json_number_kind',CLASSIFIER,'json_number_kind')]:
 p=assemble_program(path.read_bytes());im=emit_program_machine(p,foreign_buffer_exports=((export,1<<20),));o=OUT/(name+'.o');o.write_bytes(im.object_bytes);compile_program_machine(im,program=p,output=o.with_suffix('.so'),kind='shared',linker='ld')
 print(json.dumps({'name':name,'source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'core_sha256':p.sha256,'object_sha256':hashlib.sha256(im.object_bytes).hexdigest(),'linked_sha256':hashlib.sha256(o.with_suffix('.so').read_bytes()).hexdigest(),'object_bytes':len(im.object_bytes)}))
