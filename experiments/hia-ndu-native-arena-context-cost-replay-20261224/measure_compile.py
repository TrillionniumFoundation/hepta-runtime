from pathlib import Path
import hashlib,json,resource,sys,time
CORE,VARIANTS,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def cpu():
 r=resource.getrusage(resource.RUSAGE_SELF);c=resource.getrusage(resource.RUSAGE_CHILDREN)
 return int((r.ru_utime+r.ru_stime+c.ru_utime+c.ru_stime)*1e9)
report={}
for label,stem,expected in [('wide','json_arena_size_ascii','90ec3fd4b2615580eb0c4c078fa1647dfecc36ae7072cbbab7b106d29a1ebf9f'),('entry','json_arena_size_ascii_entry','8d3405aadfd28f341de3cecd1055fed60443907ee69be9bfa09a9036e745ac02')]:
 s=VARIANTS/(stem+'.hepta');rows=[]
 for k in range(5):
  start=cpu();wall=time.monotonic_ns();p=assemble_program(s.read_bytes());im=emit_program_machine(p,foreign_buffer_exports=(('json_arena_size',1<<20),));o=OUT.parent/(label+str(k)+'.o');o.write_bytes(im.object_bytes);so=o.with_suffix('.so');compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
  elapsed=cpu()-start;wall_elapsed=time.monotonic_ns()-wall
  assert sha(o)==expected
  rows.append({'cpu_ns':elapsed,'wall_ns':wall_elapsed,'object_sha256':sha(o),'linked_sha256':sha(so),'object_bytes':o.stat().st_size,'linked_bytes':so.stat().st_size})
 report[label]={'source_sha256':sha(s),'rows':rows}
OUT.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
