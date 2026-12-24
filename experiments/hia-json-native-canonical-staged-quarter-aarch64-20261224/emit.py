from pathlib import Path
import sys,hashlib
core,source,out=map(Path,sys.argv[1:4]);sys.path.insert(0,str(core.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(source.read_bytes());assert p.sha256=='611addf8ed760f93b9a8643380ed0feac2358de123cf2adaa5ff91e9f96cc005'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_canonical_staged',1<<20),))
assert hashlib.sha256(im.object_bytes).hexdigest()=='0cc9518c696153851a9d8305265e8d11fdbce27300095ae52605c6a2a71a79c6'
out.write_bytes(im.object_bytes)
