from pathlib import Path
import sys,hashlib
core,source,out=map(Path,sys.argv[1:4]);sys.path.insert(0,str(core.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(source.read_bytes());assert p.sha256=='f4a62bb86629b843c37af881e25f7babda28915b520d3cf4904e08e5d45528ab'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_canonical_staged',1<<20),))
assert hashlib.sha256(im.object_bytes).hexdigest()=='d79bc0cbf18e17715f98f35df612703ce2bccdb01c03526aa794618a0c04f211'
out.write_bytes(im.object_bytes)
