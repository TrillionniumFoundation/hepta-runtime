from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='825dc89bff151b02f6e8c6d4f61dec244e694e14f1a95867531d293d1c266404'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_tree_size',1<<20),))
assert hashlib.sha256(im.object_bytes).hexdigest()=='97cc87bfd919d71d44fe4b9ddc276680e3d9e1405d9fd4da7110920b7f024468'
OUT.write_bytes(im.object_bytes)
