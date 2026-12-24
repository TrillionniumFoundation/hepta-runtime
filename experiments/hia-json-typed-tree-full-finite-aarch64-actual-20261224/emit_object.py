from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='17da2e9da7020438c25ec7de34761171aea14655e68acf09b7e1ca6250975b39'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_tree_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()=='7fd52b7c47e25260846ab0c9e88a2c7238029f0828de50cca2b24c729adbe4a6'
OUT.write_bytes(im.object_bytes)
