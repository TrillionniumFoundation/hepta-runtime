from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='cfc305e3bff4582a46aaca655e7120a8dec9e0c0befc01e53b033f4215e57ba3'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_raw_full_size',1<<20),))
assert hashlib.sha256(im.object_bytes).hexdigest()=='23fb5cc01d8ac590379fa1aa8a0d6999a7406efd6585e663b723cea5bb0080c6'
OUT.write_bytes(im.object_bytes)
