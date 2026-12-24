from pathlib import Path
import sys,hashlib
core,source,out=map(Path,sys.argv[1:4]);sys.path.insert(0,str(core.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(source.read_bytes());assert p.sha256=='c0cbdc0639f8dfdcda2015a4273b11e636b7b05f6b97de547553c8bd69bc6b29'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_canonical_staged',1<<20),))
assert hashlib.sha256(im.object_bytes).hexdigest()=='0a7ecdd29c7d6bb900e2bd3133805946786afd2065f824756aaefed25e9171f5'
out.write_bytes(im.object_bytes)
