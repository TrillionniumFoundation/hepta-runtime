from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='7a245864d177953be08197f033ebe87fcb23c248c28a4d34679c8af2a167c5c0'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_raw_stream_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()=='2e31741ad977d92177c98fbc1bd178c302d08511f04aebb6b449d7dc02bc4291'
OUT.write_bytes(im.object_bytes)
