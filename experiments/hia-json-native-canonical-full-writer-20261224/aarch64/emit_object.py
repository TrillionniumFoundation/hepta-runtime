from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='1dbbfeed329b9b9606029fe1695ff44a61278dec95a29d9a05a175f074a163ff'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('canon_f0',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()=='cdfcbb58556ce1da0dbfc3ab11cc7b231691d3b079da49a6c60e8acd816c6a47'
OUT.write_bytes(im.object_bytes)
