from pathlib import Path
import hashlib,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
p=assemble_program(SOURCE.read_bytes());assert p.sha256=='a87f6e2cecce7af503a353c2467e81fcb9935fbe3dd655c605154bbeb0576d0e'
im=emit_program_aarch64_direct(p,foreign_buffer_exports=(('json_finite_format',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()=='9cb268673d0240b15e16e8a8e76dfec365b19b783adb9a5ca5ed12671c376858'
OUT.write_bytes(im.object_bytes)
