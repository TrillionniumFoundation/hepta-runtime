from pathlib import Path
import sys,hashlib
BASE,SUFFIX,OUT=map(Path,sys.argv[1:4]);s=BASE.read_text();assert hashlib.sha256(BASE.read_bytes()).hexdigest()=='556a81bc787b1a48dfbca35e47fe400da156d906919039a04565dfd0d2aae344'
s=s.replace('hia-asm.v1 hepta.hia.program.v8 binary64_json_finite_length\nexports(decimal_sig,decimal_exp,decimal_last,decimal_has_last,json_finite_length)\n','hia-asm.v1 hepta.hia.program.v9 binary64_json_finite_format\n',1)
OUT.write_text(s+SUFFIX.read_text())
