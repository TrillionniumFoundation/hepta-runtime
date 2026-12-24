from pathlib import Path
import hashlib,sys
TREE,FLOAT,OUT=map(Path,sys.argv[1:4])
assert hashlib.sha256(FLOAT.read_bytes()).hexdigest()=='556a81bc787b1a48dfbca35e47fe400da156d906919039a04565dfd0d2aae344'
t=TREE.read_text();f=FLOAT.read_text()
assert t.startswith('hia-asm.v1 hepta.hia.program.v9 json_tree_integral_float_size\n')
assert f.startswith('hia-asm.v1 hepta.hia.program.v8 binary64_json_finite_length\nexports(decimal_sig,decimal_exp,decimal_last,decimal_has_last,json_finite_length)\n')
start=t.index('fn json_f64_integral_size(');end=t.index('fn json_tree_size(',start)
t=t[:start]+f[f.index('fn mul128('):]+t[end:]
t=t.replace('hia-asm.v1 hepta.hia.program.v9 json_tree_integral_float_size\n','hia-asm.v1 hepta.hia.program.v9 json_tree_full_finite_size\n')
old=int.from_bytes(b'HJSZ0004','little');new=int.from_bytes(b'HJSZ0005','little')
assert t.count(str(old))==1;t=t.replace(str(old),str(new))
assert t.count('"function":"json_f64_integral_size"')==1;t=t.replace('"function":"json_f64_integral_size"','"function":"json_finite_length"')
OUT.write_text(t)
