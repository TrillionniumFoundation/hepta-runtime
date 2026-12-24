"""Independent source-bound arithmetic/canonicality lemmas."""
from pathlib import Path
import subprocess,hashlib,json,sys
D=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha((D/'operation_result_json.hepta').read_bytes())=='853e8c8d4d608a36a7fc24aa37e2322e4163ef583c6751f87ba3d6b53cc83aff'
solver=sys.argv[1]
base='''(set-logic QF_LIA)
(declare-const x Int)
(assert (and (<= 0 x) (<= x 1048576)))
(define-fun q () Int (div (* x 3435973837) 34359738368))
'''
group='''(set-logic QF_LIA)
(declare-const n Int)
(assert (and (<= 0 n) (<= n 16384)))
(define-fun g () Int (div (* (+ n 2) 43691) 131072))
(define-fun pad () Int (- (* g 3) n))
(define-fun size () Int (* g 4))
'''
extent='''(set-logic QF_LIA)
(declare-const data Int)
(declare-const eo Int)
(declare-const kind Int)
(declare-const o Int)
(declare-const e Int)
(declare-const t Int)
(assert (and (<= 0 data) (<= data 21848) (<= 4 eo) (<= eo 5) (<= 12 kind) (<= kind 13) (<= 1 o) (<= o 7) (<= 1 e) (<= e 7) (<= 1 t) (<= t 7)))
(define-fun extent () Int (+ 426 data eo kind o e t))
'''
checks=[
 ('decimal_division',base,'(not (= q (div x 10)))','unsat'),
 ('decimal_remainder',base,'(not (and (<= 0 (- x (* q 10))) (< (- x (* q 10)) 10)))','unsat'),
 ('decimal_product_range',base,'(>= (* x 3435973837) 9223372036854775808)','unsat'),
 ('finite_group_padding',group,'(not (and (<= 0 pad) (<= pad 2) (<= 0 size) (<= size 21848) (<= 16 (+ 16 size)) (<= (+ 16 size) 21864)))','unsat'),
 ('padding_only_last',group,'(and (> size 0) (not (and (<= 1 (- size pad)) (<= (- size pad) size))))','unsat'),
 ('output_range',extent,'(not (and (<= 445 extent) (< extent 32768)))','unsat'),
 ('wrong_reciprocal',base,'(not (= (div (* x 3435900000) 34359738368) (div x 10)))','sat'),
 ('wrong_group_roundup',group,'(not (= (div (* (+ n 1) 43691) 131072) g))','sat'),
]
results={}
for name,pre,neg,expect in checks:
 query=pre+'\n(assert '+neg+')\n(check-sat)\n'+('(get-model)\n' if expect=='sat' else '')
 r=subprocess.run([solver,'-in','-T:10'],input=query,text=True,capture_output=True,timeout=12,check=True)
 first=r.stdout.splitlines()[0]
 assert first==expect,(name,r.stdout)
 results[name]={'status':first,'query_sha256':sha(query.encode()),'output_sha256':sha(r.stdout.encode())}
(D/'proof-summary.json').write_text(json.dumps({'scope':'arithmetic and extent only, not whole machine proof','source_sha256':sha((D/'operation_result_json.hepta').read_bytes()),'solver':subprocess.check_output([solver,'-version'],text=True).strip(),'solver_sha256':sha(Path(solver).read_bytes()),'results':results},sort_keys=True,indent=2)+'\n')
print(results)
