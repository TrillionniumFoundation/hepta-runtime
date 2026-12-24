from pathlib import Path
from hashlib import sha256
import subprocess,json,sys
D=Path(__file__).resolve().parent;src=D/'usage_projection.hepta'
assert sha256(src.read_bytes()).hexdigest()=='74fcd3f9eeb80194e6717de1c44187346e3165a6bf157e55a93147b2f5ac2911'
solver=sys.argv[1]
step='''(set-logic QF_LIA)
(declare-const q Int)
(declare-const rem Int)
(declare-const bit Int)
(assert (and (<= 0 q) (<= 0 rem) (< rem 10) (<= 0 bit) (<= bit 1)))
(define-fun prefix () Int (+ (* 10 q) rem))
(define-fun z () Int (+ (* 2 rem) bit))
(define-fun d () Int (ite (>= z 10) 1 0))
(define-fun qn () Int (+ (* 2 q) d))
(define-fun rn () Int (- z (* 10 d)))
'''
bv='''(set-logic QF_BV)
(declare-const a (_ BitVec 64))
(declare-const b (_ BitVec 64))
(define-fun sum () (_ BitVec 64) (bvadd a b))
(define-fun wide () (_ BitVec 65) (bvadd ((_ zero_extend 1) a) ((_ zero_extend 1) b)))
'''
extent='''(set-logic QF_LIA)
(declare-const n Int)
(declare-const total Int)
(declare-const quotes Int)
(assert (and (<= 0 n) (<= n 1024) (<= 0 total) (<= total 100000) (<= 0 quotes) (<= quotes 80)))
(define-fun wire () Int (+ total quotes (* 2 n) 79))
'''
checks=[
 ('division_step_invariant',step,'(not (= (+ (* 2 prefix) bit) (+ (* 10 qn) rn)))','unsat'),
 ('division_remainder_bound',step,'(not (and (<= 0 rn) (< rn 10) (<= 0 z) (<= z 19)))','unsat'),
 ('decimal_digit_remainder',step,'(not (and (<= 48 (+ rn 48)) (<= (+ rn 48) 57)))','unsat'),
 ('uint64_sum_overflow_detection',bv,'(not (= (bvult sum a) (= ((_ extract 64 64) wide) #b1)))','unsat'),
 ('uint64_decrement_no_wrap',bv,'(and (bvule b a) (not (bvule (bvsub a b) a)))','unsat'),
 ('admitted_wire_bounds',extent,'(and (<= wire 65536) (not (and (<= total 65536) (< total 131072))))','unsat'),
 ('mutant_wrong_divisor_comparison',step,'(not (= (+ (* 2 prefix) bit) (+ (* 10 (+ (* 2 q) (ite (> z 10) 1 0))) rn)))','sat'),
 ('symmetric_sum_check',bv,'(not (= (bvult sum b) (bvult sum a)))','unsat'), # equivalent symmetry control, not a mutant claim
 ('mutant_missing_wire_quotes',extent,'(and (<= (+ total 79) 65536) (> wire 65536))','sat'),
]
results={}
for name,pre,neg,expect in checks:
 query=pre+'\n(assert '+neg+')\n(check-sat)\n'+('(get-model)\n' if expect=='sat' else '')
 r=subprocess.run([solver,'-in','-T:10'],input=query,text=True,capture_output=True,timeout=12,check=True)
 status=r.stdout.splitlines()[0];assert status==expect,(name,r.stdout)
 results[name]={'result':status,'query_sha256':sha256(query.encode()).hexdigest(),'output_sha256':sha256(r.stdout.encode()).hexdigest()}
(D/'proof-summary.json').write_text(json.dumps({'scope':'source arithmetic step invariants and range lemmas, not whole-machine proof or owner safety','source_sha256':sha256(src.read_bytes()).hexdigest(),'solver':subprocess.check_output([solver,'-version'],text=True).strip(),'solver_sha256':sha256(Path(solver).read_bytes()).hexdigest(),'results':results},indent=2,sort_keys=True)+'\n')
print({k:v['result'] for k,v in results.items()})
