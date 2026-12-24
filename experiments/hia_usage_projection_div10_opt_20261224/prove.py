from pathlib import Path
import subprocess,json,hashlib,sys
D=Path(__file__).resolve().parent
src=(D/'usage_projection.hepta').read_bytes()
sha=lambda x:hashlib.sha256(x).hexdigest()
solver=sys.argv[1]
base='''(set-logic QF_LIA)
(declare-const n Int)
(assert (and (<= 0 n) (<= n 18446744073709551615)))
(define-fun q0 () Int (+ (div n 2) (div n 4)))
(define-fun q1 () Int (+ q0 (div q0 16)))
(define-fun q2 () Int (+ q1 (div q1 256)))
(define-fun q3 () Int (+ q2 (div q2 65536)))
(define-fun q4 () Int (+ q3 (div q3 4294967296)))
(define-fun q5 () Int (div q4 8))
(define-fun rem () Int (- n (* q5 10)))
(define-fun q6 () Int (+ q5 (ite (>= rem 10) 1 0)))
'''
checks={
 'no_wrap_intermediate_and_remainder':('(not (and (<= 0 q0) (<= q0 n) (<= q0 q1) (<= q1 n) (<= q1 q2) (<= q2 n) (<= q2 q3) (<= q3 n) (<= q3 q4) (<= q4 n) (<= 0 rem) (< rem 20)))','unsat'),
 'final_exact_division':('(not (= q6 (div n 10)))','unsat'),
 'decimal_remainder':('(not (and (<= 0 (- n (* q6 10))) (< (- n (* q6 10)) 10) (<= 0 q6) (<= q6 n)))','unsat'),
 'mutant_missing_correction':('(not (= q5 (div n 10)))','sat'),
 'mutant_missing_wide_refine':('(not (= (+ (div q3 8) (ite (>= (- n (* (div q3 8) 10)) 10) 1 0)) (div n 10)))','sat')
}
out={}
for k,(bad,status) in checks.items():
 query=base+'(assert '+bad+')\n(check-sat)\n'+('(get-model)\n' if status=='sat' else '')
 p=subprocess.run([solver,'-in','-T:20'],input=query,text=True,capture_output=True,timeout=25,check=True)
 assert p.stdout.splitlines()[0]==status,(k,p.stdout)
 out[k]={'status':status,'query_sha256':sha(query.encode()),'stdout_sha256':sha(p.stdout.encode())}
(D/'proof-summary.json').write_text(json.dumps({'scope':'source-bound full uint64 exact reciprocal shift/add division and no overflow; not whole machine proof','source_sha256':sha(src),'baseline_source_sha256':'74fcd3f9eeb80194e6717de1c44187346e3165a6bf157e55a93147b2f5ac2911','solver':subprocess.check_output([solver,'-version'],text=True).strip(),'solver_sha256':sha(Path(solver).read_bytes()),'obligations':out},sort_keys=True,indent=2)+'\n')
print({k:v['status'] for k,v in out.items()})
