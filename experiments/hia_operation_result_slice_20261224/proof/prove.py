"""Source-bound arithmetic lemmas (not whole machine-code or pointer proof)."""
from pathlib import Path
from hashlib import sha256
import subprocess,json,sys
D=Path(__file__).resolve().parent
src=D.parent/'operation_result_slice.hepta'
assert sha256(src.read_bytes()).hexdigest()=='d6e38b47d8bc296af0089f58f8cb90c7cb0025b76a1dcefade05af58c2928ee1'
solver=sys.argv[1]
tests={}
base='''
(set-logic QF_LIA)
(declare-const total Int)
(declare-const off Int)
(declare-const lim Int)
(declare-const j Int)
(assert (and (<= 0 total) (<= total 1048576) (<= 0 off) (<= off total) (<= 1 lim) (<= lim 16384)))
(define-fun end () Int (ite (> (+ off lim) total) total (+ off lim)))
(define-fun n () Int (- end off))
(define-fun blocks () Int (div (+ n 2) 3))
(define-fun extent () Int (+ 16 (* 4 (div (* (+ n 2) 43691) 131072))))
(define-fun i () Int (+ off (* 3 j)))
(define-fun at () Int (+ 16 (* 4 j)))
'''
def lemma(name,stmt,expect='unsat',pre=base):
 tests[name]=(pre+'\n(assert '+stmt+')\n(check-sat)\n'+('(get-model)\n' if expect=='sat' else ''),expect)
lemma('extent_equivalence','(not (= extent (+ 16 (* 4 blocks))))')
lemma('end_and_add_no_overflow','(not (and (<= off end) (<= end total) (<= 0 n) (<= n 16384) (< (+ off lim) 4294967296) (<= 16 extent) (<= extent 21864)))')
lemma('read_first_and_output_four','(and (<= 0 j) (< j blocks) (not (and (< i end) (<= off i) (< i total) (<= 16 at) (< (+ at 3) extent))))')
lemma('conditional_second_read','(and (<= 0 j) (< j blocks) (< (+ i 1) end) (not (< (+ i 1) total)))')
lemma('conditional_third_read','(and (<= 0 j) (< j blocks) (< (+ i 2) end) (not (< (+ i 2) total)))')
lemma('termination_after_exact_chunks','(or (< (+ off (* 3 blocks)) end) (and (> blocks 0) (>= (+ off (* 3 (- blocks 1))) end)))')
lemma('all_machine_arithmetic_in_range','(and (<= 0 j) (<= j blocks) (not (and (<= 0 i) (< (+ i 3) 4294967296) (<= 0 at) (< (+ at 4) 4294967296) (< (* (+ n 2) 43691) 4294967296))))')
lemma('mutation_missing_roundup','(not (= (div (* (+ n 1) 43691) 131072) blocks))','sat')
lemma('mutation_non_strict_trailing_read','(and (<= 0 j) (< j blocks) (<= (+ i 1) end) (>= (+ i 1) total))','sat')
bv='''(set-logic QF_BV)
(declare-const x (_ BitVec 32))
(declare-const y (_ BitVec 32))
(declare-const z (_ BitVec 32))
(assert (and (bvule x (_ bv255 32)) (bvule y (_ bv255 32)) (bvule z (_ bv255 32))))
(define-fun packed () (_ BitVec 32) (bvor (bvshl x (_ bv16 32)) (bvor (bvshl y (_ bv8 32)) z)))
(define-fun idx0 () (_ BitVec 32) (bvlshr x (_ bv2 32)))
(define-fun idx1 () (_ BitVec 32) (bvor (bvshl (bvand x (_ bv3 32)) (_ bv4 32)) (bvlshr y (_ bv4 32))))
(define-fun idx2 () (_ BitVec 32) (bvor (bvshl (bvand y (_ bv15 32)) (_ bv2 32)) (bvlshr z (_ bv6 32))))
(define-fun idx3 () (_ BitVec 32) (bvand z (_ bv63 32)))
'''
for i,shift in enumerate((18,12,6,0)):
 lemma('packed_index_'+str(i),f'(not (= idx{i} (bvand (bvlshr packed (_ bv{shift} 32)) (_ bv63 32))))',pre=bv)
lemma('mutation_wrong_second_mask','(not (= (bvor (bvshl (bvand x (_ bv7 32)) (_ bv4 32)) (bvlshr y (_ bv4 32))) (bvand (bvlshr packed (_ bv12 32)) (_ bv63 32))))','sat',bv)
alphabet=b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
table='0'
for i,ch in reversed(list(enumerate(alphabet))):table=f'(ite (= a {i}) {ch} {table})'
al='''(set-logic QF_LIA)
(declare-const a Int)
(assert (and (<= 0 a) (< a 64)))
(define-fun native () Int (ite (< a 26) (+ a 65) (ite (< a 52) (+ a 71) (ite (< a 62) (- a 4) (ite (= a 62) 43 47)))))
'''
lemma('alphabet_exact','(not (= native '+table+'))',pre=al)
results={}
for name,(query,expected) in tests.items():
 p=subprocess.run([solver,'-in','-T:10'],input=query,text=True,capture_output=True,timeout=15,check=True)
 first=p.stdout.splitlines()[0]
 assert first==expected,(name,expected,p.stdout,p.stderr)
 results[name]={'result':first,'query_sha256':sha256(query.encode()).hexdigest(),'stdout_sha256':sha256(p.stdout.encode()).hexdigest()}
 (D/(name+'.smt2')).write_text(query)
 (D/(name+'.out')).write_text(p.stdout)
report={'scope':'source-bound arithmetic and index lemmas; not whole-machine proof or authentication','source_sha256':sha256(src.read_bytes()).hexdigest(),'solver':subprocess.check_output([solver,'-version'],text=True).strip(),'solver_sha256':sha256(Path(solver).read_bytes()).hexdigest(),'obligations':results}
(D/'proof-summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({'unsat':sum(x['result']=='unsat' for x in results.values()),'sat_mutants':sum(x['result']=='sat' for x in results.values())}))
