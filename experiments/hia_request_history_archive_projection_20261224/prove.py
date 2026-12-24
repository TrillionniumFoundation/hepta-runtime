from generate import D,archive_pre,archive_post,history_pre,history_post,post_next,row_parts,STATES
from hashlib import sha256
import subprocess,json,sys
src=(D/'history_projection.hepta').read_bytes();assert sha256(src).hexdigest()=='0eb200fb14be8daac947f95a34b9e9bde4745a5dfd3681cb9af476683da66bca'
solver=sys.argv[1]
row=sum(map(len,row_parts))+64+64+max(map(len,STATES))+20+20
quotes=sum(p.count(b'"') for p in row_parts)
arc=len(archive_pre)+66+len(post_next)+len(archive_post)+20+1
hist=len(history_pre)+66+len(post_next)+len(history_post)
qa=archive_pre.count(b'"')+2+post_next.count(b'"')+archive_post.count(b'"')
qh=history_pre.count(b'"')+2+post_next.count(b'"')+history_post.count(b'"')
outer=max(arc+qa,hist+qh)
base=f'''(set-logic QF_LIA)
(declare-const n Int)
(declare-const i Int)
(declare-const j Int)
(assert (and (<= 0 n) (<= n 32)))
(define-fun frame () Int (+ 11 (* n 155)))
(define-fun p () Int (+ 11 (* i 155)))
(define-fun wire_bound () Int (+ {outer} (* n {row+quotes}) (ite (> n 0) (- n 1) 0) 79))
'''
checks=[
 ('frame_extent','(not (and (<= 11 frame) (<= frame 4971)))','unsat'),
 ('whole_row_read_extent','(and (<= 0 i) (< i n) (not (and (<= 11 p) (< (+ p 154) frame))))','unsat'),
 ('bounded_name_and_id','(and (<= 0 i) (< i n) (<= 0 j) (< j 64) (not (and (< (+ p j) frame) (< (+ p 65 j) frame))))','unsat'),
 ('last_selected_id','(and (> n 0) (not (and (<= 11 (+ 11 (* (- n 1) 155))) (< (+ 11 (* (- n 1) 155) 63) frame))))','unsat'),
 ('actual_sdk_bound','(not (and (<= wire_bound 9149) (< wire_bound 65536)))','unsat'),
 ('faulty_extra_byte_final_row','(and (<= 0 i) (< i n) (>= (+ p 155) frame))','sat'),
 ('faulty_stride_row_overlap','(and (<= 1 i) (< i n) (< (+ 11 (* i 154)) (+ 11 (* (- i 1) 155) 155)))','sat'),
]
r={}
for k,neg,expect in checks:
 query=base+'(assert '+neg+')\n(check-sat)\n'+('(get-model)\n' if expect=='sat' else '')
 t=subprocess.run([solver,'-in','-T:10'],input=query,text=True,capture_output=True,timeout=15,check=True)
 assert t.stdout.splitlines()[0]==expect,(k,t.stdout)
 r[k]={'status':expect,'query_sha256':sha256(query.encode()).hexdigest(),'stdout_sha256':sha256(t.stdout.encode()).hexdigest()}
(D/'proof-summary.json').write_text(json.dumps({'scope':'source exact maximum frame and JSON SDK extent arithmetic; no machine or owner proof','source_sha256':sha256(src).hexdigest(),'solver':subprocess.check_output([solver,'-version'],text=True).strip(),'results':r},indent=2,sort_keys=True)+'\n')
print({k:v['status'] for k,v in r.items()})
