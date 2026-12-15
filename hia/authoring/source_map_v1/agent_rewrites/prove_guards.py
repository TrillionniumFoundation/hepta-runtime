# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Translate the selected straight-line HIA branch predicates to SMT, independently of the author."""
from pathlib import Path
import sys,json,hashlib,re
import ctypes, ctypes.util


class Solver:
    def __init__(self):
        api=ctypes.CDLL(ctypes.util.find_library('z3') or 'libz3.so.4')
        self.api=api
        ptr=ctypes.c_void_p
        chars=ctypes.c_char_p
        self.fns={}
        for name,restype,args in [
            ('mk_config',ptr,[]),('mk_context',ptr,[ptr]),('del_context',None,[ptr]),
            ('del_config',None,[ptr]),('eval_smtlib2_string',chars,[ptr,chars]),('get_full_version',chars,[])]:
            f=getattr(api,'Z3_'+name)
            f.argtypes=args
            f.restype=restype
            self.fns[name]=f
        self.version=self.fns['get_full_version']().decode()
    def query(self,q):
        cfg=self.fns['mk_config']()
        ctx=self.fns['mk_context'](cfg)
        try:return self.fns['eval_smtlib2_string'](ctx,q.encode()).decode().strip()
        finally:
            self.fns['del_context'](ctx)
            self.fns['del_config'](cfg)


def need(v,m):
 if not v:raise ValueError(m)
def sha(v):return hashlib.sha256(v).hexdigest()
def word(v):return '#x%016x'%v
def block(src,f,b):
 part=src.split('\nfn f%d('%f)[1].split('\nend\n')[0]
 return part.split('\nblock b%d('%b)[1].split('\nblock ')[0]
def predicate(code,names,loads=(),lengths=()):
 lines=code.splitlines()
 env={s.split(':')[0]:n for s,n in zip(lines[0][:-1].split(','),names,strict=True)}
 ops={'bit.and':'bvand','bit.or':'bvor','bit.xor':'bvxor','int.add.wrap':'bvadd','int.sub.wrap':'bvsub',
      'compare.le':'bvule','compare.ge':'bvuge','compare.eq':'=','compare.lt':'bvult','bool.and':'and'}
 for line in lines[1:-1]:
  m=re.fullmatch(r'  (v\d+):(bool|u64|usize) = ([\w.]+)\(([^)]*)\)(?: (.*))?',line)
  need(m,line)
  name,typ,op,args,options=m.groups()
  a=[env[t]for t in args.split(',') if t]
  need(name not in env and None not in a,('input',line))
  if op=='const':
   value=word(json.loads(options)['value'])
  elif op=='int.cast':
   need(json.loads(options)=={'mode':'wrap'} and typ in ('u64','usize'),'cast')
   value=a[0]
  elif op=='buffer.load.u64.le':value=loads[tuple(a)]
  elif op=='buffer.len':value=lengths[a[0]]
  else:
   need(len(a)==2 and not options and op in ops,line)
   value='('+ops[op]+' '+' '.join(a)+')'
  env[name]=value
 br=lines[-1].strip().split()
 need(br[0]=='branch' and len(br)==4,'branch')
 return env[br[1]]
def main(file,out):
 raw=file.read_bytes()
 need(sha(raw)=='dbf22ac96e85ed3068c28f17a3d9649e8e2ce6def36f5c3caaa7461db14b011d','candidate source')
 src=raw.decode()
 sol=Solver();out.mkdir()
 tests={}
 def emit(key,formula,expected='unsat'):
  script='(set-logic QF_BV)\n(set-option :timeout 30000)\n'
  for x in ('x','n','p','b','y'):script+='(declare-fun '+x+' () (_ BitVec 64))\n'
  script+='(assert '+formula+')\n(check-sat)\n'
  got=sol.query(script)
  need(got==expected,(key,got))
  (out/(key+'.smt2')).write_text(script)
  tests[key]=dict(result=got,sha256=sha(script.encode()))
 common=['r','w',None,'b','p',None,None,None]
 take=predicate(block(src,91,21),common+[None,'p'],{('r','p'):'x'})
 ascii8=predicate(block(src,86,7),['r','p',None],{('r','p'):'x'})
 byte=lambda i:'((_ extract %d %d) x)'%(i*8+7,i*8)
 lane='(and '+' '.join('(and (bvuge '+byte(i)+' #x20) (bvult '+byte(i)+' #x80) (distinct '+byte(i)+' #x22) (distinct '+byte(i)+' #x5c))'for i in range(8))+')'
 emit('json_octets',f'(xor {take} {lane})')
 emit('ascii_octets','(xor '+ascii8+' (and '+' '.join('(bvult '+byte(i)+' #x80)' for i in range(8))+'))')
 emit('unicode_counterexample','(and (= x #x61616161615c6161) '+ascii8+' (not '+take+'))','sat')
 emit('quote_control','(and (= x #x2261616161616161) '+ascii8+' (not '+take+'))','sat')
 emit('path_reachable','(and '+take+' (= x #x7473657420616948))','sat')
 at=predicate(block(src,91,20),common,{('w',word(0)):'p'},{'r':'n'})
 utf=predicate(block(src,86,6),['r','p','n'])
 good='(and (bvule p #x00000000fffffff7) (bvule p n) (bvuge (bvsub n p) #x0000000000000008))'
 emit('json_read_extent',f'(xor {at} {good})')
 emit('utf8_read_extent',f'(and (bvule p #x00000000ffffffff) (xor {utf} {good}))')
 # Model the 32-bit packed next cursor invariant at the UTF-8 loop header.
 emit('utf8_invariant_required',f'(and {utf} (not {good}) (bvugt p #x00000000ffffffff))','sat')
 dest=predicate(block(src,91,23),common+[None,None],lengths={'w':'n'})
 extent='(and (bvuge (bvadd b p) b) (bvuge (bvadd b p) #x0000000000000008) (bvule (bvadd b p) n) (bvuge (bvsub n (bvadd b p)) #x0000000000000008))'
 emit('store_after_cursor',f'(and {dest} (not {extent}))')
 emit('store_reachable',f'(and {dest} (= b #x0000000000000140) (= p #x0000000000000008) (= n #x0000000000000150))','sat')
 skip=predicate(block(src,91,24),common+[None])
 emit('prefix_complete','(and '+skip+' (or '+' '.join('(bvult (bvadd p '+word(i)+') '+word(24)+')'for i in range(8))+'))')
 n8='(and (bvule p n) (bvuge (bvsub n p) #x0000000000000008))'
 safe='(and '+' '.join('(and (bvuge (bvadd p '+word(i)+') p) (bvult (bvadd p '+word(i)+') n))'for i in range(8))+')'
 emit('word_guard_arithmetic',f'(xor {n8} {safe})')
 for i in range(8):
  emit('store_octet_%d'%i,'(distinct ((_ extract 7 0) (bvlshr x '+word(8*i)+')) '+byte(i)+')')
 d=dict(source=sha(raw),z3=sol.version,judgments=tests,proved_universal=sum(v['result']=='unsat'for v in tests.values()),
        satisfiable_controls=sum(v['result']=='sat'for v in tests.values()),scope='selected HIA predicates and word arithmetic',
        machine_code_equivalence=False,whole_program_proved=False)
 (out/'guard.json').write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
 print('PASS',d['proved_universal'],d['satisfiable_controls'])
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
