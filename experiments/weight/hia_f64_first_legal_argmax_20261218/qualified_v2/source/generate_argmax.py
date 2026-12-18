"""Generate explicit integer-only HIA source; no compiler or model evaluation."""
from pathlib import Path
import json,hashlib
from hia_builder import Builder

b=Builder()
SIGN=0x8000000000000000;MAG=0x7fffffffffffffff;EXP=0x7ff0000000000000
def row_at(i):return b.add(b.const(48),b.mul(i,b.const(56)))

# Strict numeric comparison of two already-validated finite binary64 words.
# Both zero encodings are equal. Positive order is unsigned word order;
# negative order reverses unsigned word order.
# Borrowed context keeps this pure comparator internal under the frozen ABI.
c=b.fn('finite_word_gt',[('context','readbuf'),('a','u64'),('z','u64')],[])
ma=b.binary('bit.and',c['a'],b.const(MAG,'u64'));mz=b.binary('bit.and',c['z'],b.const(MAG,'u64'))
both_zero=b.all(b.cmp('eq',ma,b.const(0,'u64')),b.cmp('eq',mz,b.const(0,'u64')))
b.branch(both_zero,'no',[],'sign',[c['a'],c['z']])
c=b.block('sign',[('a','u64'),('z','u64')])
b.branch(b.cmp('lt',c['a'],b.const(SIGN,'u64')),'nonnegative',list(c.values()),'negative',list(c.values()))
c=b.block('nonnegative',[('a','u64'),('z','u64')])
b.branch(b.cmp('ge',c['z'],b.const(SIGN,'u64')),'yes',[],'both_nonnegative',list(c.values()))
c=b.block('both_nonnegative',[('a','u64'),('z','u64')])
b.branch(b.cmp('gt',c['a'],c['z']),'yes',[],'no',[])
c=b.block('negative',[('a','u64'),('z','u64')])
b.branch(b.cmp('lt',c['z'],b.const(SIGN,'u64')),'no',[],'both_negative',list(c.values()))
c=b.block('both_negative',[('a','u64'),('z','u64')])
b.branch(b.cmp('lt',c['a'],c['z']),'yes',[],'no',[])
b.block('yes',[]);b.ret(b.const(1,'u32'))
b.block('no',[]);b.ret(b.const(0,'u32'));b.end()

c=b.fn('validate_score_row',[('g','readbuf'),('i','usize')],['read','trap'])
c['base']=row_at(c['i']);c['mask']=b.load(c['g'],c['base'])
c=b.guard(b.all(b.cmp('gt',c['mask'],b.const(0,'u64')),b.cmp('lt',c['mask'],b.const(64,'u64'))),3,c)
for action in range(6):
    word=b.load(c['g'],c['base'],8+8*action)
    exponent=b.binary('bit.and',word,b.const(EXP,'u64'))
    c=b.guard(b.cmp('ne',exponent,b.const(EXP,'u64')),4,c)
b.ret(b.const(0,'u32'));b.end()

c=b.fn('first_legal_argmax_row',[('g','readbuf'),('i','usize')],['read','trap'])
base=row_at(c['i']);mask=b.load(c['g'],base)
loop=[('g','readbuf'),('base','usize'),('mask','u64'),('action','usize'),('best','usize'),('word','u64')]
b.jump('walk',[c['g'],base,mask,b.const(0),b.const(6),b.const(0,'u64')])
c=b.block('walk',loop)
b.branch(b.cmp('lt',c['action'],b.const(6)),'legal_check',list(c.values()),'done',[c['best']])
c=b.block('legal_check',loop)
legal=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],b.cast(c['action'],'u64')),b.const(1,'u64'))
b.branch(b.cmp('ne',legal,b.const(0,'u64')),'candidate',list(c.values()),'advance',list(c.values()))
c=b.block('candidate',loop)
at=b.add(c['base'],b.add(b.const(8),b.mul(c['action'],b.const(8))))
c['candidate']=b.load(c['g'],at)
b.branch(b.cmp('eq',c['best'],b.const(6)),'choose',list(c.values()),'compare',list(c.values()))
c=b.block('compare',loop+[('candidate','u64')])
greater=b.call('finite_word_gt',[c['g'],c['candidate'],c['word']])
b.branch(b.cmp('ne',greater,b.const(0,'u32')),'choose',list(c.values()),'advance',[c[k] for k,_ in loop])
c=b.block('choose',loop+[('candidate','u64')])
b.jump('advance',[c['g'],c['base'],c['mask'],c['action'],c['action'],c['candidate']])
c=b.block('advance',loop)
b.jump('walk',[c['g'],c['base'],c['mask'],b.add(c['action'],b.const(1)),c['best'],c['word']])
c=b.block('done',[('best','usize')]);b.ret(b.cast(c['best'],'u32'));b.end()

c=b.fn('hia_f64_first_legal_argmax_v1',[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
c['input_len']=b.op('buffer.len',[c['g']],'usize');c['output_len']=b.op('buffer.len',[c['out']],'usize')
c=b.guard(b.cmp('ge',c['input_len'],b.const(48)),2,c)
for k,offset in [('magic',0),('version',8),('n',16),('actions',24),('row_width',32),('reserved',40)]:
    c[k]=b.load(c['g'],b.const(offset))
metadata=b.all(b.cmp('eq',c['magic'],b.const(int.from_bytes(b'HFARGM01','little'),'u64')),
               b.cmp('eq',c['version'],b.const(1,'u64')),
               b.cmp('eq',c['actions'],b.const(6,'u64')),
               b.cmp('eq',c['row_width'],b.const(56,'u64')),
               b.cmp('eq',c['reserved'],b.const(0,'u64')))
c=b.guard(metadata,1,c)
c=b.guard(b.all(b.cmp('ge',c['n'],b.const(1,'u64')),b.cmp('le',c['n'],b.const(4096,'u64'))),2,c)
# The N bound is admitted before size arithmetic or any row read.
expected=b.add(b.const(48,'u64'),b.mul(c['n'],b.const(56,'u64')))
c=b.guard(b.all(b.cmp('eq',b.cast(c['input_len'],'u64'),expected),
               b.cmp('eq',b.cast(c['output_len'],'u64'),c['n'])),2,c)
rows=[('g','readbuf'),('out','mutbuf'),('n','usize'),('i','usize')]
b.jump('validate',[c['g'],c['out'],b.cast(c['n'],'usize'),b.const(0)])
c=b.block('validate',rows)
b.branch(b.cmp('lt',c['i'],c['n']),'validate_row',list(c.values()),'validated',[c['g'],c['out'],c['n']])
c=b.block('validate_row',rows);status=b.call('validate_score_row',[c['g'],c['i']])
b.branch(b.cmp('eq',status,b.const(0,'u32')),'validate_advance',list(c.values()),'failure',[status])
c=b.block('validate_advance',rows)
b.jump('validate',[c['g'],c['out'],c['n'],b.add(c['i'],b.const(1))])
# No output byte is read or written until the complete batch was validated.
c=b.block('validated',[('g','readbuf'),('out','mutbuf'),('n','usize')])
b.jump('emit',[c['g'],c['out'],c['n'],b.const(0)])
c=b.block('emit',rows)
b.branch(b.cmp('lt',c['i'],c['n']),'emit_row',list(c.values()),'success',[])
c=b.block('emit_row',rows);action=b.call('first_legal_argmax_row',[c['g'],c['i']])
b.op('buffer.store',[c['out'],c['i'],b.cast(action,'u8')])
b.jump('emit',[c['g'],c['out'],c['n'],b.add(c['i'],b.const(1))])
c=b.block('failure',[('status','u32')]);b.ret(c['status'])
b.block('success',[]);b.ret(b.const(0,'u32'));b.end()

if __name__=='__main__':
    path=Path(__file__).with_name('f64_first_legal_argmax.hepta')
    raw=('\n'.join(b.lines)+'\n').encode()
    path.write_bytes(raw)
    print(json.dumps({'source':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
        'lines':len(b.lines),'ssa_values':b.serial,
        'operation_lines':sum(' = ' in line for line in b.lines),
        'compiler_invocations':0,'native_invocations':0,'Actor_calls':0,'solver_calls':0,'value_DP_passes':0},sort_keys=True))
