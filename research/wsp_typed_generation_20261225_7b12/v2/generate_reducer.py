# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate a no-loop/no-buffer HIA state reducer from the bounded contract."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'native'))
from hia_builder import Builder
from generation_contract import TARGET, RULES, ERROR, COUNTER_MAX


class U64Builder(Builder):
    def fn(self,name,spec,effects):
        c=super().fn(name,spec,effects)
        self.lines[-2]=self.lines[-2].replace('-> (u32)','-> (u64)')
        return c

    def end(self):
        for code in sorted(self.errors):
            self.block('error_'+str(code),[]);self.ret(self.const(ERROR|code,'u64'))
        self.lines.append('end')


def source_text():
    b=U64Builder();b.lines[0]='hia-asm.v1 hepta.hia.program.v9 weight_generation_v1'
    c=b.fn(TARGET,[('current','u64'),('expected','u64'),('control','u64')],['trap'])
    def u(x):return b.const(x,'u64')
    def eq(v,x):return b.cmp('eq',v,u(x))
    def field(v,shift,mask):
        return b.binary('bit.and',b.binary('int.shr.checked',v,u(shift)),u(mask))
    c['phase']=field(c['current'],0,15)
    expected_phase=field(c['expected'],0,15)
    c=b.guard(b.all(b.cmp('lt',c['current'],u(1<<60)),b.cmp('lt',c['expected'],u(1<<60)),
                    b.cmp('le',c['phase'],u(5)),b.cmp('le',expected_phase,u(5))),1,c)
    c=b.guard(b.cmp('eq',c['current'],c['expected']),2,c)
    c['opcode']=field(c['control'],0,255)
    c['facts']=field(c['control'],8,4095)
    c=b.guard(b.all(b.cmp('lt',c['control'],u(1<<20)),b.cmp('ge',c['opcode'],u(1)),
                    b.cmp('le',c['opcode'],u(7))),3,c)
    cases=[]
    for op,(phases,required,next_phase,dg,de) in RULES.items():
        cases.append(b.all(eq(c['opcode'],op),b.any(*[eq(c['phase'],p) for p in phases])))
    c=b.guard(b.any(*cases),4,c)
    required=u(0);next_phase=u(0);dg=u(0);de=u(0)
    for op,(_,r,p,g,e) in RULES.items():
        selected=eq(c['opcode'],op)
        required=b.op('select',[selected,u(r),required],'u64')
        next_phase=b.op('select',[selected,u(p),next_phase],'u64')
        dg=b.op('select',[selected,u(g),dg],'u64')
        de=b.op('select',[selected,u(e),de],'u64')
    c.update(next_phase=next_phase,dg=dg,de=de)
    c=b.guard(b.cmp('eq',c['facts'],required),5,c)
    c['generation']=field(c['current'],4,COUNTER_MAX)
    c['epoch']=field(c['current'],32,COUNTER_MAX)
    c=b.guard(b.all(b.any(eq(c['dg'],0),b.cmp('lt',c['generation'],u(COUNTER_MAX))),
                    b.any(eq(c['de'],0),b.cmp('lt',c['epoch'],u(COUNTER_MAX)))),6,c)
    generation=b.add(c['generation'],c['dg']);epoch=b.add(c['epoch'],c['de'])
    result=b.binary('bit.or',c['next_phase'],b.binary('int.shl.checked',generation,u(4)))
    result=b.binary('bit.or',result,b.binary('int.shl.checked',epoch,u(32)))
    b.ret(result);b.end()
    return '\n'.join(b.lines)+'\n'


if __name__=='__main__':
    destination=Path(sys.argv[1])
    with destination.open('x') as stream:stream.write(source_text())
