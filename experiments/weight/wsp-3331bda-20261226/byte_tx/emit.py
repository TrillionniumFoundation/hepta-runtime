"""Guarded sparse byte transactions on the official synchronous borrowed ABI."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
PAGE=1<<16
BATCH=1<<14
MAXFILE=1<<48
MAGIC=0x5350414e
NAMES=('tx_schedule','tx_patch')
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 sparse_byte_transaction']
        self.serial=0

    def var(self,kind):
        self.serial+=1
        return V('x'+str(self.serial),kind)

    def params(self,layout):
        return {n:self.var(t if type(t) is str else t.kind) for n,t in layout.items()}

    def signature(self,values):
        return ','.join(x.name+':'+x.kind for x in values.values())

    def fn(self,name,layout,out='u32',write=False):
        self.errors=set()
        a=self.params(layout)
        effects='read,write,trap' if write else 'read,trap'
        sig=self.signature(a)
        self.lines.extend([f'fn {name}({sig}) -> ({out}) effects({effects}) entry(entry)',
                           f'block entry({sig})'])
        return a

    def mark(self,label,layout):
        a=self.params(layout)
        self.lines.append('block '+label+'('+self.signature(a)+')')
        return a

    def op(self,name,*args,t=U,extra=None):
        a=self.var(t) if t else None
        lhs=(a.name+':'+a.kind) if t else '_'
        line='  '+lhs+' = '+name+'('+','.join(v.name for v in args)+')'
        if extra is not None:
            line+=' '+json.dumps(extra,separators=(',',':'))
        self.lines.append(line)
        return a

    def val(self,x,t=U):
        return x if isinstance(x,V) else self.op('const',t=t,extra=dict(value=x))

    def cast(self,x,t=U):
        return self.op('int.cast',x,t=t,extra=dict(mode='wrap')) if x.kind!=t else x
    def add(self,x,y):return self.op('int.add.checked',self.val(x),self.val(y))
    def sub(self,x,y):return self.op('int.sub.checked',self.val(x),self.val(y))
    def mul(self,x,y):return self.op('int.mul.checked',self.val(x),self.val(y))
    def div(self,x,y):return self.op('int.div.checked',self.val(x),self.val(y))
    def eq(self,x,y):return self.op('compare.eq',self.val(x),self.val(y),t='bool')
    def le(self,x,y):return self.op('compare.le',self.val(x),self.val(y),t='bool')
    def lt(self,x,y):return self.op('compare.lt',self.val(x),self.val(y),t='bool')
    def both(self,*v):return reduce(lambda a,b:self.op('bool.and',a,b,t='bool'),v)
    def either(self,*v):return reduce(lambda a,b:self.op('bool.or',a,b,t='bool'),v)
    def choose(self,p,x,y):return self.op('select',p,self.val(x),self.val(y))
    def size(self,buf):return self.op('buffer.len',buf)
    def byte(self,buf,i):return self.cast(self.op('buffer.load',buf,self.val(i),t='u8'))
    def write(self,buf,i,v):self.op('buffer.store',buf,self.val(i),self.cast(self.val(v),'u8'),t=None)
    def word(self,buf,i):return self.op('call',buf,self.val(i),extra=dict(function='get32'))
    def link(self,label,a):
        return label+'('+','.join(v.name for v in a.values())+')'
    def jump(self,label,a):
        self.lines.append('  jump '+self.link(label,a))
    def split(self,cond,lname,left,rname,right):
        self.lines.append('  branch '+cond.name+' '+self.link(lname,left)+' '+self.link(rname,right))
    def guard(self,a,cond,code):
        name='ok'+str(len(self.lines))
        self.errors.add(code)
        self.split(cond,name,a,'bad'+str(code),{})
        return self.mark(name,a)
    def ret(self,v):
        self.lines.append('  ret('+self.val(v,'u32').name+')')
    def end(self):
        for k in sorted(self.errors):
            self.mark('bad'+str(k),{})
            self.ret(k)
        self.lines.append('end')


def helpers(f):
    a=f.fn('get32',{'data':'readbuf','at':U},out=U)
    x=f.byte(a['data'],a['at'])
    for j in (1,2,3):
        x=f.add(x,f.mul(1<<(8*j),f.byte(a['data'],f.add(a['at'],j))))
    f.ret(x)
    f.end()
    a=f.fn('same',dict(x='readbuf',y='readbuf',p=U,q=U,left=U,right=U),out=U)
    base={k:a[k] for k in ('x','y','p','q','left')}
    base['i']=f.val(0)
    f.split(f.eq(a['left'],a['right']),'check',base,'different',{})
    a=f.mark('check',base)
    f.split(f.lt(a['i'],a['left']),'test',a,'equal',{})
    a=f.mark('test',a)
    v=f.byte(a['x'],f.add(a['p'],a['i']))
    w=f.byte(a['y'],f.add(a['q'],a['i']))
    f.split(f.eq(v,w),'check',dict(a,i=f.add(a['i'],1)),'different',{})
    f.mark('different',{})
    f.ret(f.val(0))
    f.mark('equal',{})
    f.ret(f.val(1))
    f.end()



def wide(f,x,at):
    return f.add(f.word(x,at),f.mul(1<<32,f.word(x,f.add(at,4))))


def write64(f,x,at,v):
    for j in range(8):
        f.write(x,at+j,f.div(v,1<<(8*j)))


def schedule(f):
    a=f.fn('tx_schedule',dict(table='readbuf',n=U,first=U,total=U,lo=U,cap=U,prev=U,
                               carry='mutbuf'),write=True)
    ok=f.both(f.le(8,a['lo']),f.le(a['lo'],a['prev']),f.le(a['prev'],a['cap']),
              f.le(a['cap'],MAXFILE),f.le(a['total'],1<<31),f.le(a['first'],a['total']),
              f.either(f.lt(0,a['first']),f.eq(a['lo'],a['prev'])),f.le(a['n'],BATCH),
              f.either(f.lt(0,a['n']),f.eq(a['total'],0)),f.eq(f.size(a['carry']),16))
    a=f.guard(a,ok,1)
    a=f.guard(a,f.both(f.eq(f.size(a['table']),f.mul(a['n'],32)),
                       f.le(f.add(a['first'],a['n']),a['total'])),2)
    state=dict(a,i=f.val(0))
    f.jump('look',state)
    a=f.mark('look',state)
    f.split(f.lt(a['i'],a['n']),'row',a,'finish',a)
    a=f.mark('row',state)
    at=f.mul(a['i'],32)
    for i,k in enumerate(('start','length','left','right')):
        a[k]=wide(f,a['table'],f.add(at,8*i))
    ok=f.both(f.le(a['lo'],a['left']),f.le(a['left'],a['start']),
              f.le(a['start'],a['right']),f.le(a['right'],a['cap']),
              f.le(1,a['length']),f.le(a['length'],a['cap']))
    a=f.guard(a,ok,3)
    a['end']=f.add(a['start'],a['length'])
    a=f.guard(a,f.le(a['end'],a['right']),4)
    a=f.guard(a,f.le(a['prev'],a['start']),5)
    f.jump('look',dict({k:a[k] for k in state},i=f.add(a['i'],1),prev=a['end']))
    a=f.mark('finish',state)
    write64(f,a['carry'],0,f.add(a['first'],a['n']))
    write64(f,a['carry'],8,a['prev'])
    f.ret(0)
    f.end()


def record(f,a):
    a['offset']=f.word(a['log'],a['pos'])
    a['length']=f.word(a['log'],f.add(a['pos'],4))
    a['old']=f.add(a['pos'],8)
    a['new']=f.add(a['old'],a['length'])
    a['after']=f.add(a['new'],a['length'])
    a['end']=f.add(a['offset'],a['length'])


def equal(f,x,y,i,j,n):
    return f.eq(f.op('call',x,y,i,j,n,n,extra={'function':'same'}),1)


def copy(f,y,x,dst,src,count):
    f.op('buffer.copy_range',y,x,dst,src,count,t=None)


def patch(f):
    a=f.fn('tx_patch',dict(x='readbuf',log='readbuf',base=U,out='mutbuf',undo='mutbuf'),write=True)
    a['m']=f.size(a['x'])
    a['size']=f.size(a['log'])
    a=f.guard(a,f.both(f.le(1,a['m']),f.le(a['m'],PAGE),f.le(24,a['size']),
                       f.eq(f.size(a['out']),a['m']),f.eq(f.size(a['undo']),a['size']),
                       f.le(a['base'],MAXFILE)),6)
    a['n']=f.word(a['log'],4)
    ok=f.both(f.eq(f.word(a['log'],0),MAGIC),f.eq(f.word(a['log'],8),a['m']),
              f.eq(f.word(a['log'],12),0),f.eq(wide(f,a['log'],f.val(16)),a['base']),
              f.eq(f.op('bit.and',a['base'],f.val(PAGE-1)),0),
              f.le(1,a['n']),f.le(a['n'],a['m']))
    a=f.guard(a,ok,7)
    state=dict(a,i=f.val(0),pos=f.val(24),prev=f.val(0))
    f.jump('verify',state)
    a=f.mark('verify',state)
    f.split(f.lt(a['i'],a['n']),'check',a,'ready',a)
    a=f.mark('check',state)
    a=f.guard(a,f.le(f.add(a['pos'],8),a['size']),8)
    record(f,a)
    ok=f.both(f.le(1,a['length']),f.le(a['prev'],a['offset']),f.le(a['end'],a['m']),
              f.le(a['after'],a['size']))
    a=f.guard(a,ok,9)
    a=f.guard(a,equal(f,a['x'],a['log'],a['offset'],a['old'],a['length']),10)
    f.jump('verify',dict({k:a[k] for k in state},i=f.add(a['i'],1),pos=a['after'],prev=a['end']))
    a=f.mark('ready',state)
    a=f.guard(a,f.eq(a['pos'],a['size']),11)
    # All structure, conflicts and original bytes were checked before writing.
    copy(f,a['out'],a['x'],f.val(0),f.val(0),a['m'])
    copy(f,a['undo'],a['log'],f.val(0),f.val(0),a['size'])
    f.jump('walk',dict(a,i=f.val(0),pos=f.val(24),prev=f.val(0)))
    a=f.mark('walk',state)
    f.split(f.lt(a['i'],a['n']),'apply',a,'finish',a)
    a=f.mark('apply',state)
    record(f,a)
    copy(f,a['out'],a['log'],a['offset'],a['new'],a['length'])
    copy(f,a['undo'],a['log'],a['old'],a['new'],a['length'])
    copy(f,a['undo'],a['x'],a['new'],a['offset'],a['length'])
    ok=f.both(equal(f,a['out'],a['log'],a['offset'],a['new'],a['length']),
              equal(f,a['undo'],a['log'],a['old'],a['new'],a['length']),
              equal(f,a['undo'],a['x'],a['new'],a['offset'],a['length']))
    a=f.guard(a,ok,12)
    f.jump('walk',dict({k:a[k] for k in state},i=f.add(a['i'],1),pos=a['after'],prev=a['end']))
    a=f.mark('finish',state)
    a=f.guard(a,f.eq(a['pos'],a['size']),13)
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    helpers(f)
    schedule(f)
    patch(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'spans.hia'
    raw=generate()
    if p.exists():
        if p.read_bytes()!=raw:
            raise ValueError('HIA source differs')
    else:
        p.write_bytes(raw)
    print(len(raw))
