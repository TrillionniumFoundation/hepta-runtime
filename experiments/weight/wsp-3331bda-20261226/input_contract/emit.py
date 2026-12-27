"""A small generator for borrowed-byte HIA. No runtime code generation by callers."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
LIMIT=1024
OBS=0x53504e31
SPEC=0x4f524431
NAME='apply_order'
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 json_input_contract']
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


def obs_at(f,j):return f.add(16,f.mul(j,40))
def spec_at(f,j):return f.add(8,f.mul(j,12))


def validate(f,a):
    m,x,o,t,w,y=(a[k] for k in ('m','x','o','t','w','y'))
    a=f.guard(a,f.both(f.le(2,m),f.eq(m,f.size(y)),f.le(16,f.size(o)),f.le(8,f.size(t))),1)
    a['n']=f.word(a['o'],4)
    a['prefix']=f.word(a['o'],12)
    n,p,m=a['n'],a['prefix'],a['m']
    ok=f.both(f.eq(f.word(a['o'],0),OBS),f.eq(f.word(a['t'],0),SPEC),
              f.eq(f.word(a['o'],8),m),f.eq(f.word(a['t'],4),n),f.le(n,LIMIT),
              f.eq(f.size(a['w']),f.add(1,f.mul(n,5))),
              f.le(obs_at(f,n),f.size(a['o'])),f.le(spec_at(f,n),f.size(a['t'])),
              f.le(1,p),f.le(p,m),f.eq(f.byte(a['x'],0),123),f.eq(f.byte(a['x'],f.sub(m,1)),125))
    a=f.guard(a,ok,2)
    layout=dict(a)
    state=dict(a,i=f.val(0),prev=a['prefix'],ak=obs_at(f,a['n']),tk=spec_at(f,a['n']))
    f.jump('schema',state)
    a=f.mark('schema',state)
    f.split(f.lt(a['i'],a['n']),'validate',a,'totals',a)
    a=f.mark('validate',state)
    p=obs_at(f,a['i'])
    for h,name in enumerate(('start','keyend','colon','value','end','sep','after','kind','apos','alen')):
        a[name]=f.word(a['o'],f.add(p,h*4))
    p=spec_at(f,a['i'])
    for h,name in enumerate(('want','tpos','tlen')):
        a[name]=f.word(a['t'],f.add(p,h*4))
    ok=f.both(f.eq(a['start'],a['prev']),f.le(f.add(a['start'],2),a['keyend']),
              f.le(a['keyend'],a['colon']),f.lt(a['colon'],a['value']),f.lt(a['value'],a['end']),
              f.le(a['end'],a['sep']),f.lt(a['sep'],a['after']),f.le(a['after'],a['m']),
              f.either(f.lt(f.add(a['i'],1),a['n']),f.eq(f.add(a['sep'],1),a['m'])),
              f.eq(a['apos'],a['ak']),f.eq(a['tpos'],a['tk']),
              f.le(f.add(a['apos'],a['alen']),f.size(a['o'])),
              f.le(f.add(a['tpos'],a['tlen']),f.size(a['t'])),
              f.le(1,a['kind']),f.le(a['kind'],7),f.le(a['want'],8))
    a=f.guard(a,ok,3)
    x=a['x']
    lead=f.byte(x,a['value'])
    kind=a['kind']
    numeral=f.either(f.eq(lead,45),f.both(f.le(48,lead),f.le(lead,57)))
    match=f.either(f.both(f.eq(kind,1),f.eq(lead,34)),
                   f.both(f.eq(kind,2),f.either(f.eq(lead,116),f.eq(lead,102))),
                   f.both(f.either(f.eq(kind,3),f.eq(kind,4)),numeral),
                   f.both(f.eq(kind,5),f.eq(lead,110)),f.both(f.eq(kind,6),f.eq(lead,123)),
                   f.both(f.eq(kind,7),f.eq(lead,91)))
    valid=f.both(match,f.eq(f.byte(x,a['start']),34),f.eq(f.byte(x,f.sub(a['keyend'],1)),34),
                 f.eq(f.byte(x,a['colon']),58),f.eq(f.byte(x,a['sep']),
                 f.choose(f.eq(f.add(a['i'],1),a['n']),125,44)))
    a=f.guard(a,valid,4)
    b={k:a[k] for k in layout}
    f.jump('schema',dict(b,i=f.add(a['i'],1),prev=a['after'],ak=f.add(a['apos'],a['alen']),
                          tk=f.add(a['tpos'],a['tlen'])))
    a=f.mark('totals',state)
    a=f.guard(a,f.both(f.eq(a['prev'],a['m']),f.eq(a['ak'],f.size(a['o'])),
                       f.eq(a['tk'],f.size(a['t']))),5)
    return {k:a[k] for k in layout}


def plan(f,a):
    f.op('buffer.fill',a['w'],f.val(0,'u8'),t=None)
    layout=dict(a)
    state=dict(a,i=f.val(0))
    f.jump('next_key',state)
    a=f.mark('next_key',state)
    f.split(f.lt(a['i'],a['n']),'want',a,'complete',{k:a[k] for k in layout})
    a=f.mark('want',state)
    pos=spec_at(f,a['i'])
    lookup=dict(a,j=f.val(0),ty=f.word(a['t'],pos),at=f.word(a['t'],f.add(pos,4)),
                length=f.word(a['t'],f.add(pos,8)))
    f.jump('look',lookup)
    a=f.mark('look',lookup)
    a=f.guard(a,f.lt(a['j'],a['n']),6)
    row=obs_at(f,a['j'])
    start=f.word(a['o'],f.add(row,32))
    length=f.word(a['o'],f.add(row,36))
    equal=f.op('call',a['o'],a['t'],start,a['at'],length,a['length'],extra={'function':'same'})
    f.split(f.eq(equal,1),'found',a,'look',dict(a,j=f.add(a['j'],1)))
    a=f.mark('found',lookup)
    actual=f.word(a['o'],f.add(obs_at(f,a['j']),28))
    need=a['ty']
    type_ok=f.either(f.eq(need,0),f.eq(need,actual),
                     f.both(f.eq(need,8),f.either(f.eq(actual,3),f.eq(actual,4))))
    a=f.guard(a,type_ok,7)
    used=f.add(f.mul(a['n'],4),a['j'])
    a=f.guard(a,f.eq(f.byte(a['w'],used),0),8)
    f.write(a['w'],f.add(f.mul(a['n'],4),a['j']),1)
    base=f.mul(a['i'],4)
    for h in range(4):
        f.write(a['w'],f.add(base,h),f.div(a['j'],1<<(8*h)))
    b={k:a[k] for k in layout}
    f.jump('next_key',dict(b,i=f.add(a['i'],1)))
    return f.mark('complete',layout)


def execute(f,a):
    z=f.val(0)
    f.op('buffer.copy_range',a['y'],a['x'],z,z,a['prefix'],t=None)
    state=dict(a,i=z,cursor=a['prefix'])
    f.jump('copy',state)
    a=f.mark('copy',state)
    f.split(f.lt(a['i'],a['n']),'member',a,'finish',a)
    a=f.mark('member',state)
    a['source']=f.word(a['w'],f.mul(a['i'],4))
    a=f.guard(a,f.lt(a['source'],a['n']),9)
    selected=obs_at(f,a['source'])
    ordinal=obs_at(f,a['i'])
    a['left']=f.word(a['o'],selected)
    a['len']=f.sub(f.word(a['o'],f.add(selected,16)),a['left'])
    a['gap']=f.word(a['o'],f.add(ordinal,16))
    a['pad']=f.sub(f.word(a['o'],f.add(ordinal,24)),a['gap'])
    a['next']=f.add(f.add(a['cursor'],a['len']),a['pad'])
    a=f.guard(a,f.le(a['next'],a['m']),10)
    f.op('buffer.copy_range',a['y'],a['x'],a['cursor'],a['left'],a['len'],t=None)
    f.op('buffer.copy_range',a['y'],a['x'],f.add(a['cursor'],a['len']),a['gap'],a['pad'],t=None)
    b={k:a[k] for k in state}
    f.jump('copy',dict(b,i=f.add(a['i'],1),cursor=a['next']))
    a=f.mark('finish',state)
    a=f.guard(a,f.eq(a['cursor'],a['m']),11)
    f.write(a['w'],f.mul(a['n'],5),1)
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    helpers(f)
    args=f.fn(NAME,dict(x='readbuf',o='readbuf',t='readbuf',w='mutbuf',y='mutbuf'),write=True)
    args['m']=f.size(args['x'])
    execute(f,plan(f,validate(f,args)))
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    src=generate()
    path=ROOT/'order.hia'
    if path.exists():
        if path.read_bytes()!=src:
            raise ValueError('source drift')
    else:
        path.write_bytes(src)
    print(len(src))
