"""Independent raw-name and value-boundary checks in the borrowed-byte image."""
from emit import Assembly,helpers,validate,plan,execute,U,ROOT

NAME='strict_order'


def white(f,v):
    return f.either(*(f.eq(v,x) for x in (32,9,10,13)))


def spaces(f):
    a=f.fn('spaces',dict(x='readbuf',i=U,end=U))
    f.jump('scan',a)
    a=f.mark('scan',a)
    f.split(f.lt(a['i'],a['end']),'check',a,'done',{})
    a=f.mark('check',a)
    a=f.guard(a,white(f,f.byte(a['x'],a['i'])),1)
    f.jump('scan',dict(a,i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def span(f):
    # Conditional on well-formed JSON. A top-level comma cannot be swallowed.
    a=f.fn('span',dict(x='readbuf',i=U,end=U,kind=U))
    state=dict(a,inside=f.val(0),escaped=f.val(0),depth=f.val(0),fraction=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['i'],a['end']),'step',a,'done',a)
    a=f.mark('step',state)
    c=f.byte(a['x'],a['i'])
    outside=f.eq(a['inside'],0)
    close_char=f.both(outside,f.either(f.eq(c,93),f.eq(c,125)))
    bad=f.either(white(f,c),f.eq(c,44),close_char)
    ok=f.either(f.eq(a['inside'],1),f.lt(0,a['depth']),f.eq(f.choose(bad,1,0),0))
    a=f.guard(a,ok,1)
    c=f.byte(a['x'],a['i'])
    free=f.eq(a['escaped'],0)
    slash=f.both(f.eq(a['inside'],1),free,f.eq(c,92))
    toggle=f.both(free,f.eq(c,34))
    opening=f.both(f.eq(a['inside'],0),f.either(f.eq(c,91),f.eq(c,123)))
    closing=f.both(f.eq(a['inside'],0),f.either(f.eq(c,93),f.eq(c,125)))
    next_depth=f.sub(f.add(a['depth'],f.choose(opening,1,0)),f.choose(closing,1,0))
    frac=f.either(f.eq(c,46),f.eq(c,101),f.eq(c,69))
    f.jump('loop',dict(a,i=f.add(a['i'],1),inside=f.choose(toggle,f.sub(1,a['inside']),a['inside']),
                       escaped=f.choose(slash,1,0),depth=next_depth,fraction=f.choose(frac,1,a['fraction'])))
    a=f.mark('done',state)
    kind=a['kind']
    num_ok=f.either(f.lt(kind,3),f.lt(4,kind),f.eq(f.add(3,a['fraction']),kind))
    a=f.guard(a,f.both(f.eq(a['inside'],0),f.eq(a['depth'],0),num_ok),2)
    f.ret(0)
    f.end()


def readhex(f):
    a=f.fn('hex4',dict(x='readbuf',pos=U),out=U)
    legal=[]
    value=f.val(0)
    for i in range(4):
        b=f.byte(a['x'],f.add(a['pos'],i))
        digit=f.both(f.le(48,b),f.le(b,57))
        low=f.both(f.le(97,b),f.le(b,102))
        high=f.both(f.le(65,b),f.le(b,70))
        legal.append(f.either(digit,low,high))
        # Use a nonnegative, bounded substitute for an invalid input byte.
        number=f.sub(f.choose(digit,b,48),48)
        a_to_f=f.sub(f.choose(low,b,f.choose(high,f.add(b,32),97)),87)
        value=f.add(f.mul(value,16),f.choose(digit,number,a_to_f))
    f.ret(f.choose(f.both(*legal),value,65536))
    f.end()


def decoded(f):
    a=f.fn('decoded',dict(x='readbuf',o='readbuf',i=U,z=U,k=U,end=U))
    layout=dict(a)
    f.jump('loop',a)
    a=f.mark('loop',layout)
    f.split(f.lt(a['i'],a['z']),'next',a,'done',a)
    a=f.mark('next',layout)
    a=f.guard(a,f.lt(a['k'],a['end']),1)
    f.split(f.eq(f.byte(a['x'],a['i']),92),'escape',a,'plain',a)
    a=f.mark('plain',layout)
    x=f.byte(a['x'],a['i'])
    a=f.guard(a,f.both(f.le(32,x),f.either(f.lt(x,34),f.lt(34,x)),f.eq(x,f.byte(a['o'],a['k']))),2)
    f.jump('loop',dict(a,i=f.add(a['i'],1),k=f.add(a['k'],1)))
    a=f.mark('escape',layout)
    a=f.guard(a,f.lt(f.add(a['i'],1),a['z']),3)
    tag=f.byte(a['x'],f.add(a['i'],1))
    f.split(f.eq(tag,117),'unicode',a,'literal',a)
    a=f.mark('literal',layout)
    tag=f.byte(a['x'],f.add(a['i'],1))
    value=f.val(256)
    for code,b in ((34,34),(47,47),(92,92),(98,8),(102,12),(110,10),(114,13),(116,9)):
        value=f.choose(f.eq(tag,code),b,value)
    a=f.guard(a,f.eq(value,f.byte(a['o'],a['k'])),4)
    f.jump('loop',dict(a,i=f.add(a['i'],2),k=f.add(a['k'],1)))
    a=f.mark('unicode',layout)
    a=f.guard(a,f.le(f.add(a['i'],6),a['z']),5)
    a['cp']=f.op('call',a['x'],f.add(a['i'],2),extra={'function':'hex4'})
    u=a['cp']
    a=f.guard(a,f.both(f.lt(u,65536),f.either(f.lt(u,56320),f.le(57344,u))),6)
    scalar=dict(a,i=f.add(a['i'],6))
    f.split(f.both(f.le(55296,a['cp']),f.lt(a['cp'],56320)),'pair',a,'encode',scalar)
    a=f.mark('pair',a)
    a=f.guard(a,f.le(f.add(a['i'],12),a['z']),7)
    a['lo']=f.op('call',a['x'],f.add(a['i'],8),extra={'function':'hex4'})
    a=f.guard(a,f.both(f.eq(f.byte(a['x'],f.add(a['i'],6)),92),
                        f.eq(f.byte(a['x'],f.add(a['i'],7)),117),
                        f.le(56320,a['lo']),f.lt(a['lo'],57344)),8)
    scalar_value=f.add(f.add(65536,f.mul(f.sub(a['cp'],55296),1024)),f.sub(a['lo'],56320))
    f.jump('encode',dict({k:a[k] for k in layout},i=f.add(a['i'],12),cp=scalar_value))
    a=f.mark('encode',scalar)
    u=a['cp']
    a['n']=f.choose(f.lt(u,128),1,f.choose(f.lt(u,2048),2,f.choose(f.lt(u,65536),3,4)))
    a=f.guard(a,f.le(f.add(a['k'],a['n']),a['end']),9)
    u,n=a['cp'],a['n']
    head=f.choose(f.eq(n,1),u,f.choose(f.eq(n,2),f.add(192,f.div(u,64)),
                  f.choose(f.eq(n,3),f.add(224,f.div(u,4096)),f.add(240,f.div(u,262144)))))
    checks=[f.eq(head,f.byte(a['o'],a['k']))]
    for j in (1,2,3):
        live=f.lt(j,n)
        idx=f.add(a['k'],f.choose(live,j,0))
        b=f.choose(f.eq(n,j+1),u,f.choose(f.eq(n,j+2),f.div(u,64),f.div(u,4096)))
        byte=f.add(128,f.op('bit.and',b,f.val(63)))
        checks.append(f.either(f.le(n,j),f.eq(f.byte(a['o'],idx),byte)))
    a=f.guard(a,f.both(*checks),10)
    f.jump('loop',dict({k:a[k] for k in layout},k=f.add(a['k'],a['n'])))
    a=f.mark('done',layout)
    a=f.guard(a,f.eq(a['k'],a['end']),11)
    f.ret(0)
    f.end()


class Strict(Assembly):
    def ok_call(self,name,*args):
        return self.eq(self.cast(self.op('call',*args,t='u32',extra={'function':name})),0)

    def guard(self,a,cond,code):
        a=super().guard(a,cond,code)
        if not getattr(self,'augment',False):
            return a
        # These guard numbers and inputs are tied to the pinned base generator.
        if code==2:
            boundary=self.choose(self.eq(a['n'],0),self.sub(a['m'],1),a['prefix'])
            a=super().guard(a,self.ok_call('spaces',a['x'],self.val(1),boundary),12)
        if code==4:
            ok=self.ok_call('decoded',a['x'],a['o'],self.add(a['start'],1),self.sub(a['keyend'],1),
                            a['apos'],self.add(a['apos'],a['alen']))
            a=super().guard(a,ok,13)
            ok=self.both(*(self.ok_call('spaces',a['x'],l,r) for l,r in (
                (a['keyend'],a['colon']),(self.add(a['colon'],1),a['value']),
                (a['end'],a['sep']),(self.add(a['sep'],1),a['after']))))
            a=super().guard(a,ok,14)
            a=super().guard(a,self.ok_call('span',a['x'],a['value'],a['end'],a['kind']),15)
        return a


def generate():
    f=Strict()
    f.lines[0]='hia-asm.v1 hepta.hia.program.v8 strict_json_input_contract'
    helpers(f)
    for fn in (spaces,span,readhex,decoded):
        fn(f)
    f.augment=True
    a=f.fn(NAME,dict(x='readbuf',o='readbuf',t='readbuf',w='mutbuf',y='mutbuf'),write=True)
    a['m']=f.size(a['x'])
    execute(f,plan(f,validate(f,a)))
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    path=ROOT/'strict.hia'
    data=generate()
    if path.exists():
        if path.read_bytes()!=data:
            raise ValueError('strict source drift')
    else:
        path.write_bytes(data)
    print(len(data))
