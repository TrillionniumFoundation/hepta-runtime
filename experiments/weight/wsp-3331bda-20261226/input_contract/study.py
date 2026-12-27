"""Deterministic synthetic study, including ordering and byte-level controls."""
from pathlib import Path
from contract import Slot,Spec,Engine,Document,ROOT,sha,require,Refused
from itertools import permutations
from statistics import median
from collections import Counter
import sys,subprocess,random,time,json,argparse

FILES=('PROTOCOL.zh.md','build.py','order.hia','emit.py','lexical.py','contract.py','abi.py','study.py')
SEED=14292617


def encode(x,sort=False):
    return json.dumps(x,ensure_ascii=False,separators=(',',':'),allow_nan=False,sort_keys=sort).encode()


def refuse(fn):
    try:
        fn()
    except (ValueError,InterruptedError):
        return
    raise AssertionError('should refuse')


def demonstrate(engine):
    original=encode({'z':1,'a':4,'嵌套':{'β':3,'A':2}})
    sorted_doc=encode(json.loads(original),True)
    root=('z','a','嵌套')
    nested={('嵌套',):Spec(('β','A'),('int','int'))}
    first=engine.reorder(sorted_doc,root)
    exact=engine.reorder(sorted_doc,root,nested=nested,goal_sha256=sha(original))
    require(original==exact and first!=original,'hierarchy')
    extras=[original.replace(b'1,',b'1 ,'),original.replace('"β"'.encode(),b'"\\u03b2"'),
            original.replace(b'"z"',b'"\\u007a"')]
    def model(raw):
        def flatten(x):
            if type(x) is dict:
                for item in x.values():
                    yield from flatten(item)
            else:
                yield x
        ordered=tuple(flatten(json.loads(raw)))
        y=sum(a*b for a,b in zip((4,-4,1,-1),ordered))
        return dict(score=y,label=int(y>0),feature=sha(encode(ordered)),wire=sha(raw))
    inputs=[original,sorted_doc,first,exact]+extras
    require(len({sha(encode(json.loads(x),True)) for x in inputs})==1,'unordered hash')
    rows=list(map(model,inputs))
    require(rows[0]['label']!=rows[1]['label'] and rows[0]['score']!=rows[2]['score'],'sensitivity')
    for item in extras:
        refuse(lambda:engine.reorder(item,root,nested=nested,goal_sha256=sha(original)))
        require(engine.reorder(item,root,nested=nested)==item,'lexical identity')
    for item in (b'{"b":1.0,"a":-0}',b'{"b":1e0,"a":0}'):
        out=engine.reorder(item,('a','b'),('int','float'))
        require(out.count(b'1e0')==item.count(b'1e0') and
                out.count(b'-0')==item.count(b'-0'),'numeral')
    return dict(names=['original','sorted','root','nested','whitespace','child_escape','root_escape'],
                rows=rows,unordered_hash=sha(encode(json.loads(original),True)),lexical_rejections=len(extras))


def exhaustive(g):
    items=[('a',1),('z',False),('水',None),('🐾','a:b'),('',[1]),('β',{'a':1})]
    keys=tuple(k for k,_ in items)
    types=('int','bool','null','str','array','object')
    wanted=encode(dict(items))
    logs=[]
    moved=Counter()
    for perm in permutations(items):
        src=encode(dict(perm))
        prop=g.prepare(src,keys,types)
        p=prop.plans[0][1]
        expected=tuple(perm.index(item) for item in items)
        require(prop.value==wanted and p==expected,'permutation')
        moved[sum(i!=j for i,j in enumerate(p))]+=1
        logs.append([prop.source,prop.output,p])
    return dict(n=len(logs),digest=sha(encode(logs)),moved={str(k):n for k,n in sorted(moved.items())})


def generated(g):
    rng=random.Random(SEED)
    logs=[]
    keys=('','0','a','Ω','é','e\u0301','😀','\0','\\','"','\n','\t','/','🦉','列')
    for i in range(128):
        order=list(keys)
        rng.shuffle(order)
        if not i%7:
            order=order[:i%len(order)]
        sub=tuple(reversed(order))
        child={x:j for j,x in enumerate(order)}
        tree={'payload':[{'nodes':child}], 'items':['A, }', None, 1e30], 'meta':i}
        goal={'meta':i,'items':tree['items'],'payload':[{'nodes':{x:child[x] for x in sub}}]}
        def dump(d):
            return json.dumps(d,ensure_ascii=bool(i%2),indent=2 if i%3==0 else None).encode()
        src=dump(tree)
        out=g.reorder(src,('meta','items','payload'),('int','array','array'),
                      nested={('payload',0,'nodes'):Spec(sub,('number',)*len(sub))})
        require(out==dump(goal),'independent object dump')
        logs.append([sha(src),sha(out)])
    src=b'  {  "b"  :  [false, {"z":1}]\t , \r\n   "a":  -1.20e3 \n}\t'
    expected=b'  {  "a":  -1.20e3\t , \r\n   "b"  :  [false, {"z":1}] \n}\t'
    require(g.reorder(src,('a','b'))==expected,'slot whitespace')
    obj={str(j):j for j in range(1024)}
    require(g.reorder(encode(obj),tuple(reversed(obj)))==encode(dict(reversed(list(obj.items())))),'max count')
    return dict(n=len(logs),digest=sha(encode(logs)),irregular=1,largest=1024)


def malformed(g):
    source=b'{"a":1,"b":[{"x":true}]}'
    types=('int','array')
    test=lambda x:g.reorder(x,('a','b'),types)
    invalid=[b'{"a":1,"a":2}',b'{"a":1,"\\u0061":0}',b'{"a":1,"b":[{"x":0,"\\u0078":false}]}',
             b'{"a":1}',b'{"a":1,"b":[],"c":2}',b'{"a":1,"x":[]}',b'{"a":true,"b":[]}',
             b'{"a":1.0,"b":[]}',b'{"a":1,"b":{}}',b'{"a":1,"b":[NaN]}',b'{"a":1,"b":[Infinity]}',
             b'{"a":1,"b":["\\ud800"]}',b'{"a":1,"b":["\xff"]}',b'{"a":1,"b":[],}',
             source+b'{}',b'\\',b'[]',b'{"a":01,"b":[]}',b'\xef\xbb\xbf'+source]
    for x in invalid:
        refuse(lambda:test(x))
    for n in range(len(source)):
        refuse(lambda:test(source[:n]))
    extra=[lambda:g.reorder(source,('a','a')),lambda:g.reorder(source,('a','b'),('int',)),
           lambda:g.reorder(source,('a','b'),('other','array')),lambda:g.reorder(source,['a','b']),
           lambda:g.reorder(source,('a','b'),nested={('b',0):Spec(('y',))}),
           lambda:g.reorder(source,('a','b'),nested={('b',True):Spec(())}),
           lambda:g.reorder(source,('a','b'),nested={('b',1):Spec(())}),
           lambda:g.reorder(source,('a','b'),source_sha256='0'*64),
           lambda:g.reorder(source,('a','b'),goal_sha256='0'*64),lambda:test(bytearray(source)),
           lambda:g.reorder(encode({'é':1}),('e\u0301',)),lambda:Spec(('a',1)),
           lambda:Spec(tuple(str(i) for i in range(1025)))]
    for fn in extra:
        refuse(fn)
    return dict(malformed=len(invalid),truncated=len(source),contracts=len(extra))


def rollback(g):
    src=b'{"left":1, "right":2}'
    keys=('right','left')
    s=Slot(g,src)
    snap=s.read()
    for fault in ('prepared','corrupt','swapped','undo'):
        refuse(lambda:s.apply(snap,keys,_fault=fault))
        require(s.read() is snap,'abort')
    refuse(lambda:s.apply(snap,keys,accept=lambda _:False))
    require(s.read() is snap,'decline')
    expect=b'{"right":2, "left":1}'
    tx=s.apply(snap,keys,accept=lambda x:x==expect)
    require(tx.value==expect,'publish')
    refuse(lambda:s.apply(snap,keys))
    refuse(lambda:s.apply(tx,tuple(reversed(keys)),_fault='undo'))
    require(s.read() is tx,'preserved undo')
    refuse(lambda:s.restore(tx,_interrupt=True))
    require(s.read() is tx,'interrupted')
    after=s.restore(tx)
    require(after.value==src and after.version==2,'exact recovery')
    refuse(lambda:s.restore(tx))
    refuse(lambda:s.apply(snap,keys))
    refuse(lambda:s.restore(after))
    def other(_):
        s.apply(after,keys)
        return True
    refuse(lambda:s.apply(after,keys,accept=other))
    require(s.read().value==expect and s.restore(s.read()).value==src,'stale check')
    return dict(injections=6,declines=1,stale_or_unavailable=5,restores=2)


def timing(g):
    facts=[]
    costs=[]
    for n in (8,64,256):
        d={str(i):'x'*32 for i in range(n)}
        x=encode(d)
        order=tuple(reversed(d))
        node=Document(x).objects[()]
        expected=encode({k:d[k] for k in order})
        obs=node.observed()
        target=Spec(order).wire()
        routines=[lambda:g.reorder(x,order),lambda:g._apply(x,obs,target,n)[0],
                  lambda:node.reference(x,Spec(order))[0]]
        groups=[[],[],[]]
        for i in range(12):
            for j in range(3):
                k=(i+j)%3
                start=time.process_time_ns()
                result=routines[k]()
                elapsed=time.process_time_ns()-start
                require(result==expected,'benchmark')
                if i:
                    groups[k].append(elapsed)
        costs.append(dict(zip(('full_ns','native_ns','python_slices_ns'),map(median,groups))))
        facts.append(dict(members=n,bytes=len(x),output=sha(expected)))
    return facts,costs


def run(folder):
    q=subprocess.run([sys.executable,'-B',str(ROOT/'abi.py'),str(folder)],stdout=subprocess.PIPE,
                     check=True,timeout=30)
    g=Engine(folder)
    cases,cost=timing(g)
    data=dict(abi=json.loads(q.stdout),contrast=demonstrate(g),exhaustive=exhaustive(g),
              generated=generated(g),negative=malformed(g),transaction=rollback(g),sizes=cases)
    return dict(facts=data,semantic=sha(encode(data,True)),cpu=cost,
                pins={p:sha((ROOT/p).read_bytes()) for p in FILES},program=g.record['program'],
                binary=g.record['binary'])


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    r=run(a.lib.resolve())
    if a.compare:
        old=json.loads(a.compare.read_bytes())
        require(r['semantic']==old['semantic']==sha(encode(old['facts'],True)) and
                r['pins']==old['pins'] and r['program']==old['program'],'replay')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(r['semantic'],r['cpu'])
    print({k:v for k,v in r['facts'].items() if k!='contrast'})
