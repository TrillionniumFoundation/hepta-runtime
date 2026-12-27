"""All evidence uses generated integer families. No model coefficients are read."""
from itertools import combinations
from hashlib import sha256
from statistics import median
from pathlib import Path
import json,random,time,argparse
from cover import Engine,TOP,OUT,WORK,MAX,ROW,TOTAL,ROOT,sha,require,_encode,rank,C
from emit import N,HALF,B,INDEX

SEED=76451013
FILES=('emit.py','cover.hia','cover.py','build.py','sources.json','PROTOCOL.zh.md','study.py')


def digest(obj):
    return sha(json.dumps(obj,separators=(',',':'),sort_keys=True).encode())


def naive(rows):
    # Enumerate triples and compare Python integers directly. No order hints.
    def hit(i,j,k):
        for q,r in rows:
            if q[i]+q[j]+q[k]<r:
                return 1
        return 0
    return bytes(hit(i,j,k) for i,j,k in combinations(range(101),3))


def check(e,rows,expected=None):
    rows=tuple(rows)
    rec,mask=e.enumerate(rows)
    if expected is None:
        expected=naive(rows)
    require(mask==expected,'full enumerated bit mismatch')
    counts=sum(expected)
    first=next((list(t) for t,v in zip(combinations(range(N),3),expected) if not v),None)
    require(rec['covered']==counts and rec['remaining']==len(expected)-counts and
            rec['complete']==(first is None) and first==rec['example'],'coverage count')
    # Independent natural-order input serialization.
    data=bytearray(b'TRIPLES1')
    data+=N.to_bytes(4,'little')+len(rows).to_bytes(4,'little')
    for q,r in rows:
        for w in [*q,r]:
            data+=w.to_bytes(13,'little')
    require(sha256(data).hexdigest()==rec['input_sha256'],'raw input binding')
    return rec


def only(triple):
    return [int(i not in triple) for i in range(N)],1


def must(j):
    return [int(i==j) for i in range(N)],1


def families():
    zero=[0]*N
    cap=[TOP]*N
    left=[int(i<51) for i in range(N)]
    right=[1-x for x in left]
    third=TOP//3
    low_carry=[B-1,B,B+1]*(N//3)+[B+3,TOP]
    high_carry=[third+1,third,third-1]*(N//3)+[0,TOP]
    digits=[TOP,TOP-1,0,1,1<<95,1<<48,1<<47]*14+[2,3,4]
    return dict(zero=[(zero,0)],strict=[(zero,1)],equal=[([17]*N,51)],
                max_input=[(cap,TOP)],over_96=[(digits,TOP)],low_carry=[(low_carry,3*B)],
                high_carry=[(high_carry,TOP)],single=[only((0,53,100))],
                one_survivor=[must(i) for i in (0,53,100)],
                impossible=[must(i) for i in (0,2,53,100)],
                left=[(left,2)],right=[(right,2)],joint=[(left,2),(right,2)],
                last=[([0]*98+[1,1,1],3)],last_excluded=[only((98,99,100))])


def constructed(e):
    data={name:check(e,rows) for name,rows in families().items()}
    require(data['single']['covered']==1 and data['one_survivor']['example']==[0,53,100]
            and data['one_survivor']['remaining']==1 and not data['left']['complete'] and
            not data['right']['complete'] and data['joint']['complete'],'hand-picked control')
    rng=random.Random(SEED)
    exact=rng.sample(list(combinations(range(N),3)),1000)
    rows=[only(t) for t in exact]
    hits=set(exact)
    expected=bytes(t in hits for t in combinations(range(N),3))
    data['sparse_1000']=check(e,rows,expected)
    data['sparse_reversed']=check(e,rows[::-1],expected)
    require(data['sparse_1000']['input_sha256']!=data['sparse_reversed']['input_sha256'],'source ordering')
    inert=([0]*101,0)
    for n in (499,500,501,999,1000):
        rows=[inert]*n
        rows[0],rows[n//2],rows[-1]=must(14),must(99),must(77)
        wanted=bytes(t!=(14,77,99) for t in combinations(range(N),3))
        data['split_'+str(n)]=check(e,rows,wanted)
    # A sole row with maximum possible coefficients still respects the closed range.
    data['nothing_1000']=check(e,[([TOP]*101,TOP)]*1000,bytes(TOTAL))
    return data


def random_panels(e):
    rng=random.Random(SEED+1)
    logs=[]
    for case in range(36):
        unit=rng.choice((1,2**12,2**48,2**89))
        rows=[]
        for _ in range(1+case%9):
            if case%3==0:
                q=[rng.randrange(8)*unit for _ in range(N)]
            else:
                q=[rng.getrandbits(96) for _ in range(N)]
            q[rng.randrange(N)]=TOP
            q[rng.randrange(N)]=0
            seed=rng.sample(q,3)
            r=min(TOP,max(0,sum(seed)+(case%3-1)))
            rows.append((q,r))
        rec=check(e,rows)
        rng.shuffle(rows)
        new=e.certify(rows)
        require(new['mask_sha256']==rec['mask_sha256'],'row permutation')
        perm=rng.sample(range(N),N)
        transformed=[([q[j] for j in perm],r) for q,r in rows]
        shifted=check(e,transformed)
        require(shifted['covered']==rec['covered'],'column permutation')
        logs.append((rec,new,shifted))
    return dict(panels=len(logs),exact=2*len(logs),row_permutations=len(logs),digest=digest(logs))


def negative(e):
    base=[0]*101
    x=0
    def bad(rows):
        nonlocal x
        try:
            e.certify(rows)
        except (TypeError,ValueError):
            x+=1
        else:
            raise AssertionError('malformed host input accepted')
    for v in (True,-1,TOP+1,float(TOP),'0',None):
        bad([(base,v)])
        bad([(base[:-1]+[v],0)])
    for rows in ([],[(base,0)]*1001,[(base[:-1],0)],[(base+[0],0)],[(base,)],[(base,0,1)],[(1,0)]):
        bad(rows)
    try:
        e.certify([(base,0)],expected_input='f'*64)
    except ValueError:
        x+=1
    else:
        raise AssertionError('wrong pin')
    p=_encode([(base,1)]*501)
    work=C.create_string_buffer(b'a'*WORK,WORK)
    out=C.create_string_buffer(b'z'*OUT,OUT)
    count=0
    def reject(a,b,n,expect,*,w=work,wl=WORK,y=out,yl=OUT):
        nonlocal count
        code=e._call(a,len(a),b,len(b),n,w,wl,y,yl)
        require(code==expect,('unexpected gate',code,expect))
        require(work.raw==b'a'*WORK and out.raw==b'z'*OUT,'precheck touched output')
        count+=1
    reject(p.x,p.y,0,9)
    reject(p.x,p.y,1001,9)
    reject(p.x[:-1],p.y,501,10)
    reject(p.x,p.y+b'x',501,10)
    reject(p.x,p.y,501,9,wl=WORK-1)
    reject(p.x,p.y,501,9,yl=OUT-1)
    reject(p.x,p.y,501,4<<32,w=out)
    reject(b'x'*(MAX+1),p.y,501,1<<32)
    def edit(s,j,body):
        return s[:j]+body+s[j+len(body):]
    for j,body in ((INDEX,bytes([101])),(INDEX,b'\x01\x00'),(INDEX,b'\x00\x00'),
                   (0,(TOP+1).to_bytes(13,'little')),(101*13,(TOP+1).to_bytes(13,'little')),
                   (13,b'\xff'*13),(101*13,b'\xff'*13),(0,(1).to_bytes(13,'little'))):
        reject(edit(p.x,ROW*499+j,body),p.y,501,11)
        reject(p.x,edit(p.y,j,body),501,12)
    return dict(host=x,native=count,invalid_second_panel=8)


def dense():
    # Different thresholds, all covered by the strongest row. No row alone is full.
    q=[i*(TOP//333) for i in range(101)]
    rows=[(q,177*(TOP//333)-i) for i in range(1000)]
    return rows


def measure(e):
    rows=dense()
    p=_encode(rows)
    require(sum(naive(rows[:1]))==115417,'dominant case')
    large=check(e,rows,naive(rows[:1]))
    costs={}
    for n in (1,32,1000):
        sample=rows[:n]
        packed=_encode(sample)
        expected=naive(sample[:1])
        kinds=['native','host','python'] if n<1000 else ['native','host']
        logs={name:[] for name in kinds}
        for i in range(4):
            for j in range(len(kinds)):
                name=kinds[(j+i)%len(kinds)]
                start=time.process_time_ns()
                if name=='native':
                    result=e._run(packed)[32:]
                elif name=='host':
                    result=e.enumerate(sample)[1]
                else:
                    result=naive(sample)
                elapsed=time.process_time_ns()-start
                require(result==expected,'benchmark')
                if i:
                    logs[name].append(elapsed)
        costs[str(n)]={k:dict(ns=median(v),samples=v) for k,v in logs.items()}
    return large,costs


def run(folder):
    e=Engine(folder)
    groups=constructed(e)
    bad=negative(e)
    random_cases=random_panels(e)
    dense_case,timings=measure(e)
    facts=dict(cases=groups,failures=bad,stress=random_cases,dense=dense_case)
    return dict(facts=facts,semantic=digest(facts),timings=timings,binary=e.receipt['binary'],
                pins={file:sha((ROOT/file).read_bytes()) for file in FILES})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    args=p.parse_args()
    result=run(args.lib)
    if args.compare:
        ref=json.loads(args.compare.read_bytes())
        require(ref['pins']==result['pins'] and ref['semantic']==result['semantic']==digest(ref['facts']),
                'semantic repeat')
    if args.out:
        with args.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['semantic'],len(result['facts']['cases']),result['facts']['stress'],result['facts']['failures'])
    print({n:{k:v['ns'] for k,v in cost.items()} for n,cost in result['timings'].items()})
