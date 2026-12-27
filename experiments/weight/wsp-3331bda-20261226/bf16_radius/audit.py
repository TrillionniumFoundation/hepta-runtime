"""No shared libraries required. Recompute stored inequalities, witnesses and hashes."""
from radius import HERE,sha,N,DEN,require
from exercise import fixture,oracle,words,floats,bf16,project
from math import ldexp,sqrt
from pathlib import Path
import json,argparse,struct


def filehash(f):
    return sha((HERE/f).read_bytes())


def witness(normal=False,make=None):
    # Both examples are binary64 ties on the infeasible plateau.
    b=words((bf16(50.),0))
    d=floats((1.,2.**-28 if normal else ldexp(9/16,-133)))
    k=7*DEN//8-3 if normal else (32768*2+1)*DEN//(2*36864)
    c,x,report=oracle(b,d,1.)
    require(k==report['numerator'] and report['ceiling']==DEN-1,'breakpoint')
    def approx(i):
        a,z=struct.unpack('<HH',project(b,d,i))
        u,v=(struct.unpack('<f',struct.pack('<I',w<<16))[0] for w in (a,z))
        return 2500*((u-50)**2+v*v)<=2500
    lo,hi=0,DEN
    while hi>lo+1:
        j=(lo+hi)//2
        if approx(j):
            lo=j
        else:
            hi=j
    require(approx(k+1) and lo==DEN-1,'binary64 search')
    require(2500*report['delta_squared']<=report['base_squared']<2500*report['following_squared'],'exact proof')
    if make is not None:
        u,v,cert=make(2).solve(b,d,1.)
        require(u==c and v==x and all(cert[k]==x for k,x in report.items()),'witness')
    return dict(k=k,float_last=lo,extra_grid_points=lo-k,**report)


def audit(rec,hia):
    f=rec['full']
    i=f['info']
    origin=i['origin']
    require(origin['mode']=='native' and hia==origin['hia'] and hia['checks']==327695,'HIA receipt')
    require(hia['architecture']=='x86_64' and hia['source']==filehash('radius.hia'),'HIA program')
    require(hia['build']==origin['stream']['build']==filehash('build.py'),'build')
    require(origin['stream']['source']==filehash('stream.c') and origin['python']==filehash('radius.py')
            and rec['exercise']==filehash('exercise.py'),'sources')
    require(rec['small']==128 and rec['controls']==dict(rejections=38,grid_cap=1,zero_dose_and_zero_effect=2),
            'cases')
    require(rec['boundary']==witness(),'boundary')
    a,d,r=fixture()
    times=N//256
    c,x,info=oracle(a,d,r,times)
    require(all(i[k]==v for k,v in info.items()) and x is not None,'matrix oracle')
    for key,source in [('base',a),('candidate',c),('following',x),('direction',d)]:
        require(i[key+'_sha256']==sha(source*times),'projection digest')
    for key,v in [('changed',c),('following_changed',x)]:
        difference=sum(a[j:j+2]!=v[j:j+2] for j in range(0,len(a),2))
        require(i[key]==difference*times,'changed words')
    require(i['words']==N and i['denominator']==DEN and i['radius_hex']==r.hex(),'domain')
    require(i['pre_searches']==20 and i['searches']==20,'dose searches')
    require(i['within'] and not i['following_within'] and i['productive'] and i['proven_maximal'],'decision')
    parent=i['base_squared']
    require(2500*i['delta_squared']<=parent<2500*i['following_squared'],'relative budget')
    require(i['relative_norm']==sqrt(i['delta_squared']/parent),'relative norm')
    require(f['extrema']==4*N*(255<<253)**2,'extreme case')
    require(set(f['ns'])=={'solve','read','verify'} and min(f['ns'].values())>0,'timing')
    return dict(words=N,k=i['numerator'],next_norm=sqrt(i['following_squared']/parent),
                subnormal=witness()['k'],normal=witness(True)['k'])


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--answer',type=Path,default=HERE/'answer.json')
    p.add_argument('--hia',type=Path,default=HERE/'hia.json')
    opt=p.parse_args()
    result=audit(json.loads(opt.answer.read_bytes()),json.loads(opt.hia.read_bytes()))
    print(json.dumps(dict(**result,answer=sha(opt.answer.read_bytes()))))
