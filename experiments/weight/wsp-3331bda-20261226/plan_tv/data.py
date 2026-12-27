"""Read the public frozen input family. No score script or independent law is loaded."""
from pathlib import Path
import os,sys,json,zlib
from core import HERE,PIN,PLANS,sha,pack,require,encode

STUDY=Path(os.environ.get('STUDY',HERE.parent)).resolve(strict=True)
UP=STUDY/'e6_dominance'
sys.path.insert(0,str(UP))
import scene


def inputs():
    frozen=(UP/'frozen.json').read_bytes()
    plans=(UP/'plans.json').read_bytes()
    require(sha(frozen)==PIN and sha(plans)==PLANS,'public input binding')
    meta=json.loads(frozen)
    for folder,tag in ((STUDY,'pins'),(UP,'hashes')):
        for key,pin in meta[tag].items():
            require(sha((folder/key).read_bytes())==pin,key)
    source=json.loads(plans)
    pubs=scene.read_public(meta['test'],meta['n'])
    require(scene.E6==meta['archive'] and len(pubs)==2048 and scene.digest(pubs)==source['worlds'],'worlds')
    return pubs


def rows():
    for i,public in enumerate(inputs()):
        tree=scene.first(public)
        parent,child,edges,reach=scene.integrate(public,tree,scene.OWN)
        for key in tree:
            if key in edges:
                eligible=int(reach[key]>0)
                old,new=parent[key],child[key]
                item=[i,eligible,encode(old),encode(new)]
                yield item,old,new,key


def panel():
    from itertools import islice
    data=[item for item,old,new,key in islice(rows(),64)]
    return zlib.compress(pack(data),9)


if __name__=='__main__':
    raw=panel()
    p=HERE/'sample.z'
    if p.exists():
        require(p.read_bytes()==raw,'sampling')
    else:
        with p.open('xb') as f:
            f.write(raw)
    print('sample',sha(raw),len(raw))
