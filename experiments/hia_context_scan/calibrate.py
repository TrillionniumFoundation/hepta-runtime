"""Measure a proposed profile and the exact fallback on disjoint source groups."""
import json
from pathlib import Path
import sys
import random
from statistics import median


def run(hepta, scan, mask, original, tuned, vector):
    sys.path[:0] = [str(mask),str(scan)]
    from measure import setup, CONTEXT
    from confirm import fresh_parts
    from verify import check, libraries, digest
    lib, checks = setup(scan, original, tuned, vector)
    lib[1]['p1'] = libraries(original)[1]['p1']
    record = json.loads((mask/'confirmation.json').read_bytes())
    for file in ('batch','p1'):
        d = json.loads((scan/'timing.json').read_bytes())['compiled'][file+'.so']
        check(digest((original/(file+'.so')).read_bytes())==d,file)
    rng = random.Random(3290857)
    rows = {}
    for task,data in zip(CONTEXT, fresh_parts(hepta)):
        name = record['selected'][task]['hia']
        check(data.details==record['results'][task]['data'] and
              digest((vector/(name+'.so')).read_bytes()) == json.loads((mask/'initial.json').read_bytes())['hashes'][name+'.so'], 'data')
        for k in (name,'p1'):
            data.run(lib,k)
        order = [True,False]*10
        rng.shuffle(order)
        times = {k:[] for k in ('p1',name)}
        for first in order:
            for k in (['p1',name] if first else [name,'p1']):
                times[k].append(data.run(lib,k))
        ratio = median(times[name])/median(times['p1'])
        wins = sum(x<y for x,y in zip(times[name],times['p1']))
        rows[task] = dict(input=data.details, selected=name, ns=times, median_ratio=ratio, wins=wins)
    cpu = next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines()
               if s.startswith('model name'))
    print(json.dumps(dict(cases=rows, model=cpu, oracle=checks),indent=2,sort_keys=True))


if __name__=='__main__':
    run(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
