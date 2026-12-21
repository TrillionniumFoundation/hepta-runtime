"""Fixed 576 HCSN channel permutations, exact label-free weight distance."""
from fractions import Fraction
from itertools import permutations
from pathlib import Path
import hashlib
import json
import math
import os
import resource
import signal
import struct
import sys
import time
import traceback

GROUPS = [('input',0,20),('cell_bias',20,28),('gain_logits',28,44),
          ('links',44,68),('initial',68,76),('readout',76,156)]
IDENTITY = (0,1,2,3)


def need(value, message):
    if not value:
        raise ValueError(message)


def dump(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def put(path, value):
    with path.open('xb') as stream:
        stream.write(dump(value));stream.flush();os.fsync(stream.fileno())


def identity(path):
    raw = path.read_bytes()
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def check(row):
    need(identity(Path(row['path'])) == {k:row[k] for k in ['bytes','sha256']}, 'pin: '+row['path'])


def decrease(kind, soft, hard):
    before = resource.getrlimit(kind)
    need(all(a == resource.RLIM_INFINITY or a >= b for a,b in zip(before,[soft,hard])),
         'existing resource bound smaller than frozen need')
    resource.setrlimit(kind,(soft,hard))


def mapping(lower, upper):
    cell = tuple(lower) + tuple(4+j for j in upper)
    result = list(range(166))
    for i in range(4):
        for k in range(5):result[5*i+k] = 5*lower[i]+k
    for i in range(8):
        for first in [20,44,68]:result[first+i] = first+cell[i]
        for c in range(2):result[28+2*i+c] = 28+2*cell[i]+c
    for i in range(4):
        for j in range(4):result[52+4*i+j] = 52+4*upper[i]+lower[j]
        for c in range(10):
            result[76+10*i+c] = 76+10*upper[i]+c
            result[76+10*(4+i)+c] = 76+10*(4+upper[i])+c
    need(sorted(result) == list(range(166)), 'whole parameter bijection')
    need(result[156:] == list(range(156,166)), 'offset fixed')
    return result


def inverse(p):
    return tuple(p.index(i) for i in range(4))


def ratio(value):
    return [hex(value.numerator),hex(value.denominator)]


def expiry(number, frame):
    raise TimeoutError('frozen process CPU or wall deadline')


def main():
    start,cpu = time.monotonic(),time.process_time()
    need(len(sys.argv)==3, 'protocol path and SHA')
    path=Path(sys.argv[1]);raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==sys.argv[2], 'frozen protocol SHA')
    protocol=json.loads(raw)
    need(protocol['event']=='wsp4e1f-hcsn-gauge-alignment-20261221-r1'
         and protocol['execution_authorized'] is True, 'exact event')
    need(Path(sys.executable).resolve() == Path(protocol['python_executable']),
         'actual executing interpreter is the fixed absolute executable')
    decrease(resource.RLIMIT_CPU,30,31)
    decrease(resource.RLIMIT_AS,256*1024**2,256*1024**2)
    decrease(resource.RLIMIT_FSIZE,8*1024**2,8*1024**2)
    decrease(resource.RLIMIT_CORE,0,0)
    signal.signal(signal.SIGXCPU,expiry);signal.signal(signal.SIGALRM,expiry)
    signal.setitimer(signal.ITIMER_REAL,45)
    root=Path(protocol['root']);out=root/'run';out.mkdir()
    result={'schema':'hepta.hcsn.fixed-permutation-alignment.v1','status':'RUNNING',
            'event':protocol['event'],'protocol_sha256':sys.argv[2],
            'permutations_scored':0,'coordinate_squared_differences':0,
            'bijection_and_inverse_checks':0,'model_forwards':0,'data_rows_read':0,
            'labels_read':0,'gradient_steps':0,'RNG':0,'subprocesses':0,
            'official_test_roster_changed':False,'quality_admission':False}
    exit_code=1
    try:
        for item in protocol['pins']:check(item)
        models=[Path(protocol[key]).read_bytes() for key in ['raw_model','anchor_model']]
        for key, body in zip(['raw_model','anchor_model'],models):
            pins=[item for item in protocol['pins'] if item['path']==protocol[key]]
            need(len(pins)==1 and len(body)==pins[0]['bytes']
                 and hashlib.sha256(body).hexdigest()==pins[0]['sha256'],
                 'actual in-memory model bytes equal the frozen input')
        need(all(len(b)==1526 and b[:8]==b'HCSNQ001' for b in models)
             and models[0][:198]==models[1][:198], 'original fixed model layout')
        floats=[struct.unpack('<166d',b[198:]) for b in models]
        need(all(math.isfinite(v) for row in floats for v in row), 'finite original words')
        a,b=[[Fraction(v) for v in row] for row in floats]
        denominators=[sum((a[j]*a[j]+b[j]*b[j] for j in range(first,end)),Fraction(0))
                      for name,first,end in GROUPS]
        result['denominator_squared_terms']=312
        best=None;best_pair=None;best_map=None;best_components=None;ties=0
        identity_score=None
        with (out/'ALL_576_SCORES.private.jsonl').open('xb') as stream:
            for lower in permutations(range(4)):
                for upper in permutations(range(4)):
                    indices=mapping(lower,upper)
                    inv=mapping(inverse(lower),inverse(upper))
                    need([indices[i] for i in inv]==list(range(166)), 'exact inverse mapping')
                    result['bijection_and_inverse_checks']+=1
                    components=[]
                    for (name,first,end),denom in zip(GROUPS,denominators):
                        residual=sum(((a[j]-b[indices[j]])**2 for j in range(first,end)),Fraction(0))
                        result['coordinate_squared_differences']+=end-first
                        components.append(residual/denom if denom else Fraction(0))
                    score=sum(components,Fraction(0));need(0<=score<=12, 'normalized score range')
                    if lower==IDENTITY and upper==IDENTITY:identity_score=score
                    if best is None or score<best:
                        best,best_pair,best_map,best_components,ties=score,(lower,upper),indices,components,1
                    elif score==best:ties+=1
                    stream.write(dump({'lower':lower,'upper':upper,'score':ratio(score),
                                       'groups':{g[0]:ratio(v) for g,v in zip(GROUPS,components)}}))
                    result['permutations_scored']+=1
            stream.flush();os.fsync(stream.fileno())
        need(result['permutations_scored']==576 and result['coordinate_squared_differences']==89856
             and best is not None and identity_score is not None, 'all fixed mappings completed')
        nonidentity=best_pair!=(IDENTITY,IDENTITY)
        result.update(status='COMPLETE',selected_lower=best_pair[0],selected_upper=best_pair[1],
                      exact_score=ratio(best),exact_identity_score=ratio(identity_score),
                      score_float=float(best),identity_score_float=float(identity_score),
                      selected_group_scores={g[0]:float(v) for g,v in zip(GROUPS,best_components)},
                      minimum_exact_ties=ties,nonidentity_selected=nonidentity,
                      all_scores=identity(out/'ALL_576_SCORES.private.jsonl'))
        if nonidentity:
            source=models[1]
            candidate=source[:198]+b''.join(source[198+8*j:206+8*j] for j in best_map)
            inv=mapping(inverse(best_pair[0]),inverse(best_pair[1]))
            recovered=candidate[:198]+b''.join(candidate[198+8*j:206+8*j] for j in inv)
            need(recovered==source and candidate[:198]==source[:198] and candidate[-80:]==source[-80:],
                 'inverse restores all original words including signed zero')
            with (out/'anchor_permuted.hcsnq').open('xb') as f:f.write(candidate);f.flush();os.fsync(f.fileno())
            result['relabelled_model']=identity(out/'anchor_permuted.hcsnq')
            result['inverse_bytes_restored']=True
            result['new_model_files']=1
        else:
            result['new_model_files']=0
            result['conditional_followup']='identity selected; no duplicate full-model ablation'
        exit_code=0
    except BaseException as error:
        result.update(status='FAILED',error=repr(error),traceback=traceback.format_exc())
    finally:
        checks=[]
        for item in protocol['pins']:
            try:check(item);checks.append({'path':item['path'],'passed':True})
            except BaseException as error:checks.append({'path':item['path'],'passed':False,'error':repr(error)})
        result['final_pins']=checks
        result['CPU_seconds']=time.process_time()-cpu
        result['wall_seconds']=time.monotonic()-start
        result['max_RSS_bytes_linux']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        result['limits_passed']=result['CPU_seconds']<=30 and result['wall_seconds']<=45
        if not all(x['passed'] for x in checks) or not result['limits_passed']:
            result['status']='FAILED';exit_code=1
        result['timing_scope']='entry through final source/input identities; final serialization excluded'
        put(out/'RESULT.json',result)
        signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({k:v for k,v in result.items() if k not in ['final_pins','traceback']},sort_keys=True))
    return exit_code


if __name__=='__main__':
    raise SystemExit(main())
