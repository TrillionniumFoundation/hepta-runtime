"""One predeclared Belief bias proposal and the unchanged saved joint gate.

Post-hoc diagnostic on an exposed counterexample. This is neither a new
Actor evaluation nor a policy quality or deployment gate.
"""
from pathlib import Path
import copy, gzip, hashlib, importlib.util, io, json, os, resource, signal, sys, time

ROOT = Path(__file__).resolve().parent
COUNTS = {'proposals_created': 0, 'exact_checks_started': 0,
          'exact_checks_completed': 0, 'Actor_calls': 0, 'model_forwards': 0,
          'new_hidden_rows': 0, 'value_DP_passes': 0, 'optimizer_calls': 0,
          'backward_calls': 0, 'RNG_calls': 0}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def canonical(x):
    return (json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()

def bounded_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(a.st_size <= limit, 'input byte limit')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            b = f.read(limit+1)
        z = os.fstat(fd)
        need(len(b) == a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
             == (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns), 'stable input')
        return b
    finally:
        os.close(fd)

def main():
    start = time.monotonic()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (180,181))
    resource.setrlimit(resource.RLIMIT_AS, (1536*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (32*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    def timeout(*_):
        raise TimeoutError('frozen 240 second wall limit')
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(240)
    raw = bounded_read(ROOT/'PROTOCOL_FROZEN.json', 128*1024)
    need(len(sys.argv)==2 and sha(raw)==sys.argv[1], 'frozen protocol')
    p = json.loads(raw)
    need(sha(bounded_read(__file__,128*1024))==p['source_sha256'], 'source SHA')
    out = ROOT/'run'
    out.mkdir(mode=0o700)
    def save(name, b):
        need(len(b)<=32*1024**2, 'output byte limit')
        path=out/name
        with path.open('xb') as f:
            f.write(b); f.flush(); os.fsync(f.fileno())
        need(bounded_read(path,32*1024**2)==b, 'output readback')
        return {'name':name,'bytes':len(b),'sha256':sha(b)}
    save('STARTED.json',canonical({'protocol_sha256':sha(raw),'pid':os.getpid(),
         'automatic_retry':False,'counts':COUNTS}))
    try:
        blobs={}
        for name,pin in p['inputs'].items():
            b=bounded_read(pin['path'],pin['bytes'])
            need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'input pin '+name)
            blobs[name]=b
        import numpy as np
        sys.path.insert(0,str(Path(p['inputs']['rigorous_tanh']['path']).parent))
        spec=importlib.util.spec_from_file_location('frozen_joint_compiler',p['inputs']['compiler']['path'])
        compiler=importlib.util.module_from_spec(spec);spec.loader.exec_module(compiler)
        with np.load(io.BytesIO(blobs['problem_numeric']),allow_pickle=False) as f:
            problem={k:f[k].copy() for k in f.files}
        problem.update(json.loads(gzip.decompress(blobs['problem_exact'])))
        need(problem['H'].shape==(8202,49) and problem['C'].shape==(19943,196)
             and len(problem['rows'])==19943,'original problem dimensions')
        model=json.loads(gzip.decompress(blobs['r3_model']))
        need(model['schema']=='joint-policy-v1' and set(model['network'])=={'w1','b1','w2','b2'},'original model schema')
        original_head=compiler.head(model)
        saved={}
        for name in ('r3_forward','parent_forward'):
            with np.load(io.BytesIO(blobs[name]),allow_pickle=False) as f:
                need(f['logit'].dtype==np.float64 and f['logit'].shape==(273,), 'saved logits')
                saved[name]={'logit':float(f['logit'][63]),'belief':float(f['belief'][63]),
                             'action':int(f['actions'][63]),'q':f['q'][63].tolist(),
                             'mask':f['legal_masks'][63].tolist()}
        need(saved['r3_forward']['action']==4 and saved['parent_forward']['action']==5,
             'same exposed boundary counterexample')
        old_bias=float(model['network']['b2'][3])
        # Frozen operation order: one F64 subtraction followed by one F64 addition.
        requested_delta=float(np.float64(saved['parent_forward']['logit'])-
                              np.float64(saved['r3_forward']['logit']))
        new_bias=float(np.float64(old_bias)+np.float64(requested_delta))
        edited=copy.deepcopy(model)
        edited['network']['b2'][3]=new_bias
        theta=compiler.head(edited)
        different=np.flatnonzero(theta.view(np.uint64)!=original_head.view(np.uint64)).tolist()
        need(different==[195], 'exactly one F64 head word')
        restored=copy.deepcopy(edited);restored['network']['b2'][3]=old_bias
        need(restored==model, 'all other model fields unchanged')
        COUNTS['proposals_created']+=1
        cp=save('CANDIDATE_FROZEN_PRIVATE.json.gz',gzip.compress(canonical(edited),mtime=0))
        actual_delta=float(np.float64(new_bias)-np.float64(old_bias))
        # This scalar expression is a diagnostic prediction, not an Actor run.
        predicted_logit=float(np.float64(saved['r3_forward']['logit'])+np.float64(actual_delta))
        proposal={'candidate':cp,'changed_head_indices':different,'old_bias':old_bias,
                  'new_bias':new_bias,'requested_delta':requested_delta,'stored_bias_delta':actual_delta,
                  'source_state':{'batch':'exposed Fresh4','global_world':11,'state':63},
                  'saved_forward':saved,'predicted_logit':predicted_logit,
                  'predicted_logit_is_not_a_model_forward':True,'sweep_or_retry':False}
        save('PROPOSAL_BEFORE_CHECK.json',canonical(proposal))
        COUNTS['exact_checks_started']+=1
        checked=compiler.exact_check(problem,theta,multipliers=None)
        COUNTS['exact_checks_completed']+=1
        need(checked['constraint_count']==36348,'same complete gate')
        negative=[]
        nr=checked['comparison_count']
        for index in checked['negative_constraint_indices']:
            row={'constraint_index':index}
            if index<nr:
                r=problem['rows'][index]
                row.update({k:r[k] for k in ('group_index','group','witness','unsafe','beta','margin')})
                row['kind']='comparison'
            elif index<36347:
                row.update({'kind':'trust','group_index':(index-nr)//2,'side':(index-nr)%2})
            else:row['kind']='radius'
            negative.append(row)
        for name,pin in p['inputs'].items():
            need(sha(bounded_read(pin['path'],pin['bytes']))==pin['sha256'],'terminal input '+name)
        result={'schema':'wsp.belief-single-bias-original-joint-precheck.v1','status':'COMPLETE',
                'protocol_sha256':sha(raw),'proposal':proposal,'exact_gate':checked,
                'negative_constraints':negative,'counts':COUNTS,
                'scope':'One post-hoc scalar proposal on an exposed state; unchanged finite-design sufficient inner gate.',
                'actual_policy_quality_evaluated':False,'new_Actor_forward':False,
                'failed_sufficient_gate_does_not_prove_quality_harm_or_joint_infeasibility':True,
                'production_eligible':False,'wall_seconds':time.monotonic()-start,
                'CPU_seconds':time.process_time(),'max_RSS_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp=save('RESULT.json',canonical(result))
        save('COMPLETE.json',canonical({'status':'COMPLETE','result':rp,'counts':COUNTS,'automatic_retry':False}))
        print(json.dumps({'status':'COMPLETE','result':rp,'counts':COUNTS,'primal_pass':checked['primal_pass'],
              'negative_count':len(negative),'minimum_comparison_slack_exact':checked['minimum_comparison_slack_exact'],
              'wall_seconds':result['wall_seconds'],'CPU_seconds':result['CPU_seconds']},sort_keys=True),flush=True)
    except BaseException as error:
        save('FAILURE.json',canonical({'status':'INCOMPLETE_NO_RETRY','error':repr(error),'counts':COUNTS,
             'wall_seconds':time.monotonic()-start,'CPU_seconds':time.process_time()}))
        raise
    finally:
        signal.alarm(0)

if __name__=='__main__':
    main()
