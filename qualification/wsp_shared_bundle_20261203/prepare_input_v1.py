"""Pure format-only join of two already frozen original requests; no model calls."""
from pathlib import Path
import hashlib
import json
import math
import os
import resource
import sys
import time

sys.dont_write_bytecode = True


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def pin(path):
    raw=path.read_bytes()
    return {'bytes':len(raw),'sha256':sha(raw)}


def unique(pairs):
    output={}
    for key,value in pairs:
        assert key not in output
        output[key]=value
    return output


def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,
                      parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))


def save(path,raw):
    with path.open('xb') as file:
        assert file.write(raw)==len(raw)
        file.flush();os.fsync(file.fileno())
    assert path.read_bytes()==raw
    return {'bytes':len(raw),'sha256':sha(raw)}


def main():
    started=time.monotonic()
    assert len(sys.argv)==3
    plan_raw=Path(sys.argv[1]).read_bytes()
    assert sha(plan_raw)==sys.argv[2]
    plan=parse(plan_raw)
    assert plan['status']=='FROZEN_FORMAT_ONLY_NO_SCIENCE'
    assert pin(Path(__file__))==plan['source']
    assert os.path.realpath(sys.executable)==plan['python']['realpath']
    assert sys.version==plan['python']['version'] and sha(Path(sys.executable).read_bytes())==plan['python']['sha256']
    assert resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime==0
    resource.setrlimit(resource.RLIMIT_CPU,(3,3))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    inputs=Path(plan['input_directory'])
    output=Path(plan['output_directory'])
    output.mkdir(parents=True,exist_ok=False)
    result={'schema':'hepta.shared-bundle.request-format-derivation.v1','status':'STARTED',
            'plan_sha256':sha(plan_raw),'science_calls':0,'NN_calls':0,'DP_calls':0,'QR_calls':0,
            'actual_weight_edits':0,'new_targets_selected':0,'source_input_modified':False,
            'output_request':None,'no_existing_result_or_candidate_used':True}
    reserve=output/'evidence.reserve'
    try:
        fs=os.statvfs(output)
        result['volume']={'device':output.stat().st_dev,'free_bytes':fs.f_bavail*fs.f_frsize}
        assert result['volume']['free_bytes']>=2*1024**3
        reserve_raw=hashlib.shake_256(b'hepta.shared-bundle.format.reserve.v1').digest(1024**2)
        result['reserve']=save(reserve,reserve_raw)
        assert reserve.stat().st_blocks*512>=len(reserve_raw)
        before={str(p.relative_to(inputs)):pin(p) for p in sorted(inputs.rglob('*')) if p.is_file()}
        assert before==plan['original_inputs']
        requests=[parse((inputs/world/'REQUEST.private.json').read_bytes()) for world in ['IID_000','IID_001']]
        for request in requests:
            assert set(request)=={'operation','anchor','objective_profile','planning_profile','goal_profile','gate'}
            assert request['operation']=='plan_strict_transact_neuron_charge244_q147'
            assert request['objective_profile']=='hepta.renewal.six-tick.stored-f64-dyadic-additive-no-renormalization.v1'
            assert request['planning_profile']=='original-trunk.fixed-B49.q147.v1'
            assert request['goal_profile']=='original-trunk.fixed-B49.native-safe-bfs-strict-source49.v1'
            assert request['gate']['minimum_gain_word']=='0000000000000000'
            assert request['gate']['require_all_states_nondecreasing'] is True
        assert requests[0]['anchor']==requests[1]['anchor']
        original=(inputs/'ORIGINAL.MODEL.json').read_bytes()
        assert bytes.fromhex(requests[0]['anchor']['bytes_hex'])==original
        assert requests[0]['anchor']['sha256']==sha(original)
        joined={'operation':'plan_strict_bundle_transact_neuron_charge244_q147',
                'anchor':requests[0]['anchor'],'objective_profile':requests[0]['objective_profile'],
                'planning_profile':requests[0]['planning_profile'],
                'goal_profile':'original-trunk.fixed-B49.two-native-safe-bfs-goals.shared-Q147.v1',
                'gates':[request['gate'] for request in requests]}
        raw=encode(joined)
        assert len(raw)<=16*1024**2
        result['output_request']=save(output/'SHARED_REQUEST.private.json',raw)
        assert parse(raw)['gates']==[request['gate'] for request in requests]
        result['original_request_pins']=[pin(inputs/world/'REQUEST.private.json') for world in ['IID_000','IID_001']]
        result['anchor_sha256']=sha(original)
        result['world_order']=['IID_000','IID_001']
        result['state_counts']=[len(request['gate']['state_ids']) for request in requests]
        assert result['state_counts']==[803,510]
        result['gate_field_identities_unchanged']=True
        result['no_caller_H_or_affine_rows_supplied']=True
        after={str(p.relative_to(inputs)):pin(p) for p in sorted(inputs.rglob('*')) if p.is_file()}
        assert after==before
        result['original_input_set_before_and_after_identical']=True
        result['status']='PASS_PURE_REQUEST_FORMAT_DERIVATION'
    except BaseException as error:
        result.update(status='FAILED_PRESERVED_NO_RETRY',error=repr(error))
    finally:
        reserve.unlink(missing_ok=True)
        usage=resource.getrusage(resource.RUSAGE_SELF)
        cost={'whole_process_cpu_seconds':usage.ru_utime+usage.ru_stime,
              'main_wall_seconds':time.monotonic()-started,
              'scope':'Whole process CPU; wall from main, includes all original24 input hashes/readbacks, new request format/write/fsync/readback and physical reserve. Final small receipt only excluded.'}
        cost['within_fixed_budget']=all(math.isfinite(cost[k]) and cost[k]>=0 for k in ('whole_process_cpu_seconds','main_wall_seconds')) and cost['whole_process_cpu_seconds']<=2 and cost['main_wall_seconds']<=10
        if not cost['within_fixed_budget']:
            result['status']='FAILED_PRESERVED_NO_RETRY'
        result['cost']=cost
        raw=encode(result)
        assert len(raw)<64*1024
        save(output/'DERIVATION_RESULT.json',raw)
        print(raw.decode(),end='',flush=True)
    return 0 if result['status']=='PASS_PURE_REQUEST_FORMAT_DERIVATION' else 1


if __name__=='__main__':
    sys.exit(main())
