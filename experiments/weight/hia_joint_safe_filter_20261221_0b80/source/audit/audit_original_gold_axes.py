"""Hash-only interoperation with 177 frozen original gold/source-action identities."""
import time
START = time.monotonic()
from pathlib import Path
import hashlib
import json
import resource
import signal

ROOT = Path(__file__).parent
DATA = ROOT/'recovered'


def need(x, m):
    if not x:
        raise ValueError(m)


def match(raw, pin):
    need(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'],
         'original saved segment identity')


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (2, 3))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    signal.alarm(5)
    axis = json.loads((DATA/'prepared_inputs/AXIS_AND_ORIGINAL_PINS.json').read_bytes())
    cases = json.loads((DATA/'prepared_inputs/CASES_FROZEN.json').read_bytes())
    need(len(axis) == 177 and len(cases) == 40, 'fixed census')
    stop = 0
    for i, row in enumerate(axis):
        need(row['ordinal'] == i and row['start'] == stop and row['stop'] == row['start']+row['states'],
             'complete contiguous original axis')
        stop = row['stop']
    need(stop == 76984, 'fixed original state total')
    records, original_gold_checks, parent_control_checks, source_old_checks, source_parent_checks = [], 0, 0, 0, 0
    for i, case in enumerate(cases[:8]):
        arm = case['name'].removeprefix('actual_')
        wire = (DATA/'prepared_inputs'/case['input']['name']).read_bytes()
        action = (DATA/'native_once'/('%02d.NATIVE_ACTIONS.u8' % i)).read_bytes()
        need(len(wire) == 64+4*76984 and len(action) == 76984, 'complete actual vectors')
        for row in axis:
            lo, hi = row['start'], row['stop']
            frame = wire[64+4*lo:64+4*hi]
            match(frame[0::4], row['source_actions'][arm]); source_old_checks += 1
            match(frame[1::4], row['source_actions']['E6_BASELINE']); source_parent_checks += 1
            if arm == 'E6_BASELINE':
                match(action[lo:hi], row['source_actions']['E6_BASELINE']); parent_control_checks += 1
            else:
                match(action[lo:hi], row['filtered'][arm]); original_gold_checks += 1
        records.append({'arm': arm, 'worlds': 177, 'states': len(action),
                        'native_actions_sha256': hashlib.sha256(action).hexdigest(),
                        'all_original_segments_equal': True})
    need((original_gold_checks,parent_control_checks,source_old_checks,source_parent_checks) ==
         (1239,177,1416,1416), 'fixed hash comparison counts')
    u = resource.getrusage(resource.RUSAGE_SELF)
    out = {'schema':'hepta.joint-safe-filter.original-gold-axis-byte-audit.v1','passed':True,
           'original_filtered_gold_segments':original_gold_checks, 'parent_control_segments':parent_control_checks,
           'original_old_action_segments':source_old_checks,'original_parent_input_segments':source_parent_checks,
           'axes':records,'new_native_reference_model_DP_PMF_calls':0,
           'own_CPU_seconds':u.ru_utime+u.ru_stime,'script_wall_seconds':time.monotonic()-START,
           'peak_RSS_KiB':u.ru_maxrss}
    raw = (json.dumps(out,sort_keys=True,indent=2)+'\n').encode()
    with (ROOT/'ORIGINAL_GOLD_AXIS_AUDIT.json').open('xb') as f:
        f.write(raw)
    print(json.dumps({'passed':True,'original_gold_segments':original_gold_checks,
                     'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},sort_keys=True),flush=True)
    signal.alarm(0)


if __name__ == '__main__':
    main()
