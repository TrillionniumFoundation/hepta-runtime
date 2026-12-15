"""Independent local validation of retained Boolean witness relations only."""
import os
import resource
import signal
import time

START = time.monotonic()
os.umask(0o077)
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
resource.setrlimit(resource.RLIMIT_FSIZE, (524288, 524288))
signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("15s witness-audit limit")))
signal.setitimer(signal.ITIMER_REAL, 15)

from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import traceback

BASE = Path('/workspace/scratch/51771058d29e/pending_sources/wsp_graph_local_continuation_v2/run_v2/private')
OUT = Path(__file__).resolve().parent / 'run_v1'
PINS = {
    'BOOLEAN_CERTIFICATE.json': (1077419, '43f74d3895b65ffea8c9e0e20019aaca0b1c458ab47642a058ea580a3579db53'),
    'ALL_73_GUARANTEE_STATUS.json': (14064, 'fb7d5b19eb58ef2e2274ca10519f375ddad1a10d6cfddb03c2377d981a913c1c'),
}
YES = 'YES_GUARANTEE_ENLARGED_SUPPORT'
NO = 'NO_GUARANTEE_SHARED_POSITIVE'
UNRESOLVED = 'UNRESOLVED_SUPPORT'
COUNTS = Counter()


def check(condition, reason):
    COUNTS['checks'] += 1
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate JSON key')
        d[k] = v
    return d


def rational(s):
    check(type(s) is str and len(s) <= 2048, 'bounded rational string')
    v = Fraction(s)
    check(max(v.numerator.bit_length(), v.denominator.bit_length()) <= 4096
          and str(v) == s, 'canonical bounded rational')
    return v


def write(name, value):
    d = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with (OUT/name).open('xb') as f:
        f.write(d)
        f.flush()
        os.fsync(f.fileno())


OUT.mkdir(mode=0o700, exist_ok=False)
write('ATTEMPT.json', {'schema':'independent-boolean-witness-audit-attempt-v1',
    'attempt':1, 'inputs':{n:{'bytes':s,'sha256':h} for n,(s,h) in PINS.items()},
    'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    'original_GRAPH_reads':0, 'producer_module_imports':0, 'Boolean_solve_calls':0})
failure = None
answer = None
try:
    loaded = {}
    for name, (size, digest) in PINS.items():
        path = BASE/name
        check(path.is_file() and not path.is_symlink(), 'regular retained witness')
        with path.open('rb') as f:
            raw = f.read(size+1)
        check(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest,
              'retained witness identity')
        COUNTS['retained_JSON_decodes_started'] += 1
        loaded[name] = json.loads(raw, object_pairs_hook=unique,
            parse_constant=lambda x: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
        COUNTS['retained_JSON_decodes_completed'] += 1
    proof = loaded['BOOLEAN_CERTIFICATE.json']
    records = loaded['ALL_73_GUARANTEE_STATUS.json']['records']
    check(proof['schema']=='observable-guarantee-three-state-certificate-v1', 'certificate schema')
    check(proof['terminal_priority'] is True and proof['continuation_priority']==[1,2,3]
          and proof['STOP_excluded'] is True and proof['original_point_value_DP_executed'] is False,
          'frozen target and action semantics')
    check(proof['consistent_projection_aliases']==[], 'actual no-alias certificate scope')
    nodes = proof['nodes']
    check(type(nodes) is list and len(nodes)==proof['quotient_nodes']==1004, 'full node population')
    by_key = {}
    by_original = {}
    for node in nodes:
        k = node['observation_key']
        check(type(k) is str and len(k)==64 and set(k)<=set('0123456789abcdef'), 'opaque observation key')
        check(k not in by_key, 'unique node key')
        pair = tuple(node['original'])
        check(len(pair)==2 and all(type(v) is int for v in pair) and pair[0] in (0,1)
              and 0<=pair[1]<(459,545)[pair[0]] and pair not in by_original, 'unique source-state identity')
        check(type(node['tick']) is int and 0<=node['tick']<=6, 'bounded source clock')
        check(set(node['labels'])=={'learned','independent'}
              and all(type(v) is int and v in (-1,1) for v in node['labels'].values()), 'original strict point-law labels')
        by_key[k] = node
        by_original[pair] = node
    check(set(by_original)=={(w,i) for w,n in enumerate((459,545)) for i in range(n)}, 'all original identities')
    row_counts = Counter()
    edge_counts = Counter()
    status_counts = Counter()
    for node in nodes:
        COUNTS['local_node_relations_checked'] += 1
        tick = node['tick']
        wi = node['original'][0]
        l0, l1 = node['labels']['learned'], node['labels']['independent']
        target = (5 if l0>0 else 4) if l0==l1 else None
        check(node['terminal']==target, 'terminal target agrees with both strict labels')
        arcs = node['arcs']
        check(type(arcs) is dict and set(arcs)<=set(('1','2','3')), 'continuation labels only')
        check((not arcs) if tick==6 else ('1' in arcs), 'deadline and mandatory legal WAIT')
        for action, arc in arcs.items():
            row_counts[wi] += 1
            all_children, shared = arc['all_children'], arc['shared_positive_children']
            check(1<=len(all_children)<=3 and len(set(all_children))==len(all_children), 'bounded unique child set')
            check(len(set(shared))==len(shared) and set(shared)<=set(all_children), 'shared support is included')
            check(set(shared)==set(all_children), 'observed full shared-positive support')
            witnesses = arc['edge_witness']
            check(len(witnesses)==len(all_children), 'one retained witness per child')
            keyed = {w['observation_key']:w for w in witnesses}
            check(len(keyed)==len(witnesses) and set(keyed)==set(all_children), 'witness covers full child set')
            mass = {'learned':Fraction(0),'independent':Fraction(0)}
            for child in all_children:
                edge_counts[wi] += 1
                check(child in by_key and by_key[child]['tick']==tick+1, 'strictly advancing retained witness edge')
                w = keyed[child]
                check(by_key[child]['original']==[wi,w['state_index']], 'original child identity without aliases')
                check(set(w['probability_exact'])==set(mass), 'both fixed law probabilities present')
                for law in mass:
                    p = rational(w['probability_exact'][law])
                    check(0<p<=1, 'strictly positive retained point probability')
                    mass[law] += p
                    COUNTS['positive_law_edge_probabilities_checked'] += 1
            check(all(v==1 for v in mass.values()), 'complete normalized enlarged/shared row mass')
        status_counts[node['status']] += 1
        check(node['status'] in (YES,NO,UNRESOLVED), 'declared proof status')
        if node['status']==YES:
            check(node['losing_children']=={}, 'YES has no losing certificate')
            if target is not None:
                check(node['action']==target and node['max_steps']==0, 'immediate common terminal certificate')
            else:
                a = str(node['action'])
                check(a in arcs and all(by_key[c]['status']==YES for c in arcs[a]['all_children']), 'winning action universal child relation')
                check(node['max_steps']==1+max(by_key[c]['max_steps'] for c in arcs[a]['all_children'])
                      and node['max_steps']<=6-tick, 'reported finite winning depth')
        elif node['status']==NO:
            check(target is None and node['action'] is None and node['max_steps'] is None, 'negative target and no claimed winner')
            losing = node['losing_children']
            check(set(losing)==set(arcs), 'one losing witness for every legal continuation')
            for a, child in losing.items():
                check(child in arcs[a]['shared_positive_children'] and by_key[child]['status']==NO,
                      'positive-support losing child already carries negative certificate')
                COUNTS['losing_action_witnesses_checked'] += 1
        else:
            raise ValueError('unexpected unresolved status in this completed certificate')
    check(row_counts==Counter({0:380,1:396}), 'all retained continuation rows')
    check(edge_counts==Counter({0:512,1:616}), 'all retained structural edges')
    check(status_counts==Counter({YES:931,NO:73}), 'full reported status partition')
    check(type(records) is list and len(records)==73, 'all conflict result rows')
    conflict_ids = set()
    partitions = Counter()
    for row in records:
        pair = (row['world_index'],row['state_index'])
        check(pair in by_original and pair not in conflict_ids, 'unique conflict result identity')
        conflict_ids.add(pair)
        node = by_original[pair]
        check(node['labels']['learned']*node['labels']['independent']==-1, 'opposite labels on every conflict')
        check(type(row['continuation_legal']) is bool and row['continuation_legal']==bool(node['arcs']), 'continuation partition')
        check(all(row[k]==node[k] for k in ('status','action','max_steps')) and row['status']==NO,
              'result and witness agree exactly')
        partitions['continuation' if row['continuation_legal'] else 'deadline'] += 1
        COUNTS['conflict_records_checked'] += 1
    check(conflict_ids=={p for p,n in by_original.items() if n['terminal'] is None}, 'all and only original conflicts covered')
    check(partitions==Counter({'continuation':45,'deadline':28}), '45/28 conflict partition')
    answer = {'nodes':1004,'world_states':[459,545],'projection_aliases':0,
        'status_counts':dict(status_counts),'conflict_partitions':dict(partitions),
        'continuation_rows':sum(row_counts.values()),'structural_edges':sum(edge_counts.values()),
        'all_retained_structural_edges_positive_under_both_fixed_laws':True,
        'all_73_negative_local_certificates_valid':True,
        'proof_scope':'Finite retained point-law graph; deterministic observable-view policies; no guaranteed common strict submit by deadline from the 73 conflicts.',
        'not_a_no_value_of_information_or_NDU_claim':True,
        'original_GRAPH_probability_provenance_reverified':False,
        'transcript_provenance_boundary':'Original graph extraction/normalization stays with the separately bound producer; this audit checks retained witness identities and local proof relations independently.'}
except BaseException as error:
    failure = {'type':type(error).__name__,'message':str(error)}
    write('FAILURE.json', {'failure':failure,'traceback':traceback.format_exc()})
finally:
    report = {'schema':'independent-observable-Boolean-certificate-review-v1','status':'PASS' if failure is None else 'FAILED',
        'inputs':{n:{'bytes':s,'sha256':h} for n,(s,h) in PINS.items()},'result':answer,'failure':failure,
        'counts':dict(COUNTS),'original_ZIP_reads':0,'original_GRAPH_decodes':0,'NPZ_decodes':0,
        'original_value_DP_calls':0,'Boolean_solve_calls':0,'producer_imports':0,'models_oracles_solvers':0,
        'wall_seconds':time.monotonic()-START,'CPU_affinity':sorted(os.sched_getaffinity(0))}
    write('RESULT.json', report)
    print(json.dumps(report, sort_keys=True), flush=True)
raise SystemExit(0 if failure is None else 1)
