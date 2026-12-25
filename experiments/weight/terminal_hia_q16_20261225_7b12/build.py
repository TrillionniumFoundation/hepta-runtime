"""Build an explicit scalar HIA terminal risk gate and an exact frozen workload.

No model calls, optimization, checkpoint changes, or policy-value DP occur here.
The reference uses direct three-action Fraction scores; the emitted Core uses
the separately derived sign factorization. Native testing occurs via HIA tools.
"""
from fractions import Fraction as F
from itertools import product
from pathlib import Path
import hashlib
import json
import time

S = 65536
E = 44 * S
ROOT = Path(__file__).resolve().parent
WITNESS = ROOT.parent / 'fee_identifiability_v1/actual_archive/ACTUAL_TERMINAL_WITNESSES.json'
WITNESS_SHA = '941e89785e0122e33ebce4c97f62dbb2bf1342dcfc3099445cbd3f3edaf8c86e'


def write(name, obj):
    p = ROOT / name
    p.write_text(json.dumps(obj, sort_keys=True, indent=2) + '\n')
    b = p.read_bytes()
    return {'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}


def scores(p, f, eta):
    u = [max(f - eta - 1, 0), max(f - eta, 0), max(f - eta + 1, 0)]
    return {
        0: -f - 5 * u[1],
        4: 1 - 2*p - f - 5*((1-p)*u[0] + p*u[2]),
        5: 2*p - 1 - f - 5*(p*u[0] + (1-p)*u[2]),
    }


def reference(P, fee, eta):
    if not (0 <= P <= S and 0 <= fee <= 2*S and 0 <= eta <= 2*S):
        return 7
    q = scores(F(P, S), F(fee, S), F(eta, S))
    twice_advantage = 2 * (max(q[4], q[5]) - q[0])
    if twice_advantage > F(44, S):
        return 5 if q[5] > q[4] else 4
    if twice_advantage < -F(44, S):
        return 0
    return 6


def core():
    ops = []
    def op(name, opcode, args=(), ty='u64', attrs=None):
        ops.append({'op': opcode, 'args': list(args), 'out': [{'name': name, 'type': ty}], 'attrs': attrs or {}})
        return name
    for name, value in [('zero', 0), ('two', 2), ('five', 5), ('put', 4), ('call', 5), ('abstain', 6), ('invalid', 7), ('scale', S), ('s2', 2*S), ('s3', 3*S), ('error', E)]:
        op(name, 'const', attrs={'value': value})
    op('p_ok', 'compare.le', ['p', 'scale'], 'bool')
    op('fee_ok', 'compare.le', ['fee', 's2'], 'bool')
    op('eta_ok', 'compare.le', ['eta', 's2'], 'bool')
    op('pe_ok', 'bool.and', ['p_ok', 'fee_ok'], 'bool')
    op('valid', 'bool.and', ['pe_ok', 'eta_ok'], 'bool')
    op('offset', 'int.add.wrap', ['fee', 's2'])
    op('z', 'int.sub.wrap', ['offset', 'eta'])
    for name, threshold in [('up', 'scale'), ('u0', 's2'), ('um', 's3')]:
        op(name+'_positive', 'compare.gt', ['z', threshold], 'bool')
        op(name+'_raw', 'int.sub.wrap', ['z', threshold])
        op(name, 'select', [name+'_positive', name+'_raw', 'zero'])
    op('d', 'int.sub.wrap', ['up', 'um'])
    op('sum_hinges', 'int.add.wrap', ['um', 'up'])
    op('twice_u0', 'int.add.wrap', ['u0', 'u0'])
    op('k', 'int.sub.wrap', ['sum_hinges', 'twice_u0'])
    op('p2', 'int.add.wrap', ['p', 'p'])
    op('call_side', 'compare.gt', ['p2', 'scale'], 'bool')
    op('abs_pos', 'int.sub.wrap', ['p2', 'scale'])
    op('abs_neg', 'int.sub.wrap', ['scale', 'p2'])
    op('a', 'select', ['call_side', 'abs_pos', 'abs_neg'])
    op('d5', 'int.mul.wrap', ['five', 'd'])
    op('coef', 'int.add.wrap', ['s2', 'd5'])
    op('left', 'int.mul.wrap', ['a', 'coef'])
    op('k5', 'int.mul.wrap', ['five', 'k'])
    op('right', 'int.mul.wrap', ['k5', 'scale'])
    op('right_margin', 'int.add.wrap', ['right', 'error'])
    op('left_margin', 'int.add.wrap', ['left', 'error'])
    op('trade_strict', 'compare.gt', ['left', 'right_margin'], 'bool')
    op('stop_strict', 'compare.gt', ['right', 'left_margin'], 'bool')
    op('direction', 'select', ['call_side', 'call', 'put'])
    op('nontrade', 'select', ['stop_strict', 'zero', 'abstain'])
    op('choice', 'select', ['trade_strict', 'direction', 'nontrade'])
    op('answer', 'select', ['valid', 'choice', 'invalid'])
    params = [{'name': x, 'type': 'u64'} for x in ['p', 'fee', 'eta']]
    return {'schema': 'hepta.hia.program.v6', 'module': 'terminal_ndu_q16', 'exports': ['gate'], 'functions': [{'name': 'gate', 'params': params, 'returns': ['u64'], 'effects': [], 'entry': 'entry', 'blocks': [{'id': 'entry', 'params': params, 'ops': ops, 'term': {'op': 'ret', 'values': ['answer']}}]}]}


def finite_core_model(program, arguments):
    """Independent local observation of the authored Core; not HIA admission."""
    values = dict(zip(['p', 'fee', 'eta'], arguments))
    mask = (1 << 64) - 1
    for row in program['functions'][0]['blocks'][0]['ops']:
        xs = [values[x] for x in row['args']]
        code = row['op']
        if code == 'const': y = row['attrs']['value']
        elif code == 'compare.le': y = xs[0] <= xs[1]
        elif code == 'compare.gt': y = xs[0] > xs[1]
        elif code == 'bool.and': y = xs[0] and xs[1]
        elif code == 'int.add.wrap': y = (xs[0]+xs[1]) & mask
        elif code == 'int.sub.wrap': y = (xs[0]-xs[1]) & mask
        elif code == 'int.mul.wrap': y = (xs[0]*xs[1]) & mask
        elif code == 'select': y = xs[1] if xs[0] else xs[2]
        else: raise ValueError(code)
        values[row['out'][0]['name']] = y
    return values['answer']


def main():
    if (ROOT/'SOURCE_FREEZE.json').exists():
        raise SystemExit('Frozen source/workload exists; no overwrite or replay.')
    started = time.process_time()
    raw = WITNESS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == WITNESS_SHA
    witness = json.loads(raw)
    program = core()
    assert len(program['functions'][0]['blocks'][0]['ops']) <= 64
    triples = list(product([0, 1, S//4, S//2-1, S//2, S//2+1, 3*S//4, S-1, S], [0, S//4, S, 2*S], [0, S//4, S-1, S, S+1, 2*S]))
    # Eight exact neighborhoods of the margin at f=eta=0; D=7a-5.
    for target in [-44*S, 44*S]:
        center = ((5*S*S+target)//(7*S)+S)//2
        triples.extend((center+j, 0, 0) for j in [-2, -1, 0, 1, 2])
    triples.extend([(S+1,0,0),(0,2*S+1,0),(0,0,2*S+1),((1<<64)-1,0,0),(0,(1<<64)-1,0),(0,0,(1<<64)-1),((1<<64)-1,)*3])
    actual = []
    for law in ['independent','learned']:
        row = witness[law]
        p = F(row['posterior']['exact'])
        eta = F(117,100)
        for item in row['paths']:
            fee = F(item['accumulated_edge_fee']['exact'])
            args = [int(p*S), int(fee*S), int(eta*S)]
            triples.append(tuple(args))
            q = scores(p, fee, eta)
            a = reference(*args)
            assert a in [0,4,5] and q[a] == max(q.values())
            assert len([v for v in q.values() if v == q[a]]) == 1
            actual.append({'law':law,'case':row['case'],'node':item['node'],'p':str(p),'fee':str(fee),'eta':str(eta),'arguments':args,'action':a,'exact_scores':{str(k):str(v) for k,v in q.items()},'source_witness_sha256':WITNESS_SHA,'posthoc_representational_witness_only':True})
    triples = list(dict.fromkeys(triples))
    assert len(triples) <= 512
    cases = []
    counts = {}
    for args in triples:
        expected = reference(*args)
        assert finite_core_model(program,args) == expected
        counts[str(expected)] = counts.get(str(expected),0)+1
        cases.append({'function':'gate','arguments':list(args),'expected':{'status':'returned','values':[expected]}})
    files = {}
    files['gate.hia.json'] = write('gate.hia.json',program)
    files['WORKLOAD.json'] = write('WORKLOAD.json',{'schema':'hepta.hia.agent.workload.v1','cases':cases,'repetitions':1,'warmup_iterations':0})
    files['ACTUAL_WITNESS_CASES.json'] = write('ACTUAL_WITNESS_CASES.json',actual)
    files['OBJECTIVE.json'] = write('OBJECTIVE.json',{'schema':'hepta.hia.agent.objective.v1','metric':'artifact_bytes','allow_unchanged':True,'min_improvement_ratio':0.0,'required_claims':['core_admission','encoding_check']})
    files['COST_POLICY.json'] = write('COST_POLICY.json',{'schema':'hepta.hia.agent.cost-policy.v1','expected_invocations':'0','external_costs':{'model_tokens':None,'model_wall_ns':None,'discovery_wall_ns':None},'external_costs_complete':False})
    files['PROTOCOL.json'] = write('PROTOCOL.json',{'schema':'hepta-wsp-terminal-hia-q16-v1','scope':'Terminal STOP/PUT/CALL fixed-eta risk sign gate; not a continuation value or an end-to-end quality estimate.','S':S,'lambda':5,'error_margin_numerator':E,'quantization':'Independent floors for p in [0,1], fee and eta in [0,2]. Error <=44/S in D; D/2 is actual advantage.','outputs':{'0':'strict STOP','4':'strict PUT','5':'strict CALL','6':'ABSTAIN; keep caller fallback','7':'invalid encoded domain'},'proof_boundary':'Live backend admits mul but the published independent Safe Core profile excludes multiplication. Native refinement is explicitly requested as a separate claim; unsupported/unknown cannot be promoted.','operation_count':len(program['functions'][0]['blocks'][0]['ops']),'frozen_workload_cases':len(cases),'native_comparison':'Same immutable admitted program as baseline and candidate; correctness qualification only; no speedup or net-benefit claim.','max_native_wall_ms':60000,'max_total_wall_ms':300000,'max_candidates':1,'max_memory_bytes':'268435456','new_model_calls':0,'new_gradient_updates':0,'new_policy_DP_calls':0,'production_adoption':False})
    b=Path(__file__).read_bytes();files['build.py']={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
    write('SOURCE_FREEZE.json',{'schema':'hepta-wsp-terminal-hia-source-freeze-v1','files':files,'frozen_before_native_execution':True})
    write('LOCAL_REFERENCE_QUALIFICATION.json',{'schema':'hepta-wsp-terminal-hia-finite-reference-v1','cases':len(cases),'counts':counts,'operations':len(program['functions'][0]['blocks'][0]['ops']),'CPU_seconds':time.process_time()-started,'native_calls':0,'HIA_admission_performed':False,'local_core_word_model_vs_direct_fraction_scores':True,'all_input_proof':False})
    print(json.dumps({'files':files,'cases':len(cases),'counts':counts,'operations':len(program['functions'][0]['blocks'][0]['ops'])}))


if __name__ == '__main__':
    main()
