"""One frozen, truth-assisted development search; no new holdout or deployment."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import hashlib
import json
import platform
import sys
import time
import traceback
import numpy as np
import scipy
import planner

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write('\n')


def validate_candidate(x, worlds, variable_map, theta, base, ctx, ActualPolicy, follow, protocol, output):
    assert np.isfinite(x).all()
    increment = np.asarray(x[:147]).reshape(3,49)
    updated = theta.copy(); updated[:3] += increment
    candidate = copy.deepcopy(base)
    candidate['network']['w2'] = updated[:, :48].tolist()
    candidate['network']['b2'] = updated[:, 48].tolist()
    encoded = follow.canonical(candidate).encode()
    reloaded = json.loads(encoded)
    recovered = ctx.head(reloaded)
    assert np.array_equal(recovered.view(np.uint64), updated.view(np.uint64))
    outside = copy.deepcopy(reloaded)
    outside['network']['w2'], outside['network']['b2'] = base['network']['w2'], base['network']['b2']
    assert outside == base and np.array_equal(recovered[3].view(np.uint64), theta[3].view(np.uint64))
    actual_delta = [F(float(a))-F(float(b)) for a,b in zip(recovered[:3].ravel(),theta[:3].ravel())]
    squared_norm = sum((d*d for d in actual_delta),F(0))
    box_pass = max(abs(d) for d in actual_delta) <= F(protocol['target_box'])
    cap_pass = squared_norm <= F(protocol['earlier_frobenius_cap'])**2
    model = ActualPolicy(reloaded)
    records, all_pass = [], box_pass and cap_pass and bool(np.isfinite(recovered).all())
    for world, variable in zip(worlds, variable_map):
        decisions, chosen_rows, gaps = [], [], []
        onehot_pass = True
        for state, (ids,z) in enumerate(zip(world['action_map'], variable['z'])):
            indicators = np.asarray(x[z])
            local_chosen = int(np.argmax(indicators))
            onehot = np.zeros(len(z)); onehot[local_chosen] = 1.
            onehot_pass &= bool(np.max(np.abs(indicators-onehot)) <= protocol['integer_interpretation_tolerance'])
            chosen_rows.append(ids[local_chosen])
            scores = np.asarray(model.predict(world['public'],world['states'][state])['q'])
            actual = int(np.argmax(np.where(world['masks'][state],scores,-np.inf)))
            decisions.append(actual)
            for other in ids:
                if other != actual and (actual in (1,2,3) or other in (1,2,3)):
                    gaps.append(F(float(scores[actual]))-F(float(scores[other])))
        values = {}
        for law, point in world['points'].items():
            local = [world['action_map'][i].index(a) for i,a in enumerate(decisions)]
            baseline_local = [world['action_map'][i].index(int(a)) for i,a in enumerate(world['baseline_actions'])]
            values[law] = follow.value_report(point, world['raw'][law], local, baseline_local, world['action_map'])
        mismatches = [i for i,(a,b) in enumerate(zip(decisions,chosen_rows)) if a != b]
        smallest = min(gaps) if gaps else None
        margin_pass = smallest is None or smallest >= F(protocol['actual_margin_gate'])
        world_pass = onehot_pass and not mismatches and margin_pass and all(v['all_state_negative_count']==0 for v in values.values())
        all_pass &= world_pass
        records.append(dict(world_id=world['public']['id'],states=len(decisions),onehot_interpretation_pass=onehot_pass,
            actual_vs_selected_mismatches=len(mismatches),mismatch_state_indices=mismatches[:20],
            actual_editable_margin_exact=None if smallest is None else str(smallest),
            actual_margin_gate_pass=margin_pass, full_original_forward=True,
            action_sha256=sha(np.asarray(decisions,dtype=np.int64).tobytes()),
            evaluations=values,exact_known_law_retention_pass=all(v['all_state_negative_count']==0 for v in values.values()),
            all_declared_gates_pass=bool(world_pass)))
    before, after = theta.ravel().view(np.uint64), recovered.ravel().view(np.uint64)
    patch = [dict(index=i,old_bits=f'{int(a):016x}',new_bits=f'{int(b):016x}')
             for i,(a,b) in enumerate(zip(before,after)) if a != b]
    write(output/'CANDIDATE_PATCH.json',dict(schema='public-fit53-head-word-program-v1',
        base_canonical_sha256=sha(follow.canonical(base).encode()),candidate_canonical_sha256=sha(encoded),
        permitted_support=list(range(147)),head_extent_words=196,records=patch,
        isolated_accepted_candidate=bool(all_pass),live_adoption=False))
    return dict(status='accepted_isolated_development' if all_pass else 'rejected',
        candidate_canonical_sha256=sha(encoded),changed_words=len(patch),
        target_coordinate_bound_pass=bool(box_pass),earlier_frobenius_cap_pass=bool(cap_pass),
        actual_delta_linf=float(max(abs(d) for d in actual_delta)),actual_delta_frobenius=float(squared_norm)**.5,
        actual_delta_squared_exact=str(squared_norm),outside_support_unchanged=True,
        original_complete_forward=True,all_declared_gates_pass=bool(all_pass),worlds=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--research-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    start_cpu, start_wall = time.process_time(), time.perf_counter()
    protocol_bytes = (HERE/'PROTOCOL_FROZEN.json').read_bytes()
    protocol = json.loads(protocol_bytes)
    stage = 'source_binding'
    try:
        for name, expected in protocol['code_sha256'].items():
            assert sha((HERE/name).read_bytes()) == expected, name
        assert np.__version__ == protocol['numpy'] and scipy.__version__ == protocol['scipy']
        assert list(sys.version_info[:2]) == protocol['python_major_minor']
        root = args.research_root.resolve()
        binding = protocol['source_binding']
        for name, expected in binding['research_files'].items():
            assert sha((root/name).read_bytes()) == expected, name
        historical = root/'fit53_historical/value_edit'
        for name, expected in binding['historical_files'].items():
            assert sha((historical/name).read_bytes()) == expected, name
        write(args.output/'RUN_STARTED.json', dict(schema='wsp25-one-known-law-search-v1',
              protocol_sha256=sha(protocol_bytes), utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              python=sys.version, platform=platform.platform(), numpy=np.__version__, scipy=scipy.__version__,
              source_identities_verified=True, new_holdout=False, full_checkpoint_uploaded=False))
        sys.path.insert(0, str(root/'guard_weight_compile'))
        import run_compile as compile_ref
        follow, audit = compile_ref.follow, compile_ref.audit
        original_bytes = (historical/'inputs/fit_53_A.json.gz').read_bytes()
        base = json.loads(gzip.decompress(original_bytes))
        base_canonical = follow.canonical(base).encode()
        assert sha(base_canonical) == protocol['baseline_canonical_sha256']
        ctx = audit.p.load_context(historical/'vendor/frozen_joint')
        ActualPolicy = compile_ref.actual_policy_class(ctx)
        schedules = {x['public']['id']: x['public'] for x in json.loads((root/'fresh_law_audit/FRESH_SCHEDULES.json').read_text())}
        previous = json.loads((root/'robust_law_followup/RESULTS.json').read_text())
        stage = 'already_exposed_world_feature_and_graph_preparation'
        worlds = [compile_ref.prepare_world(ctx, ActualPolicy, base, schedules[row['world_id']], row)
                  for row in previous['worlds']]
        assert len(worlds)==2 and {w['public']['id'] for w in worlds}==set(protocol['world_ids'])
        assert all(set(w['points'])=={'learned','independent'} for w in worlds)
        assert all(follow.canonical(w['states'][0])==follow.canonical(ctx.initial(w['public'])) for w in worlds)
        assert sum(len(w['states']) for w in worlds) == 1004
        assert all(w['baseline_arithmetic_action_mismatches'] == 0 for w in worlds)
        comparators = []
        for world in worlds:
            local = [world['action_map'][i].index(int(a)) for i, a in enumerate(world['baseline_actions'])]
            target = [world['action_map'][i].index(int(a)) for i, a in enumerate(world['target'])]
            world['baseline_values'] = {law: follow.exact_values(point, local) for law, point in world['points'].items()}
            comparators.append(dict(world_id=world['public']['id'],
                fixed_previous_guard={law: follow.value_report(point, world['raw'][law], target, local, world['action_map'])
                                      for law, point in world['points'].items()}))
        theta = ctx.head(base)
        problem = planner.prepare(worlds, theta[:3], F(protocol['search_box']), F(protocol['search_margin']))
        setup = dict(**problem['report'], baseline_canonical_sha256=sha(base_canonical),
                     features_sha256=[sha(w['H'].tobytes()) for w in worlds],
                     point_graph_sha256=[{law:follow.graph_digest(g) for law,g in w['points'].items()} for w in worlds],
                     preparation_cpu_seconds=time.process_time()-start_cpu,
                     preparation_wall_seconds=time.perf_counter()-start_wall)
        write(args.output/'PROBLEM.json', setup)
        print(json.dumps(dict(stage='prepared', **problem['report'])), flush=True)
        stage = 'sole_120_second_milp_search'
        result, solve = planner.solve(problem, protocol['solver_time_limit_seconds'])
        write(args.output/'SEARCH.json', solve)
        print(json.dumps(dict(stage='search_complete', **solve)), flush=True)
        validation = None
        if result.x is not None:
            stage = 'serialize_and_original_complete_forward_validation'
            validation = validate_candidate(result.x, worlds, problem['variable_map'],theta,base,
                                             ctx,ActualPolicy,follow,protocol,args.output)
        assert (historical/'inputs/fit_53_A.json.gz').read_bytes() == original_bytes
        report = dict(schema='wsp25-known-law-weight-planning-result-v1',status='completed_search',
            protocol_sha256=sha(protocol_bytes),problem=setup,search=solve,candidate=validation,
            fixed_previous_guard_comparator=comparators,source_model_unchanged=True,new_holdout=False,
            unknown_law_coverage=False,same_objective_gradient_comparison=False,
            formal_global_optimality_certificate=False,production_adoption=False,scientific_search_calls=1,
            total_cpu_seconds=time.process_time()-start_cpu,total_wall_seconds=time.perf_counter()-start_wall)
        write(args.output/'RESULTS.json',report)
        print(json.dumps(dict(status=report['status'],candidate=None if validation is None else validation['status'])),flush=True)
    except BaseException as error:
        write(args.output/'FAILURE.json',dict(status='failed_closed',stage=stage,error_type=type(error).__name__,
              message=str(error),traceback=traceback.format_exc(),protocol_sha256=sha(protocol_bytes),
              source_not_repaired=True,run_not_automatically_repeated=True))
        raise


if __name__ == '__main__':
    main()
