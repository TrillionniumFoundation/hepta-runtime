"""Bind a single exposed-development search before execution; no fitting."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import datetime
import gzip
import hashlib
import json

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--research-root', type=Path, required=True)
    args = parser.parse_args()
    root = args.research_root.resolve()
    previous = json.loads((root/'fresh_compile_holdout_v3/PROTOCOL_V3_FROZEN.json').read_text())
    binding = previous['source_binding']
    binding['frozen_research_commit'] = '0bfce6fa40371d28adb6ab98288328a9e6ce95ff'
    for name, digest in binding['research_files'].items():
        assert sha((root/name).read_bytes()) == digest, name
    for name, digest in binding['historical_files'].items():
        assert sha((root/'fit53_historical/value_edit'/name).read_bytes()) == digest, name
    base = json.loads(gzip.decompress((root/'fit53_historical/value_edit/inputs/fit_53_A.json.gz').read_bytes()))
    # Same canonical JSON as the pinned artifact_io module, without importing
    # a policy or executing a model merely to freeze its identity.
    canonical = json.dumps(base, sort_keys=True, separators=(',',':'), allow_nan=False).encode()
    code = ('planner.py','run_planner.py','freeze_protocol.py','fetch_source_bundle.py')
    qualification = json.loads((HERE/'ENCODING_QUALIFICATION.json').read_text())
    assert qualification['status']=='pass'
    for name,digest in qualification['source_sha256'].items():
        assert sha((HERE/name).read_bytes()) == digest, name
    protocol = dict(schema='wsp25-frozen-known-law-weight-planning-v1',
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        user_date='2026-12-13 America/New_York',
        source_binding=binding, code_sha256={n:sha((HERE/n).read_bytes()) for n in code},
        baseline_canonical_sha256=sha(canonical),python_major_minor=[3,12],numpy='2.3.5',scipy='1.17.0',
        target_box=str(F(1,16)),search_box=str(F(1,16)-F(1,2**32)),
        world_ids=[row['world_id'] for row in json.loads((root/'robust_law_followup/RESULTS.json').read_text())['worlds']],
        analytic_pruning='strict exact optimistic action upper bound below baseline in any known law eliminates shared action; equality retained',
        search_margin=str(F(1,2**16)),actual_margin_gate=str(F(1,2**17)),
        earlier_frobenius_cap='1.006604115',integer_interpretation_tolerance=1e-6,
        solver_time_limit_seconds=120,scientific_search_call_budget=1,
        solver_node_limit=100000,relative_mip_gap_requested=0.,
        objective='maximize unweighted mean root value, two exposed worlds times two known point laws',
        candidate_support='first three rows of actual 4x49 head, 147 parameter words; Belief and all other data fixed',
        acceptance=['exact coordinate and Frobenius bounds after encoding',
            'all expected non-Q bytes unchanged','all selected actions match original complete serialized forward',
            'actual editable comparison margin at least 2^-17','exact complete values never below baseline at all 1004 states under both known laws'],
        data_role='post-exposure truth-assisted development; no new schedule, held-out law or live market observation',
        no_new_candidate_after_rejection=True,no_hyperparameter_search=True,no_candidate_repair=True,
        previous_guard_comparator='fixed existing action table; no optimizer warm start and no fallback relabeling',
        frozen_toy_qualification_sha256=sha((HERE/'ENCODING_QUALIFICATION.json').read_bytes()),
        exact_global_optimality_claim=False,same_objective_training_comparison=False,production_adoption=False)
    with (HERE/'PROTOCOL_FROZEN.json').open('x') as stream:
        json.dump(protocol,stream,indent=2,sort_keys=True);stream.write('\n')
    print(json.dumps(dict(status='frozen',sha256=sha((HERE/'PROTOCOL_FROZEN.json').read_bytes()),model_sha256=sha(canonical))))


if __name__=='__main__':
    main()
