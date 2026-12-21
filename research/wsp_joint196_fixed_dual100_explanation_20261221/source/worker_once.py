"""One fixed 100-row explanation. Never searches a support or computes a policy."""
from pathlib import Path
import collections
import hashlib
import json
import os
import resource
import sys
import time
import traceback

from dual100_runtime import ROOT, EVENT, need, bootstrap, child_setup, Budget, source_checks, pin
from dual100_inputs import SelectedInputs, ref_bytes
from dual100_core import explain, encoded, canonical

class Writer:
    def __init__(self, path, resources):
        path.mkdir(mode=0o700)
        self.path, self.limits, self.total, self.files = path, resources, 0, {}
    def write(self, name, value, final=False):
        need('/' not in name and name not in self.files, 'exclusive fixed output')
        raw = canonical(value)
        need(len(raw) <= self.limits['single_file_bytes']
             and self.total + len(raw) <= self.limits['total_output_bytes']-(0 if final else 1048576), 'fixed output byte cap and terminal reserve')
        with (self.path / name).open('xb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        self.total += len(raw)
        identity = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        self.files[name] = identity
        return identity

def run(expected):
    wall0, cpu0 = time.monotonic(), time.process_time()
    p = bootstrap(expected)
    child_setup(p)
    budget = Budget(p, wall0)
    writer = Writer(ROOT / 'run', p['resources'])
    counts = collections.defaultdict(int)
    result = {'event': EVENT, 'status': 'FAILED', 'scope': 'one previously verified 100-row fixed-action exclusion witness'}
    code = 2
    try:
        need(p['scientific_operations'] == {'optimizer': 0, 'Actor': 0, 'hidden_or_head_forward': 0,
             'value_DP': 0, 'occupancy_DP': 0, 'new_advantage_evaluation': 0,
             'RNG': 0, 'new_parameters': 0, 'support_search': 0}, 'fixed zero-operation scope')
        selected = SelectedInputs(p, counts, budget)
        entries = selected.entries()
        answer = explain(entries, counts, budget)
        state_rows = [state['info'] for _, state in sorted(selected.states.items())]
        aliases = selected.selected_aliases()
        mapped = []
        for e in entries:
            mapped.append({k: e[k] for k in ('row_index', 'row_id', 'world', 'state', 'desired', 'other', 'domain')}
                          | {'multiplier': encoded(e['multiplier']), 'rhs': encoded(e['rhs']),
                             'terms': [[i, encoded(a)] for i, a in e['terms']]})
        support_pin = writer.write('ORIGINAL_SUPPORT_AND_INPUT_MAPPING.private.json', {
            'source_proof': p['original_references']['original_proof'], 'rows': mapped, 'selected_states': state_rows,
            'selected_complete_input_aliases': aliases,
            'full_input_bytes_compared': True, 'all_177_state_alias_analysis_repeated': False})
        groups_pin = writer.write('FIXED_SUPPORT_GROUP_EXPLANATION.private.json', answer)
        selected.check_inputs('input_byte_pins_after')
        for row in p['original_references'].values():
            budget(); ref_bytes(row); counts['original_references_rechecked'] += 1
        counts['source_pins_after'] = source_checks(p)
        pin(Path(sys.executable).resolve(), p['runtime_python'])
        limits = p['count_limits']
        for key, upper in limits.items():
            need(counts[key] <= upper, 'fixed arithmetic upper bound: ' + key)
        need(counts['input_byte_pins_before'] == counts['input_byte_pins_after'] == 548
             and counts['original_support_rows_mapped'] == 100
             and counts['global_coefficient_identities_checked'] == 149
             and counts['partition_coefficient_identities_checked'] == 745, 'complete original support and partition checks')
        budget(final=True)
        by_domain = dict(collections.Counter(e['domain'] for e in entries))
        result.update(status='COMPLETE', passed=True,
            original_support_size=100, original_support_unchanged=True,
            original_global_identity='sum y_i D_i = e_eta; sum y_i b_i = 0; y_i >= 0',
            support_by_domain=by_domain,
            selected_states=len(selected.states), selected_worlds=len(selected.worlds),
            selected_complete_input_groups=len(aliases),
            conflicting_actions_in_selected_complete_input_groups=sum(a['conflicting_desired_actions'] for a in aliases),
            partitions=answer['partitions'], representatives_descriptive_only=answer['representatives_descriptive_only'],
            complete_mapping=support_pin, complete_group_explanation=groups_pin,
            exact_group_representation='domain vectors expanded; other groups are lossless original-row/original-multiplier sums with canonical exact vector digests',
            no_single_group_witness_does_not_exclude_other_witnesses=True,
            no_minimal_core_or_new_support_claim=True, not_a_safe_union_or_root_value_impossibility=True,
            source_pins_after=counts['source_pins_after'], input_pins_before_after=548)
        code = 0
    except BaseException as exc:
        result.update(passed=False, failure_type=type(exc).__name__, failure=str(exc),
                      traceback=traceback.format_exc(limit=16))
    result.update(counts=dict(counts), scientific_operations=p['scientific_operations'],
        wall_seconds=time.monotonic()-wall0, own_CPU_seconds=time.process_time()-cpu0,
        observed_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
        cost_scope='worker self through final source/input/runtime and RSS/wall acceptance; excludes final receipt serialization/fsync/print',
        artifacts_before_result=dict(writer.files), output_bytes_before_result=writer.total)
    pin_result = writer.write('RESULT.json', result, final=True)
    if code == 0:
        writer.write('COMPLETE.json', {'event': EVENT, 'result': pin_result, 'protocol_sha256': expected}, final=True)
    print(json.dumps({'event': EVENT, 'status': result['status'], 'result': pin_result}, sort_keys=True), flush=True)
    return code

if __name__ == '__main__':
    need(len(sys.argv) == 2, 'one frozen protocol hash argument')
    raise SystemExit(run(sys.argv[1]))

