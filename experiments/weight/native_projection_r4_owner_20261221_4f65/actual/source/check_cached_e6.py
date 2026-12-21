"""Pure JSON/SHA linkage for a saved rejection; no model decompression."""
import hashlib
import json
from pathlib import Path

VALUE_KEY = 'wsp601614-support1-actual-value-fixed177-20261220-v1'
UPSTREAM_KEY = 'wsp601614-q147-onecoord-family-original46686-20261220-v1'


def need(condition, label):
    if not condition:
        raise ValueError(label)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def same(saved, raw, label):
    need(type(saved) is dict and type(saved.get('bytes')) is int, label + ' pin shape')
    need({k: saved[k] for k in ('bytes', 'sha256')} == pin(raw), label)


def zero(value, label):
    need(type(value) is int and value == 0, label)


def check(input_root):
    """Return a cached binding verdict, never a new quality evaluation."""
    root = Path(input_root)
    pins = json.loads(Path(__file__).with_name('INPUT_PINS.json').read_bytes())
    raw = {name: (root / name).read_bytes() for name in pins}
    for name, expected in pins.items():
        same(expected, raw[name], 'frozen input ' + name)
    docs = {n: json.loads(b) for n, b in raw.items() if n.endswith('.json')}
    d = lambda name: docs[name + '.json']
    p, c, e = d('E6_EXECUTED_PROTOCOL'), d('E6_ORIGINAL_PROTOCOL'), d('E6_ORIGINAL_ENVELOPE')
    parent, terminal, r = d('E6_ORIGINAL_PROCESS_RECEIPT'), d('E6_ORIGINAL_TERMINAL'), d('E6_ORIGINAL_RESULT')
    b, domain, g = d('UPSTREAM_BINDING'), d('UPSTREAM_DOMAIN'), d('UPSTREAM_ORIGINAL46686')
    u, entry, up = d('UPSTREAM_RESULT'), d('UPSTREAM_ENTRY'), d('UPSTREAM_PARENT')
    er, ep, eu = d('ENDPOINT_RESULT'), d('ENDPOINT_PROTOCOL'), d('ENDPOINT_PARENT')
    need(p == c and raw['E6_EXECUTED_PROTOCOL.json'] != raw['E6_ORIGINAL_PROTOCOL.json'],
         'distinct raw protocols, identical parsed semantics')
    for saved, name, label in [(e['protocol_pin'], 'E6_EXECUTED_PROTOCOL.json', 'executed protocol'),
                              (parent['envelope'], 'E6_ORIGINAL_ENVELOPE.json', 'parent envelope'),
                              (parent['scientific_result'], 'E6_ORIGINAL_RESULT.json', 'parent result'),
                              (terminal['process_receipt'], 'E6_ORIGINAL_PROCESS_RECEIPT.json', 'terminal parent')]:
        same(saved, raw[name], label)
    need(all(x['scientific_key'] == VALUE_KEY for x in (p, e, parent, terminal, r)), 'one value key')
    need(all(parent[k] is True for k in ('success', 'scientific_completed', 'collection_complete',
         'worker_body_completed', 'all_pinned_bytes_unchanged_after', 'full_scientific_manifest_verified')),
         'complete parent observations')
    need(parent['timeout'] is False and parent['errors'] == [], 'clean parent terminal')
    zero(parent['child_exit_code'], 'parent child exit')
    zero(terminal['actual_child_exit_code'], 'terminal child exit')
    need(type(parent['child_launch_attempts']) is int and parent['child_launch_attempts'] == 1,
         'one historical child')
    need(terminal['success'] is True and terminal['repeat_forbidden'] is True
         and terminal['child_pid'] == parent['child_pid'], 'one completed child')
    s = p['support']
    need(s['law_names'] == ['independent', 'learned'] and s['worlds'] == 177 and s['states'] == 76984
         and s['all_exposed'] is True and s['Fresh6_read'] is False
         and s['law_is_candidate_own_claimed'] is False, 'fixed exposed177 two-law scope')
    need(e['source_pins'] == p['source_pins'], 'executed source pin table')
    links = {'binding': 'UPSTREAM_BINDING.json', 'checkpoint': 'E6_MODEL.json.gz',
             'domain': 'UPSTREAM_DOMAIN.json', 'entry': 'UPSTREAM_ENTRY.json',
             'original46686': 'UPSTREAM_ORIGINAL46686.json', 'parent': 'UPSTREAM_PARENT.json',
             'q147_f32': 'E6_Q147.f32le', 'q147_lift': 'E6_Q147.f64le', 'result': 'UPSTREAM_RESULT.json'}
    inputs = {x['path']: x for x in e['input_pins']}
    need(len(inputs) == len(e['input_pins']), 'unique envelope input paths')
    for role, name in links.items():
        item = p['candidate_inputs'][role]
        same(item, raw[name], 'candidate ' + role)
        need(inputs.get(item['path']) == item, 'executed envelope candidate ' + role)
    for obj in (r, b, u):
        same(obj['candidate'], raw['E6_MODEL.json.gz'], 'complete e6 gzip')
    same(b['stored_Q147'], raw['E6_Q147.f32le'], 'stored Q147')
    need(b['all_non_Q_fields_unchanged'] is True and b['actual_F32_to_F64_lift_word_checks'] == 147
         and b['stored_reloaded_head_word_checks'] == 196, 'historical binding observations')
    need(domain['stored_original_outer_box_passed'] is True and domain['stored_outer_failed_coordinates'] == []
         and domain['all_non_Q_fields_unchanged'] is True
         and domain['original_B49_bytes_unchanged_without_F32_assumption'] is True, 'domain observations')
    need(g['passed'] is True and g['original_parent_R4_pass'] is True
         and g['all_original_constraint_checks_including_radius'] == 46686
         and g['old_failed_indices'] == [] and g['new_failed_indices'] == [], 'original46686 pass')
    need(u['exact_original46686_passed'] is True and u['original_contract_and_parameter_domain_passed'] is True
         and u['scientific_completed'] is True, 'upstream completed pass')
    zero(u['exit_code'], 'upstream exit')
    same(entry['worker_result'], raw['UPSTREAM_RESULT.json'], 'entry worker result')
    need(entry['scientific_completed'] is True and entry['archive_complete'] is True, 'entry complete')
    zero(entry['worker_exit_code'], 'entry worker exit')
    need(all(x['scientific_key'] == UPSTREAM_KEY for x in (u, entry, up)), 'one upstream key')
    zero(up['child_exit_code'], 'upstream child exit')
    zero(up['parent_exit_code'], 'upstream parent exit')
    same(ep['shared_inputs']['e6_model'], raw['E6_MODEL.json.gz'], 'endpoint complete e6')
    need(eu['protocol_sha256'] == pin(raw['ENDPOINT_PROTOCOL.json'])['sha256'], 'endpoint protocol')
    same({x['name']: x for x in eu['artifacts']}['RESULT_PUBLIC.json'], raw['ENDPOINT_RESULT.json'], 'endpoint result')
    need(er['e6_all_old_protection_pass'] is True and er['original_R3_all_old_protection_pass'] is False
         and er['R3_unquantized_old_active_failures'] == 2, 'R3 historical two failures retained')
    return finish(raw, docs, r, parent)


def finish(raw, docs, r, parent):
    need(r['scientific_completed'] is True and r['finalization_complete'] is True
         and r['status'] == 'COMPLETE_FIXED177_SINGLE_CANDIDATE_DIAGNOSTIC'
         and r['support_cases'] == 177 and r['support_states'] == 76984, 'cached completion')
    predicates = r['original49_predicates']
    need(predicates['all_value_and_structure_predicates'] is True
         and len(predicates['original49_predicates_observed']) == 11
         and all(v is True for v in predicates['original49_predicates_observed'].values()), 'original49 pass')
    retention = r['stratified_summary']['full177_retention_vs_each_saved_endpoint']['reference_r3']
    need(retention == {'all177_roots_nondecreasing': False, 'all177_states_nondecreasing': False}, 'cached rejection')
    need(r['all_cases_already_exposed'] is True and r['Fresh6_read'] is False
         and r['provider_attestation'] is False and parent['provider_attestation'] is False
         and r['evaluation_law_claimed_candidate_own'] is False and r['new_deployment_admission'] is False,
         'scope and no new qualification')
    return dict(status='CACHED_FIXED177_BINDING_VERIFIED_REJECTION_RETAINED',
                complete_candidate_gzip=pin(raw['E6_MODEL.json.gz']),
                executed_protocol=pin(raw['E6_EXECUTED_PROTOCOL.json']),
                compatible_protocol=pin(raw['E6_ORIGINAL_PROTOCOL.json']),
                protocol_JSON_values_identical=True, protocol_raw_bytes_identical=False,
                original46686_passed=True, original49_predicates_passed=True,
                cached_full177_reference_r3=retention, cached_quality_admitted=False,
                restored_R3_not_newly_qualified=True, provider_attestation=False,
                all_worlds_exposed=True, candidate_own_law_claimed=False,
                new_quality_evaluations=0, model_JSON_decompressions=0, new_norms=0,
                new_native_calls=0, new_Actor_or_forward_calls=0, new_DP_calls=0,
                file_hash_checks=len(raw), metadata_JSON_parses=len(docs),
                input_pins={name: pin(data) for name, data in raw.items()})
