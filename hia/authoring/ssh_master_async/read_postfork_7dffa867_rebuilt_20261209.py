# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independently read the current-provider run, including original physical gates."""
from __future__ import annotations
import ast
from hashlib import sha256
import importlib
import json
from pathlib import Path
import types

PROGRAMS = (
    ('independent-owned-master-postfork-twelve', 'postfork-original-twelve', 12),
    ('independent-owned-master-postfork-thirtytwo', 'postfork-original-thirtytwo', 32),
    ('independent-owned-master-postfork-prefork-nine', 'postfork-original-nine', 9),
    ('independent-owned-master-postfork-nine', 'postfork-failed-nine', 9),
)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def guards(raw):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
            if isinstance(node, (ast.Assert, ast.Raise))
            or isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == 'require']


def inverse_program(original, derived, relation):
    """An independent full inverse; no PASS flag supplies original source bytes."""
    require(relation['schema'] == 'hepta.runtime.7dffa867_rebuilt_20261209-qualifier-source-relation.v1'
            and relation['original'] == pin(original) and relation['derived'] == pin(derived),
            'complete provider relation pins differ')
    text = derived.decode('utf-8')
    tail = relation['adapter_tail']
    require(type(tail) is str and tail and text.endswith(tail) and text.count(tail) == 1,
            'complete provider loader tail differs')
    text = text[:-len(tail)]
    for row in reversed(relation['changes']):
        require(set(row) == {'before', 'after', 'count'} and type(row['count']) is int
                and row['count'] > 0 and row['before'] != row['after']
                and text.count(row['after']) == row['count'], 'provider inverse replacement differs')
        text = text.replace(row['after'], row['before'])
    require(text.encode() == original and guards(derived) == guards(original),
            'complete original body or guard inverse differs')
    return {'original': pin(original), 'derived': pin(derived),
            'complete_original_inverse_exact': True, 'all_original_guard_nodes_exact': True}


def verify_program(api, kind, original, derived, relation):
    canonical_body, canonical_relation = api.derive(kind, original, compiler_profile=api.PROFILE_7D_REBUILT)
    require(derived == canonical_body and relation == canonical_relation,
            'provider used an unapproved compiler or loader transformation')
    return inverse_program(original, derived, relation)


def physical_module(provider, api, relative, name):
    path = provider.root / relative
    body = provider.capture(path)
    binding = json.loads(provider.binding_raw, object_pairs_hook=api.unique)
    require(pin(body) == binding['sources'][relative], 'independent reader source binding differs')
    provider.git_file(relative, body)
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(body, str(path), 'exec', dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), 'independent reader origin differs')
    return value


def inspect(provider, api):
    provider.recheck()
    context, driver = provider.context, provider.driver
    require(context is not None and driver is not None, 'actual current context was not admitted')
    require(context.compiler.runtime_tuple == provider.expected_runtime
            and context.args.runtime_commit == context.args.producer_commit
            and context.args.producer_commit == provider.expected_runtime['commit'],
            'qualification and independent reader use different actual source tuples')
    seen, relations = set(), []
    for row in provider.programs:
        kind = Path(row['original_source']).name
        require(kind in api.ORIGINALS and Path(row['original_source']) == provider.root / api.HERE / kind,
                'unbound physical original qualifier')
        original = provider.capture(Path(row['original_source']))
        require(pin(original) == api.expected(api.ORIGINALS[kind]), 'fixed complete old qualifier changed')
        derived, identity = api.physical(Path(row['physical_program']))
        require(identity == row['physical_identity'], 'executed provider program physical identity changed')
        relations.append({'physical_program': row['physical_program'],
                          **verify_program(api, kind, original, derived, row['relation'])})
        seen.add(kind)
    require(seen == set(api.ORIGINALS), 'complete original eight-program execution chain missing')
    report_path = context.args.output / 'POSTFORK_QUALIFICATION.json'
    report_raw = provider.capture(report_path)
    report = json.loads(report_raw, object_pairs_hook=api.unique)
    require(report['status'] == 'CURRENT_POSTFORK_SPAWN_CUSTODY_NATIVE_PASS'
            and report['original_domains'] == [12, 32, 9]
            and report['additional_postfork_cases'] == 9
            and report['actual_fresh_current_images'] == len(context.compiler.manifests) == 10
            and report['runtime'] == provider.expected_runtime
            and report['compiler'] == context.compiler.identity
            and report['source_binding'] == pin(provider.binding_raw)
            and report['original_outer_limit_seconds'] == 300
            and 0 <= report['qualified_elapsed_ns'] < 300_000_000_000,
            'complete current postfork qualification differs')
    require(all(report[key] is True for key in (
        'all_original_domains_rerun_on_successor', 'all_nine_actual_postfork_cases_qualified',
        'post_fork_exec_failure_qualified', 'retained_postfork_root_custody_qualified',
        'complete_buffers_terminal_reread', 'within_original_aggregate',
        'original_outer_limit_includes_all_prior_stages', 'original_inner_limits_unchanged')),
        'an original same-run qualification domain is missing')
    require(all(report[key] is False for key in (
        'original_program_body_changed', 'complete_master_async_integrated',
        'public_hub_integrated', 'production_activated', 'historical_pass_relabelled')),
        'a provider run incorrectly claims another qualification')
    old_profile = json.loads(provider.captured[provider.root / 'native/current_ssh_mux_d5e29598.json'],
                             object_pairs_hook=api.unique)
    preserved_images = {}
    for label in ('root', 'master', 'wire', 'control', 'group'):
        actual, prior = context.members[label], old_profile['members'][label]
        require(actual['image'] == prior['image'] and actual['source'] == prior['source'],
                'an unchanged original member image or source differs')
        manifest = json.loads(provider.capture(context.manifests[label]), object_pairs_hook=api.unique)
        image_path = context.manifests[label].parent / manifest['image']
        require(pin(provider.capture(image_path)) == prior['image'], 'actual original member image changed')
        preserved_images[label] = {'source': prior['source'], 'image': prior['image']}
    root_reader = physical_module(provider, api, api.HERE + '/read_root.py', 'compiler_7dffa867_rebuilt_20261209_terminal_root_reader')
    parent_reader = physical_module(provider, api, api.HERE + '/read_parent.py', 'compiler_7dffa867_rebuilt_20261209_terminal_parent_reader')
    reader = physical_module(provider, api, api.HERE + '/read_postfork.py', 'compiler_7dffa867_rebuilt_20261209_terminal_postfork_reader')
    trace = context.program('authoring/ssh_master_lifecycle/qualify_owner.py', builder=False)
    observed = {}
    for index, (key, label, count) in enumerate(PROGRAMS):
        provider.check_budget()
        args = (context, context.args.output / label, driver, root_reader, parent_reader, trace)
        if index == 0:
            result = reader.inspect_original(*args)
        elif index == 1:
            result = reader.inspect_additional(*args, context.program(key, builder=False))
        elif index == 2:
            result = reader.inspect_failed(*args, context.program(key, builder=False))
        else:
            result = reader.inspect_postfork(*args, context.program(key, builder=False))
        require(len(result['cases']) == count
                and [row['name'] for row in result['cases']] ==
                    [row['name'] for row in report[label + '_readback']['cases']],
                'complete original case inventory or physical readback differs')
        observed[label] = result
        provider.check_budget()
    admission = json.loads(provider.capture(provider.admission_path), object_pairs_hook=api.unique)
    require(pin(provider.capture(provider.admission_path)) == context.compiler.identity['admission'],
            'actual original compiler admission receipt changed')
    cold = provider.cold_report
    cold_rows = {row['id']: row for row in cold['phases']}
    require(len(cold_rows) == len(admission['original_physical_phase_readback']) == 60,
            'terminal compiler phase inventory differs')
    retained = importlib.import_module('tools.hia_native_cold_chain').retained_evidence_pin
    owner_reader = importlib.import_module('tools.export_hia_native_cold_bootstrap').owned_receipt
    terminal_phases, phase_seen = [], set()
    cold_root = provider.owner_path.parent
    for row in admission['original_physical_phase_readback']:
        provider.check_budget()
        name = row['id']
        require(name in cold_rows and name not in phase_seen, 'duplicate or unknown terminal cold phase')
        actual = {'id': name}
        for role, path in (('archive', cold_root / 'qualification' / (name + '.hiaqar')),
                           ('journal', cold_root / 'qualification' / name / 'evidence.hiaqj')):
            require(row[role]['path'] == str(path), 'terminal physical cold location changed')
            require(api.file_identity(path) == provider.evidence_identities[str(path)],
                    'admitted physical cold evidence identity changed')
            actual[role] = {'path': str(path), **retained(path)}
            require(actual[role] == row[role]
                    and actual[role]['sha256'] == cold_rows[name][role + '_sha256']
                    and api.file_identity(path) == provider.evidence_identities[str(path)],
                    'terminal physical cold archive or journal changed')
        phase_seen.add(name)
        terminal_phases.append(actual)
    require(phase_seen == set(cold_rows), 'terminal cold coverage differs')
    owner = owner_reader(provider.capture(provider.owner_path))
    require(owner == provider.owner, 'original process-owner receipt or actual terminal custody changed')
    provider.recheck()
    return {'schema': 'hepta.runtime.7dffa867_rebuilt_20261209-postfork-independent-readback.v1',
            'status': 'CURRENT_7DFFA867_REBUILT_20261209_ORIGINAL_53_AND_POSTFORK_9_READ_PASS',
            'runtime': provider.expected_runtime, 'compiler': context.compiler.identity,
            'qualification': pin(report_raw), 'complete_program_relations': relations,
            'original_domains': [12, 32, 9], 'additional_postfork_cases': 9,
            'actual_fresh_current_images': 10, 'original_image_guards': preserved_images,
            'physical_domain_readback': observed, 'terminal_physical_cold_phases': terminal_phases,
            'original_process_owner': owner, 'qualified_elapsed_ns': provider.check_budget(),
            'original_aggregate_seconds': 300, 'native_domain_replayed_from_actual_captures': True,
            'complete_master_async_integrated': False, 'public_hub_integrated': False,
            'production_activated': False, 'distribution_qualified': False,
            'historical_receipts_relabelled': False}
