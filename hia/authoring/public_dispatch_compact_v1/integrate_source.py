#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a named compact dispatcher and its complete retained source inverse."""
import argparse, ast, copy, hashlib, json, re, types
from pathlib import Path
HERE = 'authoring/public_dispatch_compact_v1/'
SELF = HERE + 'integrate_source.py'
RELATION = HERE + 'SOURCE_RELATION.json'
MANIFEST = HERE + 'retained/INPUTS.json'
MANIFEST_PIN = {'bytes': 2172, 'sha256': 'c004afdfae1f07c16498360611bd7ecf2a44aebe70e4fd2eeaeb7ea4797f518e'}
PRIOR_COMMIT = 'df909aed10a35349dcbf5d28bf6fa40c6a0fcb41'
PRIOR_TREE = '507fdc6dc9b4a84f82a072561fda9f45ce2331bc'
BASE_API = 'authoring/postfork_process_wait_v1/source_domain.py'
BASE_API_PIN = {'bytes': 20546, 'sha256': '863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31'}
BINDING = 'native/runtime_mcp_sources.json'
MAP = '.github/scripts/hia_runtime_public_source_relation.json'
OWNER = 'scripts/hia_native_public_source.py'
PREPARE = '.github/scripts/hia_native_prepare.py'
README = 'native/README.md'
MIGRATION = 'native/migration.json'
BUILDER = 'scripts/public_nine_build.py'
ENTRY = 'scripts/hia_native_runtime_mcp_build.py'
OLD_BUILD = 'scripts/public_process_wait_build.py'
BUILD = 'scripts/public_compact_dispatch_build.py'
OLD_REGISTRY = 'scripts/hia_native_process_wait_registry.py'
REGISTRY = 'scripts/hia_native_compact_dispatch_registry.py'
OLD_PROVIDER = 'authoring/postfork_process_wait_v1/current_compiler_provider.py'
PROVIDER = HERE + 'current_compiler_provider.py'
OLD_NATIVE_ENTRY = 'authoring/postfork_process_wait_v1/qualify_postfork_fc5e.py'
NATIVE_ENTRY = HERE + 'qualify_postfork_fc5e.py'
FRONTEND = 'native/public_dispatch_compact_frontend_v1.hepta'
COMPOSITION = HERE + 'frontend_composition.json'
FRONTEND_PIN = {'bytes': 415387, 'sha256': '2e1d10efd0a21dc8c3c58e00dda599435b6a8a4b6da72e3e3a29666703067a9f'}
WAIT = 'authoring/public_process_wait_v1/integrate_source.py'
RETAINED = (BINDING, MAP, OWNER, PREPARE, README, MIGRATION, BUILDER, ENTRY)
SOURCES = tuple(sorted((SELF, RELATION, MANIFEST, BUILD, REGISTRY, PROVIDER, NATIVE_ENTRY, FRONTEND, COMPOSITION, HERE + 'author.py', HERE + 'selector.pseudo', HERE + 'diagnose_native.py', HERE + 'source_domain.py', HERE + 'source_domain_controls.py', HERE + 'README.md', *(HERE + 'retained/' + name for name in RETAINED))))
CURRENT_COUNT = 2698 + len(SOURCES)
PROFILE = 'public-compact-dispatch-current-v1'
FALSE_FLAGS = ('native_qualified', 'complete_cold_qualified', 'installed_qualified', 'current_product_qualified', 'production_activated', 'historical_qualification_transferred', 'old_pins_changed')

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def api_at(root):
    path = Path(root) / BASE_API
    require(path.resolve(strict=True) == path and path.is_file() and (path.stat().st_nlink == 1), 'canonical retained source API required')
    raw = path.read_bytes()
    require(pin(raw) == BASE_API_PIN, 'complete retained source API differs')
    m = types.ModuleType('compact_retained_source_api')
    m.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), m.__dict__)
    require(m.__file__ == str(path), 'retained API moved its origin')
    return m

def retained(root, capture=None):
    api = api_at(root)
    take = (lambda name: api.read(root, name)) if capture is None else capture
    raw = take(MANIFEST)
    require(pin(raw) == MANIFEST_PIN, 'complete predecessor manifest differs')
    value = api.decode(raw)
    require(value == dict(schema='hepta.runtime.compact-dispatch-retained-source.v1', source_commit=PRIOR_COMMIT, source_tree=PRIOR_TREE, source_root='hia', files=value['files'], historical_qualification_transferred=False) and set(value['files']) == set(RETAINED), 'predecessor identity or domain differs')
    result = {}
    for name, expected in value['files'].items():
        body = take(HERE + 'retained/' + name)
        require(api.record(body) == expected, 'retained source differs: ' + name)
        result[name] = body
    require(len(api.decode(result[BINDING])['sources']) == 2698, 'retained source count differs')
    return result

def replace(raw, pairs):
    current = raw.decode()
    for before, after in pairs:
        require(before != after and current.count(before) == 1, 'source anchor differs: ' + before[:80])
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(pairs):
        require(inverse.count(after) == 1, 'inverse anchor differs')
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, 'whole original source inverse differs')
    return (current.encode(), dict(prior=pin(raw), current=pin(current.encode()), changes=pairs, whole_original_source_inverse_exact=True))

def guards(raw):
    return [ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw)) if isinstance(n, (ast.Assert, ast.Raise)) or (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and (n.func.id == 'require'))]

def selected_sources(root, capture, modules):
    api = api_at(root)
    baseline = api.decode(retained(root)[BINDING])['sources']
    old_wait = capture(Path(root) / WAIT)
    require(pin(old_wait) == baseline[WAIT], 'retained wait selection differs')
    wait = api.module(root, WAIT, old_wait)
    selected, previous = wait.selected_sources(root, capture, modules)
    original = capture(Path(root) / selected['frontend'])
    current = capture(Path(root) / FRONTEND)
    proof_raw = capture(Path(root) / COMPOSITION)
    proof = api.decode(proof_raw)
    require(pin(current) == FRONTEND_PIN == proof['source'] and proof['prior'] == pin(original) and (proof['generated_functions'] == ['f29', 'f103']) and ((proof['functions'], proof['blocks'], proof['operations']) == (104, 1518, 6800)) and all((proof.get(key, False) is False for key in FALSE_FLAGS)) and (proof['public_route_qualified'] is False), 'compact source or qualification scope differs')
    header, old_names, before = wait.function_parts(original)
    _, names, after = wait.function_parts(current)
    require(names == old_names + ['f103'] and all((after[name] == body for name, body in before.items() if name != 'f29')), 'another complete HIA function changed')
    require((header + ''.join((before[name] if name == 'f29' else after[name] for name in old_names))).encode() == original, 'complete HIA source inverse differs')
    require(len(re.findall(b'^block ', current, re.M)) == 1518 and len(re.findall(b'^  (?:v\\d+:\\w+|_) = ', current, re.M)) == 6800, 'physical HIA layout differs')
    for name, expected in proof['inputs'].items():
        require(pin(capture(Path(root) / name)) == expected, 'compact author input differs')
    require(pin(capture(Path(root) / proof['policy_source'])) == proof['policy'], 'compact policy differs')
    selected['frontend'] = FRONTEND
    return (selected, dict(retained_wait_source_relation=previous, compact_frontend=FRONTEND_PIN, composition=pin(proof_raw), whole_original_source_inverse_exact=True, original_process_image_entries=57, **dict.fromkeys(FALSE_FLAGS, False)))

def programs(root):
    api = api_at(root)
    old = retained(root)
    binding = api.decode(old[BINDING])['sources']
    generated, relations = ({}, {})

    def derive(name, origin, pairs):
        raw = old[origin] if origin in old else api.read(root, origin)
        if origin in binding:
            require(pin(raw) == binding[origin], 'retained program differs: ' + origin)
        result, proof = replace(raw, pairs)
        proof['prior_path'] = origin
        generated[name], relations[name] = (result, proof)
        return (raw, result)
    derive(BUILDER, BUILDER, [('from public_process_wait_build import (', 'from public_compact_dispatch_build import ('), ("('mcp', 'public_process_wait_frontend_v1', 'history.v1')", "('mcp', 'public_dispatch_compact_frontend_v1', 'history.v1')")])
    derive(ENTRY, ENTRY, [('"mcp": ("public_process_wait_frontend_v1", "history.v1")', '"mcp": ("public_dispatch_compact_frontend_v1", "history.v1")')])
    derive(BUILD, OLD_BUILD, [('"""Build the process-wait successor with the selected public compiler owner.', '"""Build the compact-dispatch successor with the selected public compiler owner.'), ('W = "authoring/public_process_wait_v1/"\n', 'W = "authoring/public_process_wait_v1/"\nD = "' + HERE + '"\n'), ('FRONTEND = "native/public_process_wait_frontend_v1.hepta"', 'FRONTEND = "' + FRONTEND + '"'), ('    capture(root / "scripts/public_process_wait_build.py")\n', '    capture(root / "scripts/public_process_wait_build.py")\n    capture(root / "' + BUILD + '")\n    capture(root / D / "integrate_source.py")\n'), ('    selection = module_at(root / W / "integrate_source.py")\n', '    selection = module_at(root / D / "integrate_source.py")\n'), ('"selected wait direct sources differ"', '"selected compact-dispatch direct sources differ"'), ('"schema": "hepta.runtime.current-public-process-wait-images.v1"', '"schema": "hepta.runtime.current-public-compact-dispatch-images.v1"')])
    derive(REGISTRY, OLD_REGISTRY, [('FRONTEND_COMPOSITION = "authoring/public_process_wait_v1/generated-components/public_process_wait_frontend_v1_composition.json"', 'FRONTEND_COMPOSITION = "' + COMPOSITION + '"'), ('"python3 -I -B scripts/hia_native_process_wait_registry.py --source ."', '"python3 -I -B scripts/hia_native_compact_dispatch_registry.py --source ."')])
    old_path = 'and _EXECUTED_PATH == self.root / ' + repr(OLD_PROVIDER)
    new_path = 'and _EXECUTED_PATH == self.root / ' + repr(PROVIDER)
    before, after = derive(PROVIDER, OLD_PROVIDER, [(old_path, new_path), ("name = '" + BASE_API + "'", "name = '" + HERE + "source_domain.py'"), ("'hepta.runtime.process-wait-postfork-binding-successor.v1'", "'hepta.runtime.compact-dispatch-postfork-binding-successor.v1'")])
    require(guards(after.decode().replace(new_path, old_path, 1)) == guards(before), 'retained provider guard changed')
    before, after = derive(NATIVE_ENTRY, OLD_NATIVE_ENTRY, [('SELF = ' + repr(OLD_NATIVE_ENTRY), 'SELF = ' + repr(NATIVE_ENTRY)), ("args.output.name + '-process-wait-fc5e-provider'", "args.output.name + '-compact-dispatch-fc5e-provider'"), ('args.runtime / ' + repr(OLD_PROVIDER), 'args.runtime / ' + repr(PROVIDER)), ("'hepta.runtime.process-wait-fc5e-postfork-qualification.v1'", "'hepta.runtime.compact-dispatch-fc5e-postfork-qualification.v1'"), ("'CURRENT_PROCESS_WAIT_FC5E_ORIGINAL_53_AND_POSTFORK_9_NATIVE_PASS'", "'CURRENT_COMPACT_DISPATCH_FC5E_ORIGINAL_53_AND_POSTFORK_9_NATIVE_PASS'")])
    require(guards(after) == guards(before), 'retained qualifier guard changed')
    return (generated, relations)

def expected_relation(root):
    api = api_at(root)
    generated, relations = programs(root)
    for name, body in generated.items():
        require(api.read(root, name) == body, 'physical program derivation differs: ' + name)
    require(pin(api.read(root, FRONTEND)) == FRONTEND_PIN, 'complete compact frontend differs')
    return dict(schema='hepta.runtime.compact-dispatch-default-source.v1', predecessor_commit=PRIOR_COMMIT, predecessor_tree=PRIOR_TREE, predecessor_source_count=2698, current_source_count=CURRENT_COUNT, new_source_paths=list(SOURCES), retained_manifest=MANIFEST_PIN, programs=relations, source_inputs={name: pin(api.read(root, name)) for name in SOURCES if name != RELATION}, frontend=FRONTEND_PIN, retained_function_count=102, original_limits=dict(functions=128, blocks=1536, operations=8192), current_layout=dict(functions=104, blocks=1518, operations=6800), original_case_domains=[12, 32, 9, 9], original_aggregate_seconds=300, original_cold_wall_seconds=180, source_registered_tools=39, source_unregistered_tools=97, **dict.fromkeys(FALSE_FLAGS, False))

def preparation(root, old, binding, mapping, owner, migration, registration):
    api = api_at(root)
    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != 'mode'}
    profile = dict(binding=full(binding), map=full(mapping), helper=full(owner))
    pins = {'native/migration_target.json': full(api.read(root, 'native/migration_target.json')), MIGRATION: full(migration)}
    anchor = 'NATIVE_PUBLIC_PROFILES = {\n'
    added = '    "' + PROFILE + '": ' + json.dumps(profile, indent=4).replace('\n', '\n    ') + ',\n'
    constant = 'MIGRATION_COMPACT_DISPATCH_PINS = ' + repr(pins) + '\nCOMPACT_DISPATCH_SOURCE_REGISTRATION = ' + repr(registration) + '\n'
    selection = '    process_wait = all(actual[name] == {**expected, "mode": 0o644}\n                           for name, expected in MIGRATION_PROCESS_WAIT_PINS.items())\n'
    return replace(old[PREPARE], [(anchor, anchor + added), ('RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n', constant + 'RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n'), (selection, selection + '    compact_dispatch = all(actual[name] == {**expected, "mode": 0o644}\n                               for name, expected in MIGRATION_COMPACT_DISPATCH_PINS.items())\n'), ('    require(sum((successor, closure, retained, host_processes, current_public, process_wait)) == 1,\n', '    require(sum((successor, closure, retained, host_processes, current_public, process_wait, compact_dispatch)) == 1,\n'), ('    if successor or closure or host_processes or current_public or process_wait:\n', '    if successor or closure or host_processes or current_public or process_wait or compact_dispatch:\n'), ('        if closure or host_processes or current_public or process_wait:\n', '        if closure or host_processes or current_public or process_wait or compact_dispatch:\n'), ('                PROCESS_WAIT_SOURCE_REGISTRATION if process_wait else\n', '                COMPACT_DISPATCH_SOURCE_REGISTRATION if compact_dispatch else\n                PROCESS_WAIT_SOURCE_REGISTRATION if process_wait else\n'), ('        "source_profile": ("public-process-wait-current-v1" if process_wait else\n', '        "source_profile": ("' + PROFILE + '" if compact_dispatch else\n                           "public-process-wait-current-v1" if process_wait else\n')])[0]

def generate(root, write=False):
    root = Path(root).resolve(strict=True)
    api = api_at(root)
    old = retained(root)

    def publish(name, raw):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(420)
        require(api.read(root, name) == raw, 'complete replay differs: ' + name)
    generated, relations = programs(root)
    for name, raw in generated.items():
        publish(name, raw)
    publish(RELATION, api.encode(expected_relation(root)))
    mapping = api.decode(old[MAP])
    mapping['builder_changes'].extend(relations[BUILDER]['changes'])
    mapping['current_builder'] = pin(generated[BUILDER])
    mapping['replacement_files'][ENTRY]['changes'].extend(relations[ENTRY]['changes'])
    mapping['replacement_files'][ENTRY]['current'] = pin(generated[ENTRY])
    for name in SOURCES:
        require(name not in mapping['additions'], 'attachment replaced old source')
        mapping['additions'][name] = api.record(api.read(root, name))
    mapping['native_implementation_additions'] = sorted((name for name in mapping['additions'] if name.startswith('native/') and Path(name).suffix not in {'.json', '.md', '.txt', '.pseudo'}))
    mapping_raw = api.encode(mapping)
    publish(MAP, mapping_raw)
    owner, _ = replace(old[OWNER], [('MAP_PIN = ' + repr(pin(old[MAP])) + '\n', 'MAP_PIN = ' + repr(pin(mapping_raw)) + '\n'), ('REGISTRY_CHECK = "' + OLD_REGISTRY + '"', 'REGISTRY_CHECK = "' + REGISTRY + '"')])
    publish(OWNER, owner)
    owner_module = api.module(root, OWNER)
    binding = owner_module.bind_sources(root)
    publish(BINDING, binding)
    current, prior = (api.decode(binding), api.decode(old[BINDING]))
    require(len(current['sources']) == CURRENT_COUNT, 'source count differs')
    registry = api.module(root, REGISTRY)
    registration = current['source_registration']
    previous = prior['source_registration']
    require({k: v for k, v in registration.items() if k not in ('frontend', 'frontend_identity')} == {k: v for k, v in previous.items() if k not in ('frontend', 'frontend_identity')} and registration['frontend'] == FRONTEND and (registration['frontend_identity'] == FRONTEND_PIN), 'route ownership, counts or qualification changed')
    migration = registry.migration_registration(api.decode(old[MIGRATION]), registration)
    migration_raw = api.encode(migration)
    publish(MIGRATION, migration_raw)
    documentation = old[README].decode()
    start = documentation.index(registry.BEGIN)
    end = documentation.index(registry.END) + len(registry.END)
    section = registry.readme_registration(registration, current['current_layout'], CURRENT_COUNT)
    publish(README, (documentation[:start] + section + documentation[end:]).encode())
    publish(PREPARE, preparation(root, old, binding, mapping_raw, owner, migration_raw, migration['current_source_registration']))
    inverse = copy.deepcopy(current)
    require(set(inverse['sources']) == set(prior['sources']) | set(SOURCES), 'source domain differs')
    for name in SOURCES:
        del inverse['sources'][name]
    for name in (BUILDER, ENTRY, OWNER, MAP):
        inverse['sources'][name] = pin(old[name])
    for name in ('source_registration', 'current_layout', 'public_hia_service_extension'):
        inverse[name] = prior[name]
    require(api.encode(inverse) == old[BINDING], 'complete 2698 binding inverse differs')
    require(owner_module.verify_current(root)['current_binding'] == pin(binding) and registry.verify_registry_documents(root) == registration, 'actual owner or registration differs')
    return dict(status='SOURCE_SUCCESSOR_REPLAY_PASS', current_source_count=CURRENT_COUNT, predecessor_source_count=2698, current_binding=pin(binding), source_map=pin(mapping_raw), source_owner=pin(owner), source_relation=pin(api.read(root, RELATION)), all_registered_routes_unchanged=True, whole_predecessor_inverse_exact=True, **dict.fromkeys(FALSE_FLAGS, False))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', required=True, type=Path)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--write', action='store_true')
    g.add_argument('--check', action='store_true')
    a = p.parse_args()
    print(json.dumps(generate(a.source, a.write), sort_keys=True, indent=2))
if __name__ == '__main__':
    main()
