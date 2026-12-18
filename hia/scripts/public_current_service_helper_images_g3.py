# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate current service-helper image identity from its retained semantics.

The old actor's frozen d3 image assertion remains in its original source. A
current construction uses an explicit image admission callback instead of that
one historical identity assertion. Every other assertion, refusal, timeout and
assembly edit remains byte-for-byte in the complete derived constructor.
Candidate qualification is private; ordinary construction requires a separately
source-bound image profile produced after all retained native gates pass.
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import re
import types

if "_captured_helper" in globals():
    helper = _captured_helper
else:
    import public_current_service_helper_g3 as helper
import public_current_member_compiler as current_api

SELF = "scripts/public_current_service_helper_images_g3.py"
ACTOR_LAYOUT = {"child": "host_health_probe_child", "admission": "ssh_request_admission",
                "core": "ssh_shared_owner", "io": "service_status_capture_io",
                "future": "ssh_capture_future"}
HELPER_LAYOUT = {name: "service_status_" + name for name in ("command", "controller", "observation")}
SOURCE_NAMES = {"native/" + name + ".hepta" for name in (*ACTOR_LAYOUT.values(), *HELPER_LAYOUT.values())}
CONSTRUCTION_INPUTS = {helper.RELATION, helper.ACTOR, helper.HELPER, helper.POLICY,
                       helper.OBSERVATION, *helper.COPIES, *helper.OTHER_INPUTS,
                       *helper.CURRENT_INPUTS}
IDENTITY_BEFORE = '''        if "qualified_image" in expected:
            assert PIN(image) == expected["qualified_image"], name
'''
IDENTITY_AFTER = '''        image_admission(builder, name, source, manifest, expected)
'''
SCOPE = {"component": "linux-service-status-helper", "public_route_qualified": False,
         "generic_ssh_transport_qualified": False, "darwin_qualified": False,
         "whole_public_graph_current": False}

require, pin, read = helper.require, helper.pin, helper.read

DRIVER_NAMES = frozenset(('current_consumer_admission.py', 'run_current_consumer.py',
                         'run_current_source_slot_bridge.py', 'test_current_consumer_bindings.py'))
DRIVER_MAP_SCHEMA = 'hepta.audit.current-G3-driver-source-map.v1'
DRIVER_CONTENT_SCHEMA = 'hepta.runtime.current-helper-driver-source-content.v1'
LINEAGE_SCHEMA = 'hepta.runtime.current-helper-compiler-lineage.v3'
PROFILE_SCHEMA = 'hepta.runtime.current-service-helper-image-profile.v3'


def driver_source_content(compiler, custody):
    """Project one verified local root; retain every source and physical owner.

    The admitted driver map includes its checkout root. That location belongs to
    the live compiler custody, whereas an immutable helper profile compares the
    same four driver programs in independently admitted checkouts. No other map
    or path field is normalized here.
    """
    core = compiler._core
    raw = core.context.driver_pins
    require(type(raw) is bytes and pin(raw) == custody.get('driver_source_map'),
            'current helper original driver source map pin differs')
    document = json.loads(raw, object_pairs_hook=current_api.unique)
    root = compiler.runtime / 'scripts/service_current_g3'
    require(root.is_absolute() and root.resolve(strict=True) == root
            and core.driver_root == root
            and type(document) is dict and set(document) == {'schema', 'root', 'files'}
            and document['schema'] == DRIVER_MAP_SCHEMA and document['root'] == str(root),
            'current helper driver source map root or schema differs')
    files = document['files']
    require(type(files) is dict and set(files) == DRIVER_NAMES
            and {name.removeprefix('service_current_g3/') for name in core.adapters
                 if name.startswith('service_current_g3/')} == DRIVER_NAMES,
            'complete current helper driver source domain required')
    captures = []
    for name in sorted(DRIVER_NAMES):
        relative = 'service_current_g3/' + name
        captured = core.adapters[relative]
        row = files[name]
        require(captured.path == root / name and type(captured.raw) is bytes
                and type(row) is dict and set(row) == {'bytes', 'sha256'}
                and type(row['bytes']) is int and row['bytes'] > 0
                and type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}', row['sha256'])
                and row == pin(captured.raw) == captured.pin
                and compiler.binding['sources'].get('scripts/' + relative) == row,
                'current helper captured driver source identity differs')
        captured.recheck()
        captures.append(captured)
    projected = {'schema': DRIVER_CONTENT_SCHEMA, 'original_schema': document['schema'],
                 'files': copy.deepcopy(files)}
    return projected, tuple(captures), raw


def compiler_identity(compiler):
    """Bind all admitted lineage content, keeping physical custody separately.

    Fresh slot packer invocations have different producer directories and report
    bytes. Their complete producer is re-admitted for each stage; this immutable
    profile identifies the same source, image and ABI across those invocations.
    The driver's exact local root is also checked against its original physical
    captures before the versioned source-content projection is used. Every other
    custody field remains in the normalized complete-content digest.
    """
    fields = helper.compiler_fields(compiler)
    descriptor = fields['compiler_custody']
    raw = current_api.read_pinned_record({'path': descriptor['record'], **descriptor['pin']})
    custody = json.loads(raw, object_pairs_hook=current_api.unique)
    require(custody == compiler._core.authority, 'actual complete helper compiler custody differs')
    value = copy.deepcopy(custody)
    slot = value.pop('slot_packer')
    require(set(slot) == {'source', 'compilation', 'image', 'slot_abi',
                         'actual_complete_image', 'native_compile_calls'}
            and slot['native_compile_calls'] == 6, 'complete helper slot packer identity differs')
    value['slot_packer'] = {key: slot[key] for key in
        ('source', 'image', 'slot_abi', 'actual_complete_image', 'native_compile_calls')}
    driver_content, driver_captures, driver_raw = driver_source_content(compiler, custody)
    value['driver_source_map'] = {'schema': DRIVER_CONTENT_SCHEMA,
                                  **pin(current_api.encode(driver_content))}

    def content(item):
        if type(item) is dict:
            if set(item) == {'path', 'bytes', 'sha256'}:
                # Admission already retained the entire physical record. Check
                # its bytes once more before omitting only its local pathname.
                current_api.read_pinned_record(item)
                return {key: item[key] for key in ('bytes', 'sha256')}
            return {key: content(value) for key, value in item.items()}
        if type(item) is list:
            return [content(value) for value in item]
        return item

    normalized = content(value)
    compiler._recheck()
    require(compiler._core.context.driver_pins == driver_raw
            and pin(driver_raw) == custody['driver_source_map'],
            'current helper original driver source map changed during projection')
    for captured in driver_captures:
        captured.recheck()
    return {'schema': LINEAGE_SCHEMA,
        'source': compiler.expected_hepta, 'mode': current_api.CURRENT_MODE,
        'complete_custody_content': pin(current_api.encode(normalized)),
        'driver_source_content_schema': DRIVER_CONTENT_SCHEMA,
        'driver_root_and_original_map_readmitted_per_use': True,
        'slot_packer_compilation_readmitted_per_stage': True,
        'physical_custody_retained_in_each_stage': True}


class StageAdmission:
    """Hold actual child captures until the parent's terminal publication."""
    def __init__(self, pair, path, raw, root, captured, record):
        self._pair, self._path, self._raw, self._root = pair, path, raw, root
        self._captured, self._record = dict(captured), copy.deepcopy(record)

    def recheck(self):
        self._pair.recheck()
        require(read(self._path) == self._raw
                and all(read(self._root / path) == value for path, value in self._captured.items()),
                'current helper stage changed before terminal publication')
        return copy.deepcopy(self._record)


def admit_stage(compiler, area, name, stage, *, candidate, captured):
    """Read the actual child custody and every complete native producer again."""
    require(name in ('actor', 'helper') and type(candidate) is bool,
            'explicit current helper stage domain required')
    area = Path(area).resolve(strict=True)
    stage_path = area / (name + ('.candidate-stage.json' if candidate else '.current-stage.json'))
    raw = read(stage_path)
    require(json.loads(raw, object_pairs_hook=current_api.unique) == stage,
            'complete current helper stage receipt changed')
    require(stage['schema'] == ('hepta.runtime.current-helper-candidate-stage.v2' if candidate else
                               'hepta.runtime.current-service-helper-stage.v2')
            and stage['status'] == ('CURRENT_CANDIDATE_NATIVE_PASS' if candidate else 'CURRENT_NATIVE_STAGE_PASS')
            and stage['stage'] == name,
            'complete current helper stage contract differs')
    names = {*helper.CURRENT_INPUTS, helper.RELATION, helper.ACTOR, helper.HELPER,
             helper.POLICY, helper.OBSERVATION, helper.EXECUTOR, *helper.COPIES, *helper.OTHER_INPUTS}
    if not candidate:
        names.add(stage['qualified_current_helper_image_profile']['path'])
    require(set(captured) == names
            and stage['source_inputs'] == {path: pin(value) for path, value in captured.items()}
            and all(pin(value) == compiler.binding['sources'].get(path)
                    and read(compiler.runtime / path) == value for path, value in captured.items()),
            'complete current helper stage source inputs differ')
    require(stage['compiler'] == compiler_identity(compiler)
            and stage['runtime_source'] == compiler.runtime_tuple
            and stage['source_binding'] == pin(compiler.binding_raw)
            and stage['compiler_mode'] == current_api.CURRENT_MODE
            and stage['compiler_custody_sha256'] == stage['compiler_custody']['pin']['sha256']
            and 'compiler_image_sha256' not in stage,
            'current helper stage compiler lineage differs')
    construction = area / (name + '-compiler')
    pair_api = helper.bound_module(compiler, helper.PAIRED_CUSTODY)
    pair_helper = types.SimpleNamespace(require=require, identity=pin, unique=current_api.unique)
    pair = pair_api.CompilerPair(compiler,
        {'compiler_custody': stage['compiler_custody'],
         'compiler_dependency': stage['compiler_dependency']},
        compiler._core.profile, compiler._core.profile_raw, construction,
        compiler._core.cold, pair_helper)
    # Capture every original output before reading its semantic result. The
    # terminal recheck must compare to these bytes, including raw rows read by
    # the separate qualifier rather than through pair.read().
    pair.retained.append(compiler._core.admission.EvidenceTree(
        area / name, compiler._core.context.selection))
    require(json.loads(pair.read(area / name / 'BUILD.json'), object_pairs_hook=current_api.unique)
            == stage['build'], 'complete original helper build record changed')
    records = stage['native_manifests' if candidate else 'current_native_manifests']
    layout = ACTOR_LAYOUT if name == 'actor' else HELPER_LAYOUT
    require(type(records) is dict and len(records) == len(layout)
            and stage['fresh_module_compiles'] == len(layout)
            and set(stage['build']['members']) == set(layout),
            'complete current helper stage image domain differs')
    admitted = {}
    for path_name, record in records.items():
        path = Path(path_name)
        require(path.is_absolute() and path.name == 'current-public.manifest.json'
                and path.parent.parent == construction / 'public-members'
                and record['schema'] == 'hepta.runtime.current-public-member.v2'
                and record['name'] == path.parent.name
                and record['runtime_source'] == compiler.runtime_tuple
                and record['compiler_dependency'] == stage['compiler_dependency']
                and record['buffer_profile'] == 'history.v1'
                and record['native_compilation_executed'] is True
                and record['native_behavior_executed'] is False
                and record['complete_original_producer_directory_preserved'] is True,
                'current helper stage public producer ownership differs')
        for flag in ('all_seven_original_profiles_preserved',
                     'complete_original_compilation_manifest_inverse_exact'):
            require(record[flag] is True, 'current helper original compilation relation differs')
        require(record['public_behavior_qualified'] is False
                and record['whole_public_graph_current'] is False,
                'helper member cannot claim the public graph')
        public_raw = pair.read_record(record['public_manifest'])
        require(record['public_manifest']['path'] == str(path)
                and json.loads(pair.read(path.parent / 'CURRENT_PUBLIC_MEMBER.json'),
                               object_pairs_hook=current_api.unique) == record,
                'registered current helper projection changed')
        public = json.loads(public_raw, object_pairs_hook=current_api.unique)
        original_path = Path(record['original_native_manifest']['path'])
        require(original_path.parent.parent == construction / 'modules-build'
                and original_path.name == 'manifest.json'
                and original_path.parent.name == record['name']
                and record['original_build_receipt_path'] == str(original_path.parent / 'build.json'),
                'current helper original producer directory differs')
        original_raw = pair.read_record(record['original_native_manifest'])
        original = json.loads(original_raw, object_pairs_hook=current_api.unique)
        require(public == current_api.project_manifest(original, 'history.v1'),
                'complete helper public projection differs from its original')
        for key in ('source', 'image'):
            value = public[key]
            require(type(value) is str and Path(value).name == value and value not in ('', '.', '..'),
                    'current helper manifest member escaped')
        source = pair.read(path.parent / public['source'])
        image = pair.read(path.parent / public['image'])
        require(pair.read(original_path.parent / original['source']) == source
                and pair.read(original_path.parent / original['image']) == image
                and pin(source) == record['source'] and pin(image) == record['image']
                and public['source_sha256'] == pin(source)['sha256']
                and public['image_sha256'] == pin(image)['sha256'],
                'current helper public source or image copy differs')
        summary = current_api.admit_current_manifest(original, pair.descriptor,
            compiler.expected_hepta, compiler._core.sources)
        require(summary == record['producer_admission'], 'current helper original producer summary differs')
        producer = pair.admit_inner(original, image)
        if original['producer_path'] == 'recursive-bool-g3':
            projection = producer.get('complete_original_source_projection', {})
            require(projection.get('schema') == 'hepta.runtime.paired-complete-source-projection-readback.v1'
                    and projection.get('original_source') == pin(source)
                    and projection.get('whole_original_source_inverse_exact') is True
                    and projection.get('consumer_input_byte_exact') is True
                    and projection.get('complete_physical_directory_retained') is True
                    and projection.get('new_native_calls') == 0,
                    'complete original helper source projection must be readmitted')
        build_ref = {'path': record['original_build_receipt_path'], **record['original_build_receipt']}
        native_build = json.loads(pair.read_record(build_ref), object_pairs_hook=current_api.unique)
        require(native_build['compiler_dependency'] == stage['compiler_dependency']
                and native_build['producer_receipts'] == original['producer_receipts']
                and native_build['target_executed'] is False
                and native_build['whole_runtime_replaced'] is False,
                'current helper complete original build owner differs')
        matches = [label for label, stem in layout.items()
                   if pin(read(compiler.runtime / 'native' / (stem + '.hepta'))) == pin(source)]
        require(len(matches) == 1 and matches[0] not in admitted,
                'current helper source domain is incomplete or duplicated')
        label = matches[0]
        bound_source = 'native/' + layout[label] + '.hepta'
        require(compiler.binding['sources'].get(bound_source) == pin(source)
                and stage['build']['members'][label]['source'] == pin(source)
                and stage['build']['members'][label]['image'] == pin(image)
                and stage['build']['members'][label]['manifest'] == pin(public_raw)
                and pair.read(area / name / (label + '.bin')) == image,
                'current helper stage member table differs')
        admitted[label] = {'source': pin(source), 'image': pin(image),
                          'original_build_receipt': build_ref, 'manifest': record['public_manifest']}
    require(set(admitted) == set(layout), 'complete current helper stage sources required')
    binary = area / name / ('service-probe-actor.so' if name == 'actor' else 'service-status-helper')
    require(stage['build']['library' if name == 'actor' else 'helper'] == pin(pair.read(binary)),
            'current helper linked artifact differs from its original build')
    if name == 'helper':
        results = {}
        for key in ('policy', 'observation', 'actual'):
            row = stage['qualifications'][key]
            path = area / name / key / 'RESULT.json'
            require(row['path'] == str(path), 'current helper native qualification path differs')
            actual = pair.read_record({field: row[field] for field in ('path', 'bytes', 'sha256')})
            require(json.loads(actual, object_pairs_hook=current_api.unique) == row['result'],
                    'complete current helper native qualification result changed')
            results[key] = row['result']
        qualifications(results)
        executable = pair.read(area / name / 'service-status-helper')
        require(results['actual']['pins']['helper'] == pin(executable)['sha256'],
                'current helper qualifications used another executable')
        validator = helper.bound_module(compiler, helper.RAW_QUALIFIER)
        require(validator.validate_qualifications(area / name, expected_helper_pin=pin(executable))
                == stage['qualifications'], 'complete original helper raw qualification rows differ')
        policy, observation = results['policy'], results['observation']
        require(policy['command_manifest'] == admitted['command']['manifest']['sha256']
                and policy['controller_manifest'] == admitted['controller']['manifest']['sha256']
                and observation['manifest_sha256'] == admitted['observation']['manifest']['sha256']
                and observation['native_image_sha256'] == admitted['observation']['image']['sha256']
                and observation['source_sha256'] == admitted['observation']['source']['sha256'],
                'original helper qualifications used another admitted image')
    pair.recheck()
    require(read(stage_path) == raw
            and all(read(compiler.runtime / path) == value for path, value in captured.items()),
            'current helper stage changed during full producer admission')
    return StageAdmission(pair, stage_path, raw, compiler.runtime, captured,
        {'stage': name, 'complete_original_producers_readmitted': True,
         'compiler_custody': pair.descriptor, 'images': admitted, 'new_native_calls': 0})


def current_actor(root):
    """Derive only the explicit current-image admission, with a complete inverse."""
    original, proof = helper.derive(root, helper.ACTOR)
    changes = [{"before": "def construct(args, builder):\n",
                "after": "def construct(args, builder, image_admission):\n", "count": 1},
               {"before": IDENTITY_BEFORE, "after": IDENTITY_AFTER, "count": 1}]
    source = original
    for row in changes:
        require(source.count(row["before"]) == row["count"], "current image admission context differs")
        source = source.replace(row["before"], row["after"])
    inverse = source
    for row in reversed(changes):
        require(inverse.count(row["after"]) == row["count"], "current image admission inverse differs")
        inverse = inverse.replace(row["after"], row["before"])
    require(inverse == original, "whole actor image admission inverse differs")
    prior_asserts = helper.guard_nodes(original, ast.Assert)
    historical = helper.guard_nodes(IDENTITY_BEFORE.strip(), ast.Assert)
    require(len(historical) == 1 and prior_asserts.count(historical[0]) == 1,
            "exact historical image identity assertion differs")
    remaining = list(prior_asserts)
    remaining.remove(historical[0])
    require(remaining == helper.guard_nodes(source, ast.Assert)
            and helper.guard_nodes(original, ast.Raise) == helper.guard_nodes(source, ast.Raise),
            "current image admission changed an original semantic guard")
    module = types.ModuleType("_current_service_image_actor")
    module.__file__ = str(Path(root) / helper.ACTOR)
    exec(compile(source, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module, {"base": proof, "prior": pin(original.encode()), "current": pin(source.encode()),
        "changes": changes, "whole_original_source_inverse_exact": True,
        "historical_image_identity_assertions_replaced": 1,
        "historical_image_identity_assertions_executed_for_current": False,
        "all_other_assert_and_raise_nodes_exact": True}


def actual_member(compiler, source, manifest):
    """Check the real owner's registered compile, full loader and source custody."""
    from public_current_member_compiler import CurrentPublicCompiler
    require(type(compiler) is CurrentPublicCompiler and compiler._v2 is True,
            "actual current G3 compiler required for helper image")
    compiler._recheck()
    source, manifest = Path(source).resolve(strict=True), Path(manifest).resolve(strict=True)
    require(source.is_relative_to(compiler.runtime), "helper image source is outside Runtime")
    name = source.relative_to(compiler.runtime).as_posix()
    require(name in SOURCE_NAMES and name in compiler.binding["sources"], "unknown current service helper source")
    require(str(manifest) in compiler.manifests, "helper image has no actual current compile")
    record = compiler.manifests[str(manifest)]
    admitted = helper.bound_module(compiler, helper.CURRENT_CUSTODY).admit_member(compiler, manifest)
    # This applies the original complete source/image/sealing/capacity loader.
    loaded = compiler.open_module(manifest)
    require(loaded.metadata == admitted.metadata and loaded.metadata["buffer_profile"] == "history.v1"
            and record["source"] == pin(read(source)) == compiler.binding["sources"][name]
            and record["native_compilation_executed"] is True
            and record["compiler_dependency"] == compiler.identity
            and record["runtime_source"] == compiler.runtime_tuple,
            "current helper member source, compiler or capacity differs")
    return {"path": name, "source": record["source"], "image": record["image"],
            "manifest": record["public_manifest"], "compile_receipt": record["original_build_receipt"],
            "current_member_custody": admitted.custody}


def qualifications(rows):
    """Require the complete original service-only qualification domain."""
    require(set(rows) == {"policy", "observation", "actual"}, "complete helper qualifications required")
    policy, observation, actual = (rows[name] for name in ("policy", "observation", "actual"))
    require(policy.get("cases") == 328 and policy.get("exact") is True
            and policy.get("native_image_executed") is True and policy.get("semantic_fallback") is False,
            "all 328 original current helper policy cases must pass")
    require(observation.get("exact_original_observations") == 490 and observation.get("admission_controls") == 36
            and observation.get("passed") is True and observation.get("native_image_executed") is True
            and observation.get("semantic_python_fallback") is False
            and observation.get("original_sha256") == helper.REFERENCE_PIN["sha256"],
            "all original current helper observations and controls must pass")
    require(actual.get("original_differentials") == 12 and actual.get("invalid_requests") == 4
            and actual.get("all_exact_values") is True and actual.get("all_exact_canonical") is True
            and actual.get("actual_systemctl_executed") is True and actual.get("dynamic_capture") is True
            and actual.get("application_capture_byte_cap") is None
            and actual.get("native_image_executed") is True and actual.get("semantic_python_fallback") is False
            and actual.get("pins", {}).get("original") == helper.REFERENCE_PIN["sha256"],
            "all original current helper actual differentials must pass")
    for name in ("cancellation", "output_owner_closed"):
        row = actual.get(name, {})
        require(row.get("original_child_gone") is True and row.get("native_return") == 130,
                "current helper original child lifecycle differs: " + name)
    require(all(row.get("public_route_qualified") is False for row in rows.values()),
            "service helper evidence cannot claim the public route")
    return {"policy_cases": 328, "observation_cases": 490, "admission_controls": 36,
            "original_differentials": 12, "invalid_requests": 4,
            "cancellation_and_output_owner_close_reap": True,
            "original_native_qualification_bodies_executed": True,
            "original_stage_deadlines_seconds": [600, 600]}


def load_profile(root, compiler, name):
    """Admit a fixed source-bound profile, never a provisional candidate receipt."""
    root = Path(root).resolve(strict=True)
    require(type(name) is str and re.fullmatch(r"native/current_service_helper_[a-z0-9_]+\.json", name),
            "explicit named current service helper profile required")
    compiler._recheck()
    require({SELF, name, *CONSTRUCTION_INPUTS} <= compiler.binding["sources"].keys(),
            "complete current helper image profile inputs are not source-bound")
    raw = read(root / name)
    require(pin(raw) == compiler.binding["sources"][name]
            and pin(read(root / SELF)) == compiler.binding["sources"][SELF],
            "current helper image profile source differs")
    from public_current_member_compiler import unique
    profile = json.loads(raw, object_pairs_hook=unique)
    require(profile.get("schema") == PROFILE_SCHEMA
            and profile.get("scope") == SCOPE
            and profile.get("compiler") == compiler_identity(compiler)
            and profile.get("image_admission_source") == pin(read(root / SELF)),
            "qualified current helper compiler or scope differs")
    inputs = {path: pin(read(root / path)) for path in CONSTRUCTION_INPUTS}
    require(profile.get("construction_inputs") == inputs
            and all(value == compiler.binding["sources"][path] for path, value in inputs.items()),
            "current helper original construction input differs")
    old, current = profile.get("original", {}), profile.get("current", {})
    require(old.get("helper") == helper.HELPER_PIN and set(old.get("images", {})) == SOURCE_NAMES
            and set(current.get("images", {})) == SOURCE_NAMES,
            "complete original and current helper image domains differ")
    for path in SOURCE_NAMES:
        require(old["images"][path]["source"] == current["images"][path]["source"] == inputs[path],
                "current helper source is different from its original qualification")
    require(profile.get("qualification") == qualifications(profile.get("qualification_results", {})),
            "complete current helper qualification summary differs")
    require(profile["qualification_results"]["actual"]["pins"]["helper"] == current["helper"]["sha256"],
            "qualified current executable differs from actual lifecycle evidence")
    return profile, {"path": name, **pin(raw)}


def admitted_callback(compiler, profile):
    def admit(builder, name, source, manifest, expected):
        require(builder is compiler and Path(source).stem == name,
                "current service image compiler or source name differs")
        row = actual_member(compiler, source, manifest)
        current = profile["current"]["images"][row["path"]]
        original = profile["original"]["images"][row["path"]]
        require(row["source"] == current["source"] and row["image"] == current["image"],
                "current service helper image differs from its qualified profile")
        if "qualified_image" in expected:
            require(expected["qualified_image"] == original["image"],
                    "historical service helper image identity changed")
        return row
    return admit
