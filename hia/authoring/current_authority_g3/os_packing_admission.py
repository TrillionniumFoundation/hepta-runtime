# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Re-admit a complete preceding G3 packing owner before original OS execution.

The selected report is an explicit input, never a report accepted because its
observed digest was copied into a constant. The existing bound CompilerPair
reader reopens the original cold/G3 producers, every source projection and both
compiler custody records. Nine capability images and their derived packer are
separate, complete domains; the packer is never silently dropped from admission.
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import re
import types

import public_current_member_compiler as current

PAIR = 'scripts/public_current_paired_audit.py'
PAIR_PIN = {'bytes': 30681, 'sha256': '855142284a8f782eb4fd92c4e47ff1e507a01e1dfcd459ed6b37dbd893f09af0'}
PACKING_STATUS = 'CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS'
PACKER_NAME = 'current-authority-candidate-packer'
REFERENCE = 'tests/hia_native/public_authority_ci/owner-reference'
RETAINED = 'tests/hia_native/public_authority_ci/authority-retained'
ORIGINAL = 'authoring/current_authority'
CURRENT = 'authoring/current_authority_g3'
require, pin, read, encode = current.require, current.pin, current.read, current.encode


def same(left, right):
    return encode(left) == encode(right)


def complete_result(report, driver, report_raw, expected_pin, runtime, producer_commit):
    """Validate the explicit terminal contract before any producer is admitted."""
    require(type(expected_pin) is dict and set(expected_pin) == {'bytes', 'sha256'}
            and type(expected_pin['bytes']) is int and expected_pin['bytes'] > 0
            and type(expected_pin['sha256']) is str
            and re.fullmatch('[0-9a-f]{64}', expected_pin['sha256'])
            and pin(report_raw) == expected_pin,
            'explicit preceding complete packing report differs')
    require(type(report) is dict and same(json.loads(report_raw, object_pairs_hook=current.unique), report)
            and report.get('schema') == 'hepta.runtime.current-authority-packing-candidate.v2'
            and report.get('status') == PACKING_STATUS and report.get('runtime_source') == runtime
            and report.get('qualification_author', {}).get('commit') == producer_commit
            and 'compiler_image' not in report and 'error' not in report,
            'preceding actual packing terminal or source identity differs')
    scope = {'candidate_images_qualified': False, 'serial_kernel_body_executed': True,
        'original_native_packer_mutations_executed': True, 'original_cache_tests_executed': False,
        'full_loader_transport_domain_executed': False, 'current_rust_replay_qualified': False,
        'public_route_qualified': False, 'production_activated': False}
    require(type(report.get('scope')) is dict and report['scope'].keys() == scope.keys()
            and all(report['scope'][key] is value for key, value in scope.items())
            and report.get('complete_original_kernel_body_executed') is True
            and report.get('historical_source_pins_reader_executed') is False,
            'preceding packing original domain or qualification scope differs')
    require(type(driver) is dict and driver.get('schema') == 'hepta.runtime.current-authority-g3-driver.v1'
            and driver.get('role') == 'packing' and driver.get('status') == 'PASS'
            and driver.get('original_qualification_status') == PACKING_STATUS
            and driver.get('runtime_source') == runtime
            and driver.get('compiler_custody') == report.get('compiler_custody')
            and driver.get('original_gates_reused') is True
            and driver.get('new_default_profile_published') is False
            and driver.get('production_activated') is False and 'error' not in driver,
            'preceding packing current driver did not complete its original gate')


def original_counts(raw):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == 'PACKER_COUNTS'
                     for target in node.targets)]
    require(len(nodes) == 1, 'complete original packer count declaration differs')
    result = ast.literal_eval(nodes[0].value)
    require(type(result) is dict and result and all(type(key) is str and type(value) is int
            and value >= 0 for key, value in result.items()), 'original packer count values differ')
    return result


def member_paths(folder, profile, records):
    require(type(records) is dict and len(records) == 10 and type(profile) is dict
            and type(profile.get('members')) is list and len(profile['members']) == 9,
            'all nine current capability images and their tenth packer are required')
    require(all(type(row) is dict and type(row.get('id')) is int and 0 <= row['id'] <= 8
                for row in profile['members']), 'original nine capability identifiers differ')
    paths = [Path(folder) / 'compiler/public-members' / ('current-authority-pack-member-' + str(row['id']))
             / 'current-public.manifest.json' for row in profile['members']]
    packer = Path(folder) / 'compiler/public-members' / PACKER_NAME / 'current-public.manifest.json'
    require(len(set(paths)) == 9 and set(records) == {*(str(path) for path in paths), str(packer)},
            'complete current packing record domain has extra, duplicate or missing members')
    return paths, packer


def native_results(report, kernel, process, mutations, counts):
    require(same(report['kernel'], kernel) and same(report['kernel_process'], process)
            and same(report['mutations'], mutations), 'original complete packing result files differ')
    require(kernel.get('status') == 'PASS' and type(kernel.get('original_rows')) is int
            and kernel['original_rows'] == 16 and type(kernel.get('requests')) is int
            and kernel['requests'] == 12
            and kernel.get('executable_sha256') == report['executable']['sha256'],
            'complete original sixteen-row twelve-request kernel domain differs')
    require(process.get('schema') == 'hepta.runtime.current-authority-process.v1'
            and process.get('label') == 'kernel'
            and process.get('transport') == 'fork-inherited-actual-current-native-owner'
            and type(process.get('returncode')) is int and process['returncode'] == 0
            and process.get('timed_out') is False and type(process.get('timeout_seconds')) is int
            and process['timeout_seconds'] == 60
            and process.get('owned_group_cleanup_attempted') is True
            and type(process.get('pid')) is int and process['pid'] > 0
            and process.get('pgid') == process['pid']
            and type(process.get('parent_pid')) is int and process['parent_pid'] > 0,
            'original packing kernel process ownership or sixty-second budget differs')
    active = {'native_packer_calls', 'valid_native_packs', 'capacity_refusals',
              'profile_refusals', 'image_pin_refusals'}
    require(active <= counts.keys() and type(mutations.get('tests_run')) is int
            and mutations['tests_run'] == 2 and type(mutations.get('counts')) is dict
            and all(type(value) is int for value in mutations['counts'].values())
            and mutations.get('counts') == {name: value if name in active else 0
                                           for name, value in counts.items()}
            and mutations.get('all_selected_original_method_asts_exact') is True
            and mutations.get('original_cache_test_methods_executed') is False,
            'complete original native packer mutation domain differs')


class PackingAdmission:
    def __init__(self, compiler, folder, report, report_raw, *, report_pin, producer_commit,
                 author, support, packing, replay):
        require(type(compiler) is current.CurrentPublicCompiler and compiler._v2 is True,
                'actual admitted current G3 public compiler required for OS qualification')
        self.compiler, self.folder = compiler, Path(folder).absolute()
        require(self.folder.resolve(strict=True) == self.folder
                and not self.folder.is_relative_to(compiler.area)
                and not compiler.area.is_relative_to(self.folder),
                'preceding packing evidence and fresh OS compiler must remain independent')
        compiler._recheck()
        report_path, driver_path = self.folder / 'QUALIFICATION.json', self.folder / 'CURRENT_G3_DRIVER.json'
        require(read(report_path) == report_raw, 'preceding original packing report changed')
        driver_raw = read(driver_path)
        driver = json.loads(driver_raw, object_pairs_hook=current.unique)
        complete_result(report, driver, report_raw, report_pin, compiler.runtime_tuple, producer_commit)
        require(report['source_binding'] == pin(compiler.binding_raw),
                'preceding packing complete Runtime source binding differs')
        pair_raw = read(compiler.runtime / PAIR)
        require(pin(pair_raw) == PAIR_PIN == compiler.binding['sources'].get(PAIR),
                'original complete paired producer reader differs')
        pair_api = types.ModuleType('_captured_original_os_compiler_pair')
        pair_api.__file__ = str(compiler.runtime / PAIR)
        exec(compile(pair_raw, pair_api.__file__, 'exec', dont_inherit=True), pair_api.__dict__)
        self.pair = pair_api.CompilerPair(compiler,
            {'compiler_custody': report['compiler_custody'], 'compiler_dependency': report['compiler']},
            compiler._core.profile, compiler._core.profile_raw, self.folder / 'compiler', compiler._core.cold,
            types.SimpleNamespace(require=require, identity=pin, unique=current.unique))
        pair = self.pair
        pair.retained.append(compiler._core.admission.EvidenceTree(self.folder, compiler._core.context.selection))
        require(pair.read(report_path) == report_raw and pair.read(driver_path) == driver_raw
                and pair.read(compiler.runtime / PAIR) == pair_raw,
                'preceding packing or paired reader changed during capture')
        self._verify_author(author, support, replay, producer_commit, driver, report)
        contract_raw = pair.read(author / ORIGINAL / 'PACK_INPUTS.json')
        contract = json.loads(contract_raw, object_pairs_hook=current.unique)
        require(contract['schema'] == 'hepta.runtime.current-authority-pack-inputs.v1'
                and same(report['original_inputs'], contract), 'complete original packing input domain differs')
        self.sources = {}
        for name, expected in contract['files'].items():
            require(support.git_file(compiler.runtime, compiler.runtime_tuple['commit'], name) == expected,
                    'whole original packing source differs: ' + name)
            raw = pair.read(compiler.runtime / name)
            require(pin(raw) == compiler.binding['sources'].get(name),
                    'original packing input is absent from the complete Runtime binding: ' + name)
            self.sources[name] = raw
        profile_raw = pair.read(self.folder / 'candidate-profile.json')
        profile = json.loads(profile_raw, object_pairs_hook=current.unique)
        records = report['members']
        paths, packer_path = member_paths(self.folder, profile, records)
        self.capability_members, self.products = {}, {}
        ordered = []
        for member, path in zip(profile['members'], paths, strict=True):
            require(str(path) in records and str(path) not in self.capability_members,
                    'actual current capability member is absent or duplicated')
            record = records[str(path)]
            expected_source = self.sources[member['source']]
            product = self._member(path, record, expected_source, report['compiler'])
            require(record['image'] == {'bytes': member['image_bytes'], 'sha256': member['image_sha256']}
                    and pin(expected_source)['sha256'] == member['source_sha256'],
                    'actual packed current source or image identity differs')
            self.capability_members[str(path)] = record
            self.products[str(path)] = product
            ordered.append(record)
        require(set(records) == {*self.capability_members, str(packer_path)},
                'complete current packing record domain has extra or missing members')
        generated = pair.read(self.folder / 'source-registry/current_authority_packer.hepta')
        packer_record = records[str(packer_path)]
        self.products[str(packer_path)] = self._member(packer_path, packer_record, generated, report['compiler'])
        self._source_relation(profile, ordered, generated, report, packing)
        expected_proof = {'schema': 'hepta.runtime.current-authority-derived-member.v1',
            'runtime_source': compiler.runtime_tuple, 'compiler_custody': pair.descriptor,
            'source_relation': report['source_relation'], 'source': pin(generated), 'image': packer_record['image'],
            'public_manifest': packer_record['public_manifest'],
            'original_native_manifest': packer_record['original_native_manifest'],
            'original_build_receipt': packer_record['original_build_receipt'],
            'original_build_receipt_path': packer_record['original_build_receipt_path'],
            'registered_current_source_entry': True, 'original_producer_directory_unchanged': True,
            'native_compilation_executed': True, 'native_target_executed': False, 'production_activated': False}
        require(same(report['packer'], expected_proof)
                and same(json.loads(pair.read(self.folder / 'source-registry' / (PACKER_NAME + '.json')),
                                    object_pairs_hook=current.unique), expected_proof),
                'complete registered current native packer proof differs')
        kernel = json.loads(pair.read(self.folder / 'kernel/summary.json'), object_pairs_hook=current.unique)
        process = json.loads(pair.read(self.folder / 'kernel.process.json'), object_pairs_hook=current.unique)
        mutations = json.loads(pair.read(self.folder / 'PACKER_MUTATIONS.json'), object_pairs_hook=current.unique)
        counts = original_counts(self.sources[RETAINED + '/scripts/hia_native_authority_qualification.py'])
        native_results(report, kernel, process, mutations, counts)
        for stream in ('stdout', 'stderr'):
            require(pin(pair.read(self.folder / ('kernel.' + stream))) == process[stream],
                    'complete original native kernel stream differs')
        classes = [node for node in ast.parse(self.sources[RETAINED + '/tests/hia_native/test_authority_packer.py']).body
                   if isinstance(node, ast.ClassDef) and node.name == 'PackerTests']
        require(len(classes) == 1, 'complete original packer class differs')
        methods = ('invoke', 'test_native_valid_and_capacity_boundaries', 'test_native_exact_profile_and_actual_image_pins')
        raw_methods = self.sources[RETAINED + '/tests/hia_native/test_authority_packer.py'].decode()
        pins = {node.name: pin(ast.get_source_segment(raw_methods, node).encode()) for node in classes[0].body
                if isinstance(node, ast.FunctionDef) and node.name in methods}
        require(set(pins) == set(methods) and mutations['original_method_sources'] == pins,
                'whole original native mutation method sources differ')
        self._record = {'schema': 'hepta.runtime.current-authority-packing-readmission.v1',
            'report': {'path': str(report_path), **report_pin}, 'driver': {'path': str(driver_path), **pin(driver_raw)},
            'original_packing_producer_commit': producer_commit, 'runtime_source': compiler.runtime_tuple,
            'preceding_compiler_custody': pair.descriptor, 'fresh_os_compiler_custody': compiler.bootstrap(),
            'paired_reader': {'path': str(compiler.runtime / PAIR), **pin(pair_raw)},
            'capability_members': 9, 'packer_members': 1, 'products': self.products,
            'complete_original_producer_directories_readmitted': True,
            'complete_original_source_projection_readmitted': True,
            'complete_preceding_output_directory_retained': True,
            'original_packer_mutation_and_kernel_results_readmitted': True,
            'new_native_calls': 0, 'original_os_domain_executed': False,
            'public_route_qualified': False, 'whole_public_graph_current': False, 'production_activated': False}
        self._capability_snapshot = copy.deepcopy(self.capability_members)
        self.recheck()

    def _verify_author(self, author, support, replay, producer_commit, driver, report):
        pair = self.pair
        tree = support.git(author, 'rev-parse', producer_commit + '^{tree}').decode().strip()
        originals = ('README.md', 'INPUTS.json', 'qualify_images.py', 'qualify_packing.py', 'PACK_INPUTS.json')
        rows = {ORIGINAL + '/' + name: support.git_file(author, producer_commit, ORIGINAL + '/' + name)
                for name in originals}
        require(report['qualification_author'] == {'commit': producer_commit, 'tree': tree, 'files': rows},
                'preceding original packing author tuple or complete files differ')
        first = {key: value for key, value in rows.items() if key.rsplit('/', 1)[-1]
                 in ('README.md', 'INPUTS.json', 'qualify_images.py')}
        names = [CURRENT + '/run_authority.py', ORIGINAL + '/qualify_images.py', ORIGINAL + '/qualify_packing.py']
        current_rows = {name: support.git_file(author, producer_commit, name) for name in names}
        require(driver['qualification_author'] == {'commit': producer_commit, 'tree': tree,
                'files': first, 'current_driver_sources': current_rows},
                'preceding complete current packing driver source identity differs')
        relations = {}
        for name, role in (('qualify_images.py', 'serial'), ('qualify_packing.py', 'packing')):
            raw = pair.read(author / ORIGINAL / name)
            derived, proof = replay.derive(role, raw)
            require(pair.read(self.folder / ('executed-' + name)) == derived,
                    'preceding executed complete original qualifier differs')
            relations[name] = proof
        require(same(driver['source_relations'], relations)
                and driver['actual_public_compiler_source'] == support.git_file(
                    self.compiler.runtime, self.compiler.runtime_tuple['commit'],
                    'scripts/public_current_member_compiler.py'),
                'preceding current source relations or actual compiler source differ')
        for name in {*rows, *current_rows}:
            pair.read(author / name)

    def _member(self, path, record, expected_source, dependency):
        pair, compiler = self.pair, self.compiler
        construction = self.folder / 'compiler'
        require(record['schema'] == 'hepta.runtime.current-public-member.v2'
                and record['name'] == path.parent.name and path.parent.parent == construction / 'public-members'
                and record['runtime_source'] == compiler.runtime_tuple
                and record['compiler_dependency'] == dependency and record['buffer_profile'] == 'standard'
                and record['native_compilation_executed'] is True and record['native_behavior_executed'] is False
                and record['complete_original_producer_directory_preserved'] is True
                and record['all_seven_original_profiles_preserved'] is True
                and record['complete_original_compilation_manifest_inverse_exact'] is True
                and record['public_behavior_qualified'] is False and record['whole_public_graph_current'] is False,
                'preceding current public member ownership or profile differs')
        public_raw = pair.read_record(record['public_manifest'])
        require(record['public_manifest']['path'] == str(path)
                and same(json.loads(pair.read(path.parent / 'CURRENT_PUBLIC_MEMBER.json'),
                                    object_pairs_hook=current.unique), record),
                'preceding actual public member registration differs')
        original_path = Path(record['original_native_manifest']['path'])
        require(original_path.is_absolute() and original_path.name == 'manifest.json'
                and original_path.parent.name == path.parent.name
                and original_path.parent.parent == construction / 'modules-build'
                and record['original_build_receipt_path'] == str(original_path.parent / 'build.json'),
                'preceding complete original producer directory differs')
        original_raw = pair.read_record(record['original_native_manifest'])
        public = json.loads(public_raw, object_pairs_hook=current.unique)
        original = json.loads(original_raw, object_pairs_hook=current.unique)
        require(same(public, current.project_manifest(original, 'standard')),
                'preceding whole current public projection differs')
        for key in ('source', 'image'):
            name = public[key]
            require(type(name) is str and Path(name).name == name and name not in ('', '.', '..'),
                    'preceding public producer filename escaped')
        source, image = (pair.read(path.parent / public[key]) for key in ('source', 'image'))
        require(source == expected_source == pair.read(original_path.parent / original['source'])
                and image == pair.read(original_path.parent / original['image'])
                and pin(source) == record['source'] and pin(image) == record['image']
                and public['source_sha256'] == pin(source)['sha256']
                and public['image_sha256'] == pin(image)['sha256'],
                'preceding complete current source or image copy differs')
        summary = current.admit_current_manifest(original, pair.descriptor,
            compiler.expected_hepta, compiler._core.sources)
        require(same(summary, record['producer_admission']), 'preceding current producer summary differs')
        producer = pair.admit_inner(original, image)
        if original['producer_path'] == 'recursive-bool-g3':
            projection = producer.get('complete_original_source_projection', {})
            require(projection.get('original_source') == pin(source)
                    and projection.get('whole_original_source_inverse_exact') is True
                    and projection.get('consumer_input_byte_exact') is True
                    and projection.get('complete_physical_directory_retained') is True,
                    'preceding complete G3 original source projection differs')
        build = json.loads(pair.read_record({'path': record['original_build_receipt_path'],
                                            **record['original_build_receipt']}), object_pairs_hook=current.unique)
        require(build['compiler_dependency'] == dependency
                and build['producer_receipts'] == original['producer_receipts']
                and build['target_executed'] is False and build['whole_runtime_replaced'] is False,
                'preceding original native build ownership differs')
        return {'source': pin(source), 'image': pin(image), 'public_manifest': record['public_manifest'],
                'original_native_manifest': record['original_native_manifest'], 'producer': producer}

    def _source_relation(self, profile, records, generated, report, packing):
        pair, compiler = self.pair, self.compiler
        original_raw = self.sources['native/caller_owner_export_profile.json']
        original = json.loads(original_raw, object_pairs_hook=current.unique)
        wanted = copy.deepcopy(original)
        for member, record in zip(wanted['members'], records, strict=True):
            member.update(image_bytes=record['image']['bytes'], image_sha256=record['image']['sha256'])
        del wanted['compiler_sha256']
        wanted.update(compiler_commit=compiler.expected_hepta['commit'], compiler_custody=pair.descriptor,
            compiler_custody_sha256=pair.descriptor['pin']['sha256'], compiler_mode=current.CURRENT_MODE)
        require(same(wanted, profile), 'whole original capability table changed beyond current identities')
        prior_raw = self.sources[REFERENCE + '/native/caller_owner_export_profile.json']
        before = self.sources[REFERENCE + '/native/caller_owner_export_packer.hepta']
        derived, proof = packing.derive_packer(before, json.loads(prior_raw, object_pairs_hook=current.unique), profile)
        require(derived == generated, 'complete current HIA packer does not reproduce the original 153 contexts')
        deriver_path = compiler.runtime / ORIGINAL / 'qualify_packing.py'
        deriver = pair.read(deriver_path)
        nodes = [node for node in ast.parse(deriver).body
                 if isinstance(node, ast.FunctionDef) and node.name == 'derive_packer']
        require(len(nodes) == 1, 'complete original packer derivation function differs')
        relation = {**proof, 'kind': 'complete-original-153-context-packer',
            'current_profile': pin(encode(profile)), 'original_profile': pin(prior_raw),
            'original_deriver': {'path': str(deriver_path), **pin(deriver)},
            'complete_deriver_function': pin(ast.get_source_segment(deriver.decode(), nodes[0]).encode()),
            'actual_nine_registered_images': records}
        require(same(relation, report['source_relation'])
                and same(json.loads(pair.read(self.folder / 'PACKER_SOURCE_RELATION.json'),
                                    object_pairs_hook=current.unique), relation),
                'whole original native packer source relation differs')

    def recheck(self):
        self.pair.recheck()
        require(same(self.capability_members, self._capability_snapshot),
                'preceding nine capability inventory changed')
        return copy.deepcopy(self._record)
