# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Constrained authority fixtures and complete 153-context packer derivation.

The ordinary public compiler still admits only its bound source graph. This
separate registry admits four fixed historical HIA fixtures and a packer that
it derives itself from nine actually registered current images. It never accepts
caller-supplied HIA bytes, source paths, compiler manifests or capability tables.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import types

import public_current_member_compiler as current

SELF = 'authoring/current_authority_g3/authority_sources.py'
INPUTS = 'authoring/current_authority_g3/RETAINED_INPUTS.json'
PROFILE = 'native/caller_owner_export_profile.json'
REFERENCE = 'tests/hia_native/public_authority_ci/owner-reference'
RETAINED = 'tests/hia_native/public_authority_ci/authority-retained'
PACKER = REFERENCE + '/native/caller_owner_export_packer.hepta'
OLD_PROFILE = REFERENCE + '/native/caller_owner_export_profile.json'
DERIVER = 'authoring/current_authority/qualify_packing.py'
DERIVER_PIN = {'bytes': 19751, 'sha256': '4d1e28db30710c881b374c97bf129e0d90db1eaee54b22aca175b1bc8ced2400'}
PROFILE_PIN = {'bytes': 4817, 'sha256': 'd6e87ba3ed72a1cd00b3332875b05c3f2268e97e96f761e80177f42d4be3904c'}
FIXTURES = {
    'serial-entropy': REFERENCE + '/tests/hia_native/scope_entropy_fixture.hepta',
    'cache-entropy': RETAINED + '/tests/hia_native/scope_entropy_fixture.hepta',
    'cache-hex': RETAINED + '/tests/hia_native/scope_hex_transport.hepta',
    'os-loader-probe': RETAINED + '/tests/hia_native/authority_loader_probe_packer.hepta',
}
SOURCE_BYTES = Path(__file__).read_bytes()
require, pin, read, encode = current.require, current.pin, current.read, current.encode


class Physical:
    def __init__(self, path):
        self.path = Path(path).absolute()
        self.identity = self.stamp()
        self.raw = read(self.path)
        require(self.stamp() == self.identity, 'authority source changed during capture')

    def stamp(self):
        info = self.path.lstat()
        return tuple(getattr(info, field) for field in
            ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))

    def recheck(self):
        require(self.stamp() == self.identity and read(self.path) == self.raw
                and self.stamp() == self.identity, 'authority source or output changed: ' + str(self.path))

    def record(self):
        self.recheck()
        return {'path': str(self.path), **pin(self.raw)}


def actual_git_file(root, commit, name, raw):
    entry = subprocess.check_output(['git', '--no-replace-objects', '-C', str(root),
        'ls-tree', '-z', commit, '--', ':(literal)' + name],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0'), timeout=30)
    require(entry.count(b'\0') == 1, 'one actual authority Git source required')
    meta, filename = entry[:-1].split(b'\t', 1)
    mode, kind, oid = meta.split()
    require(filename.decode() == name and kind == b'blob' and mode in (b'100644', b'100755')
            and hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid.decode()
            and stat.S_IMODE((root / name).stat().st_mode) == (0o755 if mode == b'100755' else 0o644),
            'complete authority source differs from actual Git')
    return {**pin(raw), 'git_blob': oid.decode(), 'mode': mode.decode()}


class AuthoritySources:
    def __init__(self, owner, output):
        require(type(owner) is current.CurrentPublicCompiler and owner._v2 is True,
                'authority source registry requires the admitted current G3 public owner')
        self.owner, self.captures, self.products = owner, {}, {}
        owner._recheck()
        self.runtime = owner.runtime
        self.output = Path(output).absolute()
        require(self.output.parent.resolve(strict=True) == self.output.parent and not self.output.exists()
                and not any(self.output.is_relative_to(root) for root in
                    (self.runtime, owner.hepta, owner._core.area, owner.public_root)),
                'fresh independent authority source output required')
        own = self.capture(SELF)
        require(own.raw == SOURCE_BYTES, 'executed authority source capture differs')
        contract = json.loads(self.capture(INPUTS).raw, object_pairs_hook=current.unique)
        require(contract['schema'] == 'hia.authority.retained-source-recovery.v1'
                and contract['source_commit'] == 'd8275b3f254b7124118fec6c701e1814ff723456'
                and contract['selected_files'] == len(contract['source_files']) == 51
                and contract['selected_bytes'] == 1314346
                and contract['original_profile_and_input_pins_all_exact'] is True
                and contract['native_executions'] == 0, 'complete selected original authority input contract differs')
        self.inputs = contract['source_files']
        for name in (*FIXTURES.values(), PACKER, OLD_PROFILE):
            self.original(name)
        profile_raw = self.capture(PROFILE).raw
        require(pin(profile_raw) == PROFILE_PIN, 'original current authority profile differs')
        self.original_profile = json.loads(profile_raw, object_pairs_hook=current.unique)
        require(len(self.original_profile['members']) == 9, 'complete nine-image capability table required')
        deriver = self.capture(DERIVER).raw
        require(pin(deriver) == DERIVER_PIN, 'complete original packer derivation author differs')
        nodes = [node for node in ast.parse(deriver).body
                 if isinstance(node, ast.FunctionDef) and node.name == 'derive_packer']
        require(len(nodes) == 1, 'one complete original packer derivation required')
        namespace = {'copy': copy, 'struct': struct, 'require': require, 'pin': pin}
        tree = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
        ast.fix_missing_locations(tree)
        exec(compile(tree, str(self.runtime / DERIVER), 'exec', dont_inherit=True), namespace)
        self.derive = namespace['derive_packer']
        self.deriver_function = pin(ast.get_source_segment(deriver.decode(), nodes[0]).encode())
        self.output.mkdir(mode=0o700)
        self.recheck()

    def capture(self, name):
        require(type(name) is str and not Path(name).is_absolute() and '..' not in Path(name).parts,
                'fixed relative authority input required')
        if name not in self.captures:
            captured = Physical(self.runtime / name)
            require(self.owner.binding['sources'].get(name) == pin(captured.raw),
                    'authority input is absent from the complete current source binding: ' + name)
            actual_git_file(self.runtime, self.owner.runtime_tuple['commit'], name, captured.raw)
            self.captures[name] = captured
        self.captures[name].recheck()
        return self.captures[name]

    def original(self, name):
        require(name in self.inputs, 'source is outside the fixed retained authority domain')
        captured = self.capture(name)
        expected = self.inputs[name]
        require(actual_git_file(self.runtime, self.owner.runtime_tuple['commit'], name, captured.raw) == expected,
                'complete original authority bytes, mode or Git blob differs: ' + name)
        return captured

    def recheck(self):
        # Physical source/product captures are checked on both sides of one
        # complete metadata admission. The owner checks all Runtime, compiler
        # and original producer bytes at both ends inside that call. There is
        # no owner flag, cached admission, deferred check or skipped product.
        captured_sources = tuple(self.captures.items())
        products = tuple((path, product, copy.deepcopy(product['metadata']), tuple(product['captures']))
                         for path, product in self.products.items())
        def physical():
            require(tuple(self.captures.items()) == captured_sources
                    and tuple(self.products) == tuple(row[0] for row in products),
                    'authority registry changed during complete recheck')
            for _, captured in captured_sources:
                captured.recheck()
            for path, product, metadata, captures in products:
                require(self.products[path] is product and product['metadata'] == metadata
                        and tuple(product['captures']) == captures,
                        'authority registration changed during complete recheck')
                for captured in captures:
                    captured.recheck()
        physical()
        admitted = self.owner.admit_members(tuple(path for path, _, _, _ in products))
        require(admitted == tuple(metadata for _, _, metadata, _ in products),
                'registered authority product changed')
        physical()

    def _compile(self, name, source, relation):
        self.recheck()
        source.recheck()
        manifest = self.owner._compile_admitted(name, source.path, source.raw, 'standard')
        metadata = self.owner.admit_member(manifest)
        record = self.owner.manifests[str(manifest)]
        require(record['schema'] == 'hepta.runtime.current-public-member.v2'
                and record['source'] == pin(source.raw)
                and record['complete_original_producer_directory_preserved'] is True
                and manifest.parent.parent == self.owner.public_root,
                'actual authority product did not retain the original current public registration')
        proof = {'schema': 'hepta.runtime.current-authority-derived-member.v1',
            'runtime_source': self.owner.runtime_tuple, 'compiler_custody': self.owner.bootstrap(),
            'source_relation': relation, 'source': pin(source.raw), 'image': record['image'],
            'public_manifest': record['public_manifest'], 'original_native_manifest': record['original_native_manifest'],
            'original_build_receipt': record['original_build_receipt'],
            'original_build_receipt_path': record['original_build_receipt_path'],
            'registered_current_source_entry': True, 'original_producer_directory_unchanged': True,
            'native_compilation_executed': True, 'native_target_executed': False, 'production_activated': False}
        path = self.output / (name + '.json')
        current.write(path, encode(proof))
        self.products[str(manifest)] = {'metadata': metadata,
            'captures': (source, Physical(path)), 'proof': proof}
        self.recheck()
        return manifest, proof

    def fixture(self, role):
        require(type(role) is str and role in FIXTURES, 'authority fixture role is not fixed and admitted')
        source = self.original(FIXTURES[role])
        relation = {'kind': 'complete-original-git-fixture', 'role': role,
            'original_path': FIXTURES[role], 'original': self.inputs[FIXTURES[role]],
            'whole_original_source_bytes_exact': True, 'source_rewritten': False}
        return self._compile('current-authority-' + role, source, relation)

    def candidate(self, manifests):
        self.recheck()
        require(type(manifests) in (tuple, list) and len(manifests) == 9
                and len(set(map(str, manifests))) == 9, 'exact nine registered authority images required')
        profile = copy.deepcopy(self.original_profile)
        for row, manifest in zip(profile['members'], manifests, strict=True):
            path = Path(manifest).absolute()
            metadata = self.owner.admit_member(path)
            record = self.owner.manifests[str(path)]
            source = self.capture(row['source'])
            require(record['source'] == pin(source.raw)
                    and metadata['source_sha256'] == row['source_sha256'] == pin(source.raw)['sha256']
                    and record['buffer_profile'] == 'standard'
                    and metadata['image_sha256'] == record['image']['sha256'],
                    'actual registered authority image order, source or capacity differs')
            row.update(image_sha256=record['image']['sha256'], image_bytes=record['image']['bytes'])
        del profile['compiler_sha256']
        descriptor = self.owner.bootstrap()
        profile.update(compiler_commit=self.owner.identity['commit'], compiler_custody=descriptor,
            compiler_custody_sha256=descriptor['pin']['sha256'], compiler_mode=current.CURRENT_MODE)
        restored = copy.deepcopy(profile)
        for prior, row in zip(self.original_profile['members'], restored['members'], strict=True):
            row.update(image_sha256=prior['image_sha256'], image_bytes=prior['image_bytes'])
        for key in ('compiler_custody', 'compiler_custody_sha256', 'compiler_mode'):
            del restored[key]
        for key in ('compiler_commit', 'compiler_sha256'):
            restored[key] = self.original_profile[key]
        require(encode(restored) == encode(self.original_profile), 'whole original authority capability inverse differs')
        self.recheck()
        return profile

    def packer(self, manifests):
        profile = self.candidate(manifests)
        source = self.original(PACKER)
        old_profile = json.loads(self.original(OLD_PROFILE).raw, object_pairs_hook=current.unique)
        generated, relation = self.derive(source.raw, old_profile, profile)
        require(relation['all_153_original_identity_contexts_checked'] is True
                and relation['whole_original_ast_inverse_exact'] is True
                and relation['mechanical_elf_adapter_unchanged'] is True,
                'whole original native packer inverse was not established')
        path = self.output / 'current_authority_packer.hepta'
        current.write(path, generated)
        relation = {**relation, 'kind': 'complete-original-153-context-packer',
            'current_profile': pin(encode(profile)), 'original_profile': pin(self.original(OLD_PROFILE).raw),
            'original_deriver': self.capture(DERIVER).record(), 'complete_deriver_function': self.deriver_function,
            'actual_nine_registered_images': [self.owner.manifests[str(Path(p).absolute())] for p in manifests]}
        manifest, record = self._compile('current-authority-candidate-packer', Physical(path), relation)
        require(self.candidate(manifests) == profile, 'authority images changed during packer compilation')
        return manifest, record, path, relation, profile

    @contextmanager
    def open(self, manifest):
        path = str(Path(manifest).absolute())
        require(path in self.products, 'authority product was not registered by this source owner')
        self.recheck()
        try:
            with self.owner.open_module(path) as module:
                yield module
        finally:
            self.recheck()
