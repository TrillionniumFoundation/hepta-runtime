#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Evaluate complete current authority evidence without execution authority.

Independent live compiler admission belongs to the collector. This explicit
offline reader re-evaluates the copied producers and original semantic bodies;
it cannot construct a compiler, map an image or normalize physical identities.
"""
from __future__ import annotations
import argparse
import ast
from collections import Counter
import contextvars
import copy
import gzip
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile
import threading
import tomllib
import traceback  # Complete captured qualifier imports must precede the guard.
import types

HERE = 'authoring/current_authority_g3'
ORIGINAL = 'authoring/current_authority'
REF = 'tests/hia_native/public_authority_ci/owner-reference'
RET = 'tests/hia_native/public_authority_ci/authority-retained'
CASE = 'tests/hia_native/caller_owner_export'
HELPERS = {
    'readonly_capsule.py': {'bytes': 20480, 'sha256': '563fb713874417dad71b454610c4ce577225f1e520fdf758073126c9dafe0ab3'},
    'readonly_cold_producers.py': {'bytes': 13164, 'sha256': '1d8166728737bb2bcbc274e464ce7d4b6668ee9b4aaf2643e0295b1bebe794b5'},
    'readonly_reader_programs.py': {'bytes': 17865, 'sha256': '9f950107c59aefe457ba794cd7564eb456ee703dc7b52b5dadb6bb5cebd10aa7'},
}
ACTIVE = contextvars.ContextVar('current_authority_offline_semantic_reader', default=None)


def require(ok, reason):
    if not ok: raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def captured(name, path, raw, *, registered=False, extra=None):
    require(type(raw) is bytes and raw, 'complete captured reader source required')
    require(not registered or name not in sys.modules, 'reader module name already owned: ' + name)
    value = types.ModuleType(name); value.__file__ = str(path)
    value.__dict__.update(extra or {})
    if registered: sys.modules[name] = value
    try: exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    except BaseException:
        if registered and sys.modules.get(name) is value: del sys.modules[name]
        raise
    return value


def functions(raw, names, namespace, filename):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name in names]
    require({node.name for node in nodes} == set(names) and len(nodes) == len(names),
            'all complete original semantic functions required')
    tree = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
    exec(compile(tree, filename, 'exec', dont_inherit=True), namespace)
    return {node.name: pin(ast.get_source_segment(raw.decode(), node).encode()) for node in nodes}


def derive(raw, edits, unchanged=()):
    text = raw.decode()
    for before, after in edits:
        require(before and after and text.count(before) == 1, 'one complete explicit reader boundary required')
        text = text.replace(before, after)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, 'complete reader inverse is ambiguous')
        inverse = inverse.replace(after, before)
    require(inverse.encode() == raw, 'complete original reader source inverse differs')
    if unchanged:
        def bodies(value):
            result={}
            for node in ast.parse(value).body:
                if isinstance(node,ast.FunctionDef):result.setdefault(node.name,[]).append(node)
            return result
        old,new=bodies(raw),bodies(text)
        for name in unchanged:
            require(len(old.get(name,()))==len(new.get(name,()))==1,
                    'one original semantic function required: '+name)
            require(ast.dump(old[name][0],include_attributes=False)==ast.dump(new[name][0],include_attributes=False),
                    'an unchanged original semantic function differs')
    return text.encode(), {'original': pin(raw), 'current': pin(text.encode()), 'edits': edits,
        'whole_original_byte_inverse_exact': True, 'complete_unchanged_functions': list(unchanged)}


def cold_directory_projection(raw):
    """Change only canonical POSIX ancestry selection; retain every read.

    CapturedPaths has already checked each original name with absolute().
    A directory boundary therefore needs one anchor and separator comparison,
    not a fresh Path and all its parents for every captured origin. In
    particular POSIX '/' and '//' remain distinct, as in the original Path
    predicate. No source, directory, byte or identity admission is cached.
    """
    before = '        names = sorted(name for name in self.by_origin if Path(name).is_relative_to(folder))\n'
    after = ('        base = str(folder)\n'
             '        prefix = base.rstrip("/") + "/"\n'
             '        names = sorted(name for name in self.by_origin\n'
             '            if name == base or (name.startswith(prefix)\n'
             '                and name.startswith("//") == base.startswith("//")))\n')
    projected, proof = derive(raw, [(before, after)])
    old, new = ast.parse(raw), ast.parse(projected)
    def selected(tree):
        classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'CapturedPaths']
        require(len(classes) == 1, 'one original captured-path reader required')
        methods = [n for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name == 'directory']
        require(len(methods) == 1, 'one original complete-directory method required')
        return classes[0], methods[0]
    old_class, old_method = selected(old)
    new_class, new_method = selected(new)
    proof.update(canonical_posix_membership_only=True,
        complete_directory_reads_unchanged=True, source_or_admission_cache=False,
        original_directory_ast_sha256=pin(ast.dump(old_method, include_attributes=False).encode())['sha256'],
        current_directory_ast_sha256=pin(ast.dump(new_method, include_attributes=False).encode())['sha256'])
    new_class.body[new_class.body.index(new_method)] = copy.deepcopy(old_method)
    require(ast.dump(old, include_attributes=False) == ast.dump(new, include_attributes=False),
            'directory projection changed another original reader body')
    return projected, proof


def capsule_membership_projection(raw):
    """Index the same complete immutable name domain; retain all file reads.

    Both data readers already retain their ordered membership tuple. Reusing
    a frozenset of those exact strings changes only name lookup complexity.
    It does not cache bytes, metadata, path resolution, a semantic result or
    an admission. Original entry/exit scans and every physical read remain.
    """
    edits = []
    declarations = (
        '        self.files, self.stamps = {}, {}\n',
        '        self.files, self.stamps, self.raw, self.semantic_reads = {}, {}, {}, {}\n',
    )
    for declaration in declarations:
        before = declaration + '        self.names = membership(self.root)\n'
        after = before + '        self._name_members = frozenset(self.names)\n'
        edits.append((before, after))
    guards = (
        '        require(threading.get_ident() == self.thread, "capsule reader belongs to another thread")\n',
        '        self.check()\n',
    )
    for guard in guards:
        before = (guard + '        name = relative(name)\n'
                  '        require(name in self.names, "file is outside the capsule")\n')
        after = before.replace('name in self.names', 'name in self._name_members')
        edits.append((before, after))
    projected, proof = derive(raw, edits)
    old, restored = ast.parse(raw), ast.parse(projected)
    for name in ('Capsule', '_SemanticView'):
        originals = [node for node in old.body if isinstance(node, ast.ClassDef) and node.name == name]
        candidates = [node for node in restored.body if isinstance(node, ast.ClassDef) and node.name == name]
        require(len(originals) == len(candidates) == 1,
                'one complete original capsule data reader required')
        for method in ('__init__', 'read'):
            before = [node for node in originals[0].body if isinstance(node, ast.FunctionDef) and node.name == method]
            after = [node for node in candidates[0].body if isinstance(node, ast.FunctionDef) and node.name == method]
            require(len(before) == len(after) == 1, 'one complete membership reader method required')
            candidates[0].body[candidates[0].body.index(after[0])] = copy.deepcopy(before[0])
    require(ast.dump(old, include_attributes=False) == ast.dump(restored, include_attributes=False),
            'membership index projection changed another original capsule function')
    proof.update(ordered_complete_membership_tuple_unchanged=True,
        immutable_name_index_only=True, complete_physical_reads_unchanged=True,
        canonical_path_checks_unchanged=True, complete_entry_exit_checks_unchanged=True,
        byte_metadata_or_admission_cache=False)
    return projected, proof


def authority_identity_projection(raw, packer, provenance):
    """Bind two identity declarations to the fully reconstructed cache cohort.

    The old cache test source updated its profile digest, but never called its
    separate composition reader. That reader's two other identity declarations
    still name the historical packer and provenance. Preserve that old source
    and every complete function; explicitly derive only these two constants
    from bytes already admitted by the complete twelve-producer cache reader.
    """
    require(type(packer) is bytes and packer and type(provenance) is bytes and provenance,
            'complete actual packer and provenance bytes required')
    tree=ast.parse(raw);edits=[]
    for name,value in (('PACKER_SHA',packer),('PROVENANCE_SHA',provenance)):
        declarations=[n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1
                      and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name]
        require(len(declarations)==1,'one complete original identity declaration required: '+name)
        old=ast.literal_eval(declarations[0].value)
        require(type(old) is str and re.fullmatch('[0-9a-f]{64}',old),
                'canonical original identity digest required')
        before=ast.get_source_segment(raw.decode(),declarations[0])
        after=name+' = '+json.dumps(pin(value)['sha256'])
        require(before!=after,'identity projection must declare an actual historical difference')
        edits.append((before,after))
    unchanged=tuple(n.name for n in tree.body if isinstance(n,ast.FunctionDef))
    projected,proof=derive(raw,edits,unchanged)
    proof.update(actual_complete_packer=pin(packer),actual_complete_provenance=pin(provenance),
                 source_view_bytes_unchanged=True,all_complete_original_function_asts_exact=True)
    return projected,proof


def entropy_fixture_projection(raw, source, image):
    """Select the already admitted full current fixture in the old reader."""
    require(type(source) is bytes and pin(source)['sha256'] ==
            'cf33465aa3e26fde3e7c28d092f566000d2e0e01eb824cfbc4bf8f9325b23675'
            and type(image) is bytes and 0 < len(image) <= 1 << 20,
            'complete original fixture source and admitted image required')
    edits = [
        ("image_sha = 'e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d' if index == 7 else profile['members'][index]['image_sha256']",
         "image_sha = " + repr(pin(image)['sha256']) + " if index == 7 else profile['members'][index]['image_sha256']"),
        ("require(row['image_bytes'] == 22396, 'direct native fixture image length differs')",
         "require(row['image_bytes'] == " + str(len(image)) + ", 'direct native fixture image length differs')")]
    names=tuple(n.name for n in ast.parse(raw).body
                if isinstance(n,ast.FunctionDef) and n.name!='direct_loaded_evidence')
    result,proof=derive(raw,edits,names)
    old=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=='direct_loaded_evidence')
    new=next(n for n in ast.parse(result).body if isinstance(n,ast.FunctionDef) and n.name=='direct_loaded_evidence')
    normalized=copy.deepcopy(new);changed=[]
    for node in ast.walk(normalized):
        if isinstance(node,ast.Constant) and type(node.value) is str and node.value==pin(image)['sha256']:
            changed.append('image');node.value='e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d'
        elif isinstance(node,ast.Constant) and type(node.value) is int and node.value==len(image):
            changed.append('length');node.value=22396
    require(sorted(changed)==['image','length'] and
            ast.dump(old,include_attributes=False)==ast.dump(normalized,include_attributes=False),
            'fixture projection changed an original nonidentity condition')
    proof.update(actual_complete_original_fixture_source=pin(source),actual_complete_fixture_image=pin(image),
                 only_two_fixture_identity_constants_changed=True,
                 complete_original_nonidentity_function_ast_exact=True)
    return result,proof


def loaded_harness_projection(raw):
    """Keep complete loaded-image semantics and route six reads to the capsule."""
    paths=("(ROOT / 'native/authority_profile.json')",'scope_path','path',
           "(path.parent / metadata['source'])","(path.parent / metadata['image'])",'(ROOT / source_name)')
    edits=[(path+'.read_bytes()','read_captured('+path+')') for path in paths]
    result,proof=derive(raw,edits)
    old,new=ast.parse(raw),ast.parse(result)
    methods=[n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=='inspect_loaded']
    require(len(methods)==1,'one complete original loaded-image inspector required')
    restored=copy.deepcopy(new)
    class RestoreReads(ast.NodeTransformer):
        def __init__(self):self.count=0
        def visit_Call(self,node):
            node=self.generic_visit(node)
            if isinstance(node.func,ast.Name) and node.func.id=='read_captured':
                require(len(node.args)==1 and not node.keywords,'one original complete file read required')
                self.count+=1
                return ast.copy_location(ast.Call(func=ast.Attribute(value=node.args[0],attr='read_bytes',ctx=ast.Load()),args=[],keywords=[]),node)
            return node
    restore=RestoreReads();restored=restore.visit(restored)
    require(restore.count==6 and ast.dump(old,include_attributes=False)==ast.dump(restored,include_attributes=False),
            'loaded-image inspector changed a non-read boundary')
    proof.update(complete_original_nonread_ast_exact=True,actual_reads=6,native_mapping_authority=False)
    return result,proof


class SemanticEvidence:
    def __init__(self, driver, view):
        self.driver, self.view = driver, view
        self.thread = threading.get_ident()
        self.root, self.metadata = view.root, view.source['metadata']
        self.relations, self.reports = {'offline_directory_selection':
            driver.helper_projections['readonly_cold_producers.py'],
            'offline_membership_index': driver.helper_projections['readonly_capsule.py']}, {}
        for name, row in self.metadata['phases'].items():
            raw = self.read(self.root / 'reports' / (name + '.json'))
            require(pin(raw) == row['qualification'], 'complete original phase report differs: ' + name)
            self.reports[name] = json.loads(raw, object_pairs_hook=driver.capsule.unique)
        require(set(self.reports) == {'serial','packing','os','clear','cache','controller','reference'},
                'the seven independent original evidence domains are required')
        self.selections = {row['phase']: row for row in self.metadata['cold_product_selections']}
        require(set(self.selections) == {'serial','packing','os','clear','cache','controller'},
                'all independent live-admitted compiler descriptors required')
        self.owner = driver.programs.OfflineOwner(view, self.selections['serial'], driver.cold.ColdProducts)
        self.reader_modules, self.relations['reader_classes'] = driver.programs.reader_modules(self.owner)
        self.paths = self.owner.paths
        for name, raw in driver.sources.items():
            require(view.read(name) == raw, 'complete actually executed reader source changed')

    def check(self):
        self.view.check()
        require(self.thread == threading.get_ident(), 'semantic context cannot cross threads')

    def read(self, path):
        self.check()
        return self.view.read_path(Path(path).absolute())

    def document(self, path):
        return json.loads(self.read(path), object_pairs_hook=self.driver.capsule.unique)

    def tree_files(self, root):
        self.check(); root = Path(root).absolute()
        require(root.is_relative_to(self.root), 'semantic directory escaped the complete capsule')
        actual = self.driver.capsule.membership(root)
        prefix = root.relative_to(self.root).as_posix()
        prefix = '' if prefix == '.' else prefix + '/'
        expected = {name.removeprefix(prefix) for name in self.view.names if name.startswith(prefix)}
        require(set(actual) == expected, 'complete sealed semantic directory changed')
        result = {}
        for name in actual:
            raw = self.read(root / name)
            result[name] = {**pin(raw), 'mode': stat.S_IMODE((root / name).stat().st_mode)}
        return dict(sorted(result.items()))

    def bound(self, name):
        return self.owner.products.bound(name)

    def source_module(self, short, relative, raw=None, extra=None):
        selected = self.bound(relative) if raw is None else raw
        return captured(short, self.owner.runtime / relative, selected, extra=extra)

    def author_module(self, short, relative, selected_functions=None, constants=()):
        author = self.metadata['semantic_reader_author']; root = Path(author['root'])
        actual = self.owner.captured_git_file(root, author['commit'], relative)
        require(author['files'].get(relative) == actual, 'whole original semantic author Git binding differs')
        raw = self.paths.read(root / relative)
        if selected_functions is None: return captured(short, root / relative, raw)
        result = types.ModuleType(short); result.__file__ = str(root / relative)
        result.__dict__.update(ast=ast, copy=copy, hashlib=hashlib, json=json, require=require, pin=pin)
        for node in ast.parse(raw).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in constants:
                    result.__dict__[node.targets[0].id] = ast.literal_eval(node.value)
        require(set(constants) <= set(result.__dict__), 'complete original data constants required')
        functions(raw, selected_functions, result.__dict__, str(root / relative))
        return result

    def producer(self, phase, registration, source):
        row = registration['original_native_manifest']; path = Path(row['path'])
        raw = self.paths.record(row); manifest = json.loads(raw, object_pairs_hook=self.driver.capsule.unique)
        pair = self.owner.products_for(self.reports[phase]['compiler_custody'])
        image = self.paths.read(path.parent / manifest['image'])
        require(self.paths.read(path.parent / manifest['source']) == source,
                'complete original independently selected producer source differs')
        proof = pair.admit_inner(manifest, image)
        public_row = registration['public_manifest']; public = self.paths.record(public_row)
        require(json.loads(public) == self.owner.api.project_manifest(manifest, 'standard')
                and self.paths.read(Path(public_row['path']).parent / manifest['source']) == source
                and self.paths.read(Path(public_row['path']).parent / manifest['image']) == image,
                'complete actual public projection or its image differs')
        require(registration['image'] == pin(image) and registration['source'] == pin(source),
                'complete original registered source/image differs')
        return image, proof

    def copied_tree(self, original):
        """Apply the original full tree reader to an exact copied directory."""
        original = Path(original).absolute()
        names = self.owner.directory(original)
        roots = set()
        for name in names:
            copies = self.paths.by_origin[str(original / name)]
            require(len(copies) == 1, 'one complete physical directory copy required')
            path = self.root / copies[0]
            parent = path
            for _ in Path(name).parts: parent = parent.parent
            roots.add(parent)
        require(len(roots) == 1, 'captured directory is not one exact physical tree')
        root = roots.pop()
        require(set(self.tree_files(root)) == set(names), 'copied directory membership differs')
        return self.driver.original_tree_files(root)

    def cohorts(self):
        phases = self.metadata['phases']
        serial = phases['serial']; packing = phases['packing']; cache = phases['cache']
        self.serial = self.reader_modules['serial'].SerialEvidence(self.owner, Path(serial['directory']),
            serial['qualification']['sha256'], Path(serial['driver']), serial['driver_pin']['sha256'],
            serial['producer_commit'], self.owner.api, self.reader_modules['packing'])
        self.packing_owner = self.driver.programs.OfflineOwner(self.view, self.selections['packing'], self.driver.cold.ColdProducts)
        io_adapter = types.SimpleNamespace(read=self.paths.read,
            captured=lambda name, path, raw: captured(name, path, raw))
        cache_program = self.author_module('_readonly_actual_cache_program', HERE + '/run_cache.py',
                                           ('derive',), ('CACHE_PIN',))
        cache_members = self.author_module('_readonly_actual_cache_members', HERE + '/cache_cold_members.py',
            ('cohort_profile', 'compatibility_manifest'), ('ABI','SCOPE'))
        semantics_path = Path(self.metadata['semantic_reader_author']['root']) / HERE / 'packing_semantics.py'
        semantics_raw = self.paths.read(semantics_path)
        self.owner.captured_git_file(Path(self.metadata['semantic_reader_author']['root']),
            self.metadata['semantic_reader_author']['commit'], HERE + '/packing_semantics.py')
        unchanged = tuple(node.name for node in ast.parse(semantics_raw).body
                          if isinstance(node, ast.FunctionDef) and node.name != 'check')
        semantics_raw, self.relations['packing_directory_boundary'] = derive(semantics_raw,
            [('    original_process = namespace["process"]\n',
              '    namespace["tree_files"] = read_captured_tree\n    original_process = namespace["process"]\n')], unchanged)
        semantics = captured('_readonly_actual_packing_semantics', semantics_path, semantics_raw,
                              extra={'read_captured_tree': self.copied_tree})
        args = types.SimpleNamespace(cache=Path(cache['directory']), cache_report_sha256=cache['qualification']['sha256'],
            cache_driver_report=Path(cache['driver']), cache_driver_report_sha256=cache['driver_pin']['sha256'],
            cache_producer_commit=cache['producer_commit'], packing=Path(packing['directory']),
            packing_report_sha256=packing['qualification']['sha256'], packing_driver_report=Path(packing['driver']),
            packing_driver_report_sha256=packing['driver_pin']['sha256'], packing_producer_commit=packing['producer_commit'])
        self.cache_members = cache_members
        self.cache = self.reader_modules['cache'].CacheEvidence(self.packing_owner, args, self.packing_owner.api,
            io_adapter, None, self.reader_modules['packing'], semantics, cache_program, cache_members)
        self.packing = self.cache.packing
        require(self.serial.loaded == self.reports['serial']['results']['native']['loaded'],
                'independently reconstructed serial loaded domain differs')
        self.source_evidence(self.root / 'source', self.driver.source_sha)

    def source_evidence(self, source, expected_sha=None):
        require(Path(source).absolute() == self.root / 'source'
                and (expected_sha is None or expected_sha == self.driver.source_sha),
                'actual complete offline source selection differs')
        require(pin(self.read(self.root / 'SOURCE.json'))['sha256'] == self.driver.source_sha,
                'fixed external source digest differs')
        original = self.driver.reference.evidence(source)
        require(encoded(original) == encoded(self.reports['reference']['original_source'])
                == encoded(self.metadata['original_source']), 'complete original historical source differs')
        return {'pins_sha256': self.driver.source_sha, 'files': self.tree_files(source), 'original': original}

    def original_reference(self):
        phase = self.reports['reference']
        require(phase['status'] == 'COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS'
                and phase['fresh_original_build'] is True and phase['original_rows'] == 243
                and phase['original_function_substitution'] is False
                and phase['prior_executable_or_fixed_outputs_reused'] is False
                and phase['source']['runtime_source'] == self.metadata['runtime_source'],
                'actual complete historical Rust replay scope differs')
        original = self.source_evidence(self.root / 'source')['original']
        prefix = CASE + '/reference/'
        binary = phase['actual_original_executable']
        expected = {'schema':'hia.current-readonly-physical-original-index.v2','execution_receipt':False,
            'fresh_build':True,'locked':True,'binary_sha256':binary['sha256'],'binary_after_replay_sha256':binary['sha256'],
            'binary_bytes':binary['bytes'],
            'workspace_sources':{name:{key:row[key] for key in ('bytes','sha256')}
                for name,row in self.tree_files(self.root/'original/workspace').items()},
            'reference_sources':{name[len(prefix):]:row for name,row in original['source_inputs']['files'].items() if name.startswith(prefix)},
            'original_function_substitution':False,'actual_request_context':True,'observed_stdio_fallback_input':True}
        require(self.document(self.root/'original-build.json') == expected,
                'complete historical original artifact index differs from its actual qualification')
        value = self.driver.original_reader.original_evidence(self.root)
        require(value['rows'] == 243, 'complete original 243-row source replay required')
        return value

    def qualification_functions(self):
        raw = self.cache.source_view['scripts/hia_native_authority_qualification.py']
        original = self.bound(RET + '/scripts/hia_native_authority_qualification.py')
        retained = ('composition_artifacts', 'controller_evidence', 'kernel_evidence',
                    'transport_evidence', 'wire_vectors', 'packer_evidence')
        def node(source, name):
            found = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == name]
            require(len(found) == 1, 'one complete original qualification function required')
            return found[0]
        require(all(ast.dump(node(raw,name),include_attributes=False) ==
                    ast.dump(node(original,name),include_attributes=False) for name in retained),
                'complete original authority semantic functions changed')
        packer=self.cache.source_view['native/authority_packer.hepta']
        provenance=self.cache.source_view['native/authority_packer_provenance.json']
        require(packer==self.cache.packer_source and provenance==encoded(self.cache.provenance),
                'actual fully reconstructed cache packer or provenance differs')
        projected,identity_relation=authority_identity_projection(raw,packer,provenance)
        fixture=self.cache.by_source['tests/hia_native/scope_entropy_fixture.hepta']
        require(fixture['source']==self.bound(RET+'/tests/hia_native/scope_entropy_fixture.hepta')
                ==self.cache.source_view['tests/hia_native/scope_entropy_fixture.hepta'],
                'complete current entropy fixture is not the original captured source')
        projected,fixture_relation=entropy_fixture_projection(projected,fixture['source'],fixture['image'])
        entropy = self.driver.entropy
        namespace = {'Counter':Counter,'Path':Path,'gzip':gzip,'hashlib':hashlib,'json':json,
            're':re,'struct':struct,'tomllib':tomllib,'HEPTA_COMMIT':self.metadata['hepta_source']['commit'],
            'validate_authority_layout':self.driver.layout.validate_authority_layout,
            'completion':entropy.completion,'digest':entropy.digest,'inspect_elf':entropy.inspect_elf,
            'native_receipt':entropy.native_receipt,'object_at':self.document,'read':self.read}
        nodes = [n for n in ast.parse(projected).body if isinstance(n,(ast.Assign,ast.AnnAssign,ast.FunctionDef))]
        exec(compile(ast.Module(body=copy.deepcopy(nodes),type_ignores=[]),
                     '<whole-captured-cache-qualification-functions>', 'exec', dont_inherit=True),namespace)
        q = types.SimpleNamespace(**namespace)
        namespace['compilation_context'] = lambda root,digest:self.compilation_context(root,digest)
        namespace['_compiled'] = self.compiled_cache_member
        self.q, self.q_namespace = q, namespace
        self.relations['original_authority_semantics'] = {
            'original':pin(original),'actual_cache_source':pin(raw),
            'complete_unchanged_functions':{name:pin(ast.get_source_segment(original.decode(),node(original,name)).encode()) for name in retained},
            'source_view_complete_original_inverse':self.cache.view_relations['qualification_profile'],
            'offline_current_member_identity_projection':identity_relation,
            'offline_current_entropy_fixture_identity_projection':fixture_relation,
            'compiled_member_boundary':'all twelve actual cold producers plus exact compatibility copies',
            'single_cold_image_identity_scope':'actual-twelve-cold-b3-cache-members-only'}
        return q

    def compilation_context(self, root, digest):
        require(Path(root) == self.root/'build' and digest == pin(self.cache.cold)['sha256'],
                'current cache compiler image scope differs')
        self.cache.pair.recheck()
        return self.cache.cold, self.cache.report['compiler']

    def compiled_cache_member(self, root, build_root, source_name, name, source, image,
                              compiler, dependency, artifacts):
        require(root == self.root/'cache-source' and build_root == self.root/'build',
                'complete current cache compilation directory differs')
        require(source_name in self.cache.by_source, 'unregistered actual cache source')
        product = self.cache.by_source[source_name]
        actual_folder = product['manifest'].parent
        folder = build_root/'modules'/name
        require(actual_folder.name == name and source == product['source'] and image == product['image']
                and compiler == self.cache.cold and dependency == self.cache.report['compiler'],
                'actual original cache compilation or compiler differs')
        rows = self.owner.directory(actual_folder)
        require(set(self.tree_files(folder)) == set(rows), 'complete copied cache compilation domain differs')
        for relative in rows:
            require(self.read(folder/relative) == self.paths.read(actual_folder/relative),
                    'copied cache product differs from its admitted complete original')
        metadata = self.document(folder/'manifest.json')
        require(metadata == product['metadata'] and source == self.read(root/source_name)
                == self.read(folder/(name+'.hepta')) == self.read(folder/'module.input.bin')
                and image == self.read(folder/'module.image.bin'),
                'complete cache compatibility/source/input/image relation differs')
        receipt = self.document(folder/'module.receipt.json')
        self.driver.entropy.native_receipt(receipt, image=compiler, source=source,
            output=self.read(folder/'module.output.bin'), produced=image)
        require(receipt['produced_sha256'] == pin(image)['sha256'] and receipt['produced_bytes'] == len(image),
                'complete cache product extent differs')
        # CacheEvidence has already reconstructed the whole compatibility build
        # and its embedded original build; every byte above is read again.
        self.cache.pair.recheck()
        for relative in rows:
            artifacts[(folder/relative).relative_to(build_root).as_posix()] = pin(self.read(folder/relative))['sha256']

    def composition(self):
        q = self.qualification_functions()
        index = self.document(self.root/'native-build.json')
        require(index['schema'] == 'hia.current-readonly-physical-native-index.v2'
                and index['execution_receipt'] is False, 'explicit physical index cannot claim native execution')
        mapped = {name:self.paths.by_origin[str(row['manifest'])][0] for name,row in self.cache.by_source.items()}
        mapped['native/caller_owner_export_packer.hepta'] = mapped.pop('native/authority_packer.hepta')
        require(index['modules'] == mapped and index['manifest'] == self.paths.by_origin[str(self.cache.composition_manifest)][0]
                and index['actual_kernel_manifest'] == str(self.packing.folder/'candidate-graph.json'),
                'complete physical cache index was not derived from the actual original cohort')
        graph = self.root/index['manifest']
        self.artifact = q.composition_artifacts(self.root/'cache-source',self.root/'build',graph,pin(self.cache.cold)['sha256'])
        require(pin(self.read(graph)) == self.cache.report['manifest']
                and self.artifact['executable_sha256'] == pin(self.packing.executable)['sha256'],
                'complete actual composition differs from the independent native pack')
        return self.artifact

    def os_probe(self):
        report = self.reports['os']; phase = report['actual_probe']; images, products = {}, {}
        for kind, name in (('policy','native/authority_loader.hepta'),
                           ('packer',RET+'/tests/hia_native/authority_loader_probe_packer.hepta')):
            source = self.bound(name)
            image, proof = self.producer('os', phase[kind], source)
            require(pin(image) == phase[kind]['image'], 'actual complete OS probe image differs')
            images[kind], products[kind] = image, proof
        folder = self.root/'os/loader-probe'
        manifest = self.document(folder/'manifest.json')
        executable = self.read(folder/'authority-loader-probe.elf')
        frame = b'HIALODP1' + struct.pack('<Q',len(images['policy'])) + images['policy']
        require(pin(executable) == phase['executable'] and self.read(folder/'pack.input.bin') == frame
                and manifest['pack_receipt'] == phase['native_pack_receipt']
                and manifest['inspection'] == phase['inspection'] == self.driver.entropy.inspect_elf(executable),
                'actual complete current OS probe input/output/layout differs')
        require(manifest['compiler_commit'] == self.metadata['hepta_source']['commit']
                and manifest['compiler_custody'] == report['compiler_custody']
                and manifest['policy_image_sha256'] == pin(images['policy'])['sha256']
                and manifest['packer_image_sha256'] == pin(images['packer'])['sha256']
                and manifest['production_activated'] is False and manifest['qualification_fixture'] is True,
                'actual OS probe identity or scope differs')
        self.driver.entropy.native_receipt(manifest['pack_receipt'],image=images['packer'],source=frame,
            output=self.read(folder/'pack.output.bin'),produced=executable)
        require(self.document(folder/'pack.receipt.json') == manifest['pack_receipt'],
                'complete OS probe native pack receipt differs')
        return {'status':'PASS','complete_actual_producers':products,'executable':pin(executable),
                'inspection':phase['inspection'],'new_native_calls':0}

    def source_views(self):
        controller = self.reports['controller']
        require(self.tree_files(self.root/'controller-source') == controller['source_view'],
                'complete original controller source view differs')
        for name,row in self.reports['os']['source_view'].items():
            require(pin(self.paths.read(name)) == row, 'complete actual OS source view differs')
        require(pin(self.read(self.root/'controller/native-corpus.json')) == controller['actual_corpus_report'],
                'actual whole controller corpus metadata differs')
        for kind,label in (('controller','controller'),('os','loader'),('os','transport')):
            report = self.reports[kind]
            process = report['process'] if kind == 'controller' else next(r for r in report['processes'] if r['label']==label)
            folder = Path(self.metadata['phases'][kind]['directory'])
            require(self.paths.read(folder/(label+'.process.json')) == encoded(process),
                    'complete original behavior process record differs')
            require(process['returncode'] == 0 and process['timed_out'] is False
                    and process['timeout_seconds'] == (60 if kind=='controller' else 120)
                    and type(process['elapsed_ns']) is int
                    and 0 < process['elapsed_ns'] <= ((60 if kind=='controller' else 120)+1)*1_000_000_000
                    and type(process['pid']) is int and process['pid'] == process['pgid'] > 1,
                    'actual behavior process failed or changed its original deadline')
            for stream in ('stdout','stderr'):
                require(pin(self.paths.read(folder/(label+'.'+stream))) == process[stream],
                        'complete actual behavior process stream differs')

    def clear_sources(self):
        report = self.reports['clear']; root = self.root/'clear/capture'; source = self.root/'clear/source'
        profile = report['source_relations']['original_inputs']
        originals = {}
        for name, row in profile['selected_complete_original_sources'].items():
            raw = self.bound(name)
            require(pin(raw) == {k:row[k] for k in ('bytes','sha256')},
                    'complete retained clear source differs')
            originals[Path(name).name] = raw
        sources = {'before-owner':originals['before.hepta'], 'after-owner':originals['candidate.hepta']}
        require(sources['after-owner'] == self.bound('native/caller_authority.hepta'),
                'actual clear owner does not belong to the selected Runtime')
        for side in ('before','after'):
            raw = sources[side+'-owner']; matches = list(re.finditer(rb'fn f0\([\s\S]*?\nend\n',raw))
            require(len(matches)==1, 'one complete original clear entry required')
            begin,end=matches[0].span()
            sources[side+'-helper']=raw[:begin]+originals['probe_entry.txt']+raw[end:]
        self.clear_products = {}
        build = self.document(root/'BUILD.json')
        require(build == report['build'] and build['all_four_actual_producer_paths']==['cold-b3']*4,
                'complete actual four-member clear build differs')
        for name, raw in sources.items():
            member = report['complete_current_producer_readback']['members'][name]
            registration = member['registration']; image, proof = self.producer('clear',registration,raw)
            require(encoded(proof)==encoded(member['complete_original_producer'])
                    and member['producer_path']=='cold-b3' and member['source']==pin(raw)
                    and member['image']==pin(image), 'complete original clear producer proof differs')
            original = Path(registration['original_native_manifest']['path']).parent
            names = self.owner.directory(original)
            copies = {row['path'].removeprefix('receipts/'+name+'.producer/'):row
                      for row in member['copied_complete_producer_files']}
            require(set(copies)==set(names), 'whole clear producer copy inventory differs')
            for relative,row in copies.items():
                value = self.read(root/row['path'])
                require(value==self.paths.read(original/relative)
                        and pin(value)=={k:row[k] for k in ('bytes','sha256')},
                        'complete original clear producer copy differs')
            for label, filename in (('manifest','manifest.json'),('receipt','module.receipt.json'),('record','build.json')):
                require(self.read(root/build['compiles'][name][label])==self.paths.read(original/filename),
                        'complete clear receipt/manifest/build alias differs')
            row=build['images'][name]
            require(self.read(root/row['source'])==raw and self.read(root/row['path'])==image
                    and row['source_pin']==pin(raw) and row['pin']==pin(image),
                    'complete clear executable source or image differs')
            self.clear_products[name]=proof
        self.clear_source_files=self.tree_files(source)
        require(self.tree_files(root/'source')==self.clear_source_files,
                'complete independent clear source copies differ')
        self.clear_build=build
        return originals

    def clear_admission(self, root, source):
        require(root==self.root/'clear/capture' and source==self.root/'clear/source',
                'actual clear read roots differ')
        require(self.tree_files(source)==self.clear_source_files==self.tree_files(root/'source')
                and self.document(root/'BUILD.json')==self.clear_build,
                'whole clear source/build changed at original reader boundary')
        for folder in ('admission','receipts'):
            self.tree_files(root/folder)
        require(self.clear_build['fresh_leaf_compiles']==4 and self.clear_build['retained_owner_images']==0
                and self.clear_build['compiler']==self.reports['clear']['complete_current_producer_readback']['actual_four_member_cold_producer'],
                'actual four cold producers or their identity differ')
        return self.clear_build

    def clear(self):
        originals=self.clear_sources(); report=self.reports['clear']
        relation=report['source_relations']['reader']
        raw=self.read(self.root/'clear/source/read_pairs.py')
        wanted,proof=derive(originals['read_pairs.py'],relation['changes'])
        require(raw==wanted and pin(raw)==relation['current'] and pin(originals['read_pairs.py'])==relation['original'],
                'complete actual clear reader derivation differs')
        raw,boundary=derive(raw,[('import cases\n','cases = captured_clear_cases\n'),
            ('from retained_pairs import pin\n','pin = captured_clear_pin\n')],('decode','read'))
        cases=captured('_readonly_clear_cases',self.root/'clear/source/original/cases.py',originals['cases.py'])
        module=captured('_readonly_complete_clear',self.root/'clear/source/read_pairs.py',raw,
            extra={'captured_clear_cases':cases,'captured_clear_pin':lambda p:pin(self.read(p)),
                   'current_source_admission':self.clear_admission,
                   'CURRENT_BEFORE_IMAGE':self.clear_build['images']['before-owner']['pin']})
        module.regular=self.read
        result=module.read(self.root/'clear/capture',self.root/'clear/source')
        require(encoded(result)==encoded(report['paired_read']) and result['pairs']==35
                and result['actual_native_calls_retained']==70 and result['actual_trap_pairs']==7,
                'complete original clear 35-pair semantics differs')
        saved=self.read(self.root/'clear/READONLY.json')
        require(pin(saved)==report['readonly_report'], 'actual clear guard report differs')
        observed=json.loads(saved,object_pairs_hook=self.driver.capsule.unique)
        require(encoded(observed['evidence'])==encoded(result) and observed['before']==observed['after']
                and len(observed['probes'])==11, 'actual clear guard or complete bytes differ')
        self.relations['clear_reader']={'original_to_actual':proof,'offline_imports':boundary,
            'all_four_complete_cold_producers_read':True,'reexecuted_mutations':False}
        return result

    def controller(self):
        raw=self.cache.source_view['tests/hia_native/authority_native_harness.py']
        require(self.read(self.root/'controller-source/tests/hia_native/authority_native_harness.py')==raw,
                'complete actually executed controller harness differs')
        projected,relation=loaded_harness_projection(raw)
        namespace={'ROOT':self.cache.folder/'source-view','Path':Path,'hashlib':hashlib,
                   'json':json,'read_captured':self.paths.read}
        source_functions=functions(projected,('sha','inspect_loaded'),namespace,
                                   '<whole-current-controller-loaded-readback>')
        manifest=self.cache.composition_manifest
        paths,profile,expected=namespace['inspect_loaded'](
            manifest.parent/'module_00.json',manifest.parent/'module_08.json',
            self.cache.folder/'scope-fixture/manifest.json')
        require(len(paths)==len(profile)==len(expected['members'])==9,
                'all nine actual controller-loaded members required')
        for index,path in enumerate(paths):
            actual=self.paths.read(path)
            metadata=json.loads(actual,object_pairs_hook=self.driver.capsule.unique)
            name='tests/hia_native/scope_entropy_fixture.hepta' if index==7 else self.cache.profile['members'][index]['source']
            product=self.cache.by_source[name]
            require(self.paths.read(path.parent/metadata['source'])==product['source']
                    and self.paths.read(path.parent/metadata['image'])==product['image']
                    and pin(actual)['sha256']==expected['members'][index]['manifest_sha256'],
                    'actual controller-loaded artifact differs from its complete producer')
        actual=self.document(self.root/'controller/native-corpus.json')['native_report']['loaded_artifacts']
        require(encoded(actual)==encoded(expected),
                'actual controller observation differs from the independently reconstructed loaded cohort')
        result=self.q.controller_evidence(self.root/'controller-source',self.root/'controller')
        require(encoded(result['loaded_artifacts'])==encoded(expected),
                'original controller reader changed the complete loaded cohort')
        self.relations['complete_controller_loaded_cohort']={'offline_reads':relation,
            'complete_original_loaded_function_sources':source_functions,
            'actual_complete_loaded_observation':expected,'same_complete_twelve_producer_cache':True,
            'nineteen_role_installation_qualified':False}
        return result

    def evaluate(self):
        original=self.original_reference()
        self.cohorts(); composition=self.composition(); self.source_views()
        controller=self.controller()
        probe=self.os_probe()
        kernel=self.q.kernel_evidence(self.root/'os-source',self.root/'os/kernel',probe['executable']['sha256'])
        transport=self.q.transport_evidence(self.root/'os-source',self.root/'os/transport',
            composition['executable_sha256'],self.root/'controller')
        packer=self.q.packer_evidence(self.root/'cache-source',self.root/'packer.json',composition)
        clear=self.clear()
        self.serial.recheck(); self.cache.recheck(); self.owner.recheck(); self.packing_owner.recheck()
        return {'schema':'hia.current-authority-offline-semantic-evidence.v1','status':'PASS',
            'capture_sha256':pin(self.read(self.root/'CAPTURE.json'))['sha256'],
            'source_sha256':self.driver.source_sha,'runtime_source':self.metadata['runtime_source'],
            'hepta_source':self.metadata['hepta_source'],
            'independent_compiler_descriptors':{name:value['compiler_custody'] for name,value in self.reports.items() if name!='reference'},
            'serial':self.serial.proof(),'packing':self.packing.behavior_proof,
            'original':original,'cache':self.cache.proof(),'composition':composition,
            'controller':controller,'os_probe':probe,'os_kernel':kernel,'os_transport':transport,
            'packer':packer,'clear':clear,'complete_reader_relations':self.relations,
            'native_or_rust_executions':0,'live_compiler_admission_replaced':False,
            'nineteen_role_installation_qualified':False,'production_activated':False,
            'whole_public_runtime_qualified':False}


class Driver:
    """One child-local captured source owner; no cross-thread admission cache."""
    def __init__(self, root, source_sha):
        self.root, self.source_sha = Path(root).absolute(), source_sha
        self.thread=threading.get_ident(); self.closed=False
        self.sources, self.stamps, self.observations = {}, {}, []
        self.module_names=[]
        self.core_finder=None
        # Helpers are explicit new-reader sources. They are pinned before any
        # code is executed; the seal then binds the entire captured data domain.
        modules={}; helper_raw={}; self.helper_projections={}
        for name,wanted in HELPERS.items():
            path=self.root/'collector-source'/name; raw=path.read_bytes()
            require(pin(raw)==wanted,'complete pinned offline helper differs')
            helper_raw[name]=raw
            selected=raw
            if name=='readonly_capsule.py':
                selected,self.helper_projections[name]=capsule_membership_projection(raw)
            if name=='readonly_cold_producers.py':
                selected,self.helper_projections[name]=cold_directory_projection(raw)
            modules[name]=captured('_fixed_'+name[:-3],path,selected)
        self.capsule=modules['readonly_capsule.py']
        self.cold=modules['readonly_cold_producers.py']
        self.programs=modules['readonly_reader_programs.py']
        source,stamp=self.capsule.regular(self.root/'SOURCE.json')
        require(pin(source)['sha256']==source_sha,'independent fixed source seal differs before preload')
        self.source=self.capsule.document(source)
        inventory,inventory_stamp=self.capsule.regular(self.root/'ARTIFACTS.json')
        require(pin(inventory)==self.source['artifact_inventory'],'fixed source artifact inventory differs before code execution')
        self.artifacts=self.capsule.document(inventory)['files']
        for name in HELPERS:
            raw=self.preload('collector-source/'+name)
            require(raw==helper_raw[name] and pin(raw)==HELPERS[name],
                    'pinned helper changed during source preload')
        try:
            self.preload_modules()
            self.preload_assembly()
            self.recheck()
        except BaseException:
            self.closed=True
            if self.core_finder in sys.meta_path:sys.meta_path.remove(self.core_finder)
            for name,module in reversed(self.module_names):
                if sys.modules.get(name) is module:del sys.modules[name]
            raise

    def check(self):
        require(not self.closed and self.thread==threading.get_ident(),
                'offline driver is closed or belongs to another thread')

    def preload(self, name):
        self.check(); name=self.capsule.relative(name)
        raw,stamp=self.capsule.regular(self.root/name)
        require(self.artifacts.get(name)==self.capsule.file_row(raw,stamp),
                'executed source is outside the fixed artifact inventory: '+name)
        require(name not in self.sources or (self.sources[name]==raw and self.stamps[name]==stamp),
                'executed source changed while preloading')
        self.sources[name],self.stamps[name]=raw,stamp
        return raw

    def register(self, name, relative, *, raw=None, extra=None):
        original=self.preload(relative)
        value=captured(name,self.root/relative,original if raw is None else raw,registered=True,extra=extra)
        self.module_names.append((name,value))
        return value

    def recheck(self):
        self.check()
        require(all(sys.modules.get(name) is module for name,module in self.module_names),
                'an actually executed reader module was replaced')
        if self.core_finder is not None:
            require(self.core_finder in sys.meta_path,'sealed captured Core importer was removed')
            require({name for name in sys.modules if name=='hepta' or name.startswith('hepta.')} ==
                    {name for name,_ in self.module_names if name=='hepta' or name.startswith('hepta.')},
                    'the captured Core namespace has an unowned module')
        for name,expected in self.sources.items():
            raw,stamp=self.capsule.regular(self.root/name)
            require(raw==expected and stamp==self.stamps[name],
                    'complete actually executed source or its physical identity changed')

    def preload_assembly(self):
        """Load the exact captured Core dependency closure before the guard.

        This source loader grants no native profile or image authority. It
        never consults a pyc file or a different checkout for a Hepta name.
        The original parser, renderer and whole Core verifier remain intact.
        """
        self.check()
        require(not any(name=='hepta' or name.startswith('hepta.') for name in sys.modules),
                'captured Core namespace is already owned')
        require(not any(name.startswith('HEPTA_HIA_') for name in os.environ),
                'offline assembly reader cannot select a native helper profile')
        owner=self
        class CapturedCore:
            sealed=False
            def find_spec(self,name,path=None,target=None):
                if name!='hepta' and not name.startswith('hepta.'):return None
                owner.check()
                require(not self.sealed,'Core import was not captured before the read-only guard: '+name)
                candidates=['compiler-source/'+name.replace('.','/')+suffix
                            for suffix in ('.py','/__init__.py')]
                present=[relative for relative in candidates if relative in owner.artifacts]
                require(len(present)==1,'one complete captured Core module required: '+name)
                relative=present[0]
                spec=importlib.util.spec_from_loader(name,self,origin=str(owner.root/relative),
                    is_package=relative.endswith('/__init__.py'))
                spec.loader_state=relative
                return spec
            def create_module(self,spec):return None
            def exec_module(self,module):
                owner.check();relative=module.__spec__.loader_state
                raw=owner.preload(relative)
                module.__file__=str(owner.root/relative)
                if relative.endswith('/__init__.py'):module.__path__=[str((owner.root/relative).parent)]
                owner.module_names.append((module.__name__,module))
                exec(compile(raw,module.__file__,'exec',dont_inherit=True),module.__dict__)
        finder=CapturedCore();sys.meta_path.insert(0,finder);complete=False
        try:
            importlib.import_module('hepta.hia_agent_assembly')
            examined=set()
            while True:
                fresh=[(name,module) for name,module in self.module_names
                       if (name=='hepta' or name.startswith('hepta.')) and name not in examined]
                if not fresh:break
                for name,module in fresh:
                    examined.add(name)
                    relative=Path(module.__file__).relative_to(self.root).as_posix()
                    raw=self.sources[relative]
                    for node in ast.walk(ast.parse(raw)):
                        targets=[]
                        if isinstance(node,ast.Import):
                            targets=[item.name for item in node.names
                                     if item.name=='hepta' or item.name.startswith('hepta.')]
                        elif isinstance(node,ast.ImportFrom):
                            if node.level:
                                prefix=importlib.util.resolve_name('.'*node.level+(node.module or ''),module.__package__)
                                targets=[prefix] if node.module else [prefix+'.'+item.name for item in node.names]
                            elif node.module and (node.module=='hepta' or node.module.startswith('hepta.')):
                                targets=[node.module]
                        for target in targets:
                            candidates=['compiler-source/'+target.replace('.','/')+suffix
                                        for suffix in ('.py','/__init__.py')]
                            # Import-opcode templates contain placeholder
                            # names which are never executed as modules. No
                            # absent name is treated as admitted: a later
                            # actual import is refused by the sealed finder.
                            if any(relative in self.artifacts for relative in candidates):
                                importlib.import_module(target)
            self.assembly=sys.modules['hepta.hia_agent_assembly']
            require(callable(self.assembly._parse_assembly_document) and callable(self.assembly.render_assembly),
                    'complete captured assembly parser and verified renderer required')
            finder.sealed=True;self.core_finder=finder;complete=True
        finally:
            require(finder in sys.meta_path,'captured Core preloader was replaced')
            if not complete:sys.meta_path.remove(finder)

    def dispatch_read(self,path):
        self.check()
        state=ACTIVE.get()
        if state is not None:
            require(state.driver is self,'another offline driver owns this semantic context')
            return state.read(path)
        return self.original_read(path)

    def dispatch_source(self,root,expected=None):
        self.check()
        state=ACTIVE.get()
        require(state is not None and state.driver is self,'source admission requires its own active semantic context')
        return state.source_evidence(root,expected)

    def dispatch_tree(self,root):
        self.check()
        state=ACTIVE.get()
        if state is not None:
            require(state.driver is self,'another offline driver owns this semantic directory context')
            return state.tree_files(root)
        return self.original_tree_files(root)

    def preload_modules(self):
        prefix='runtime-source/'+REF+'/'+CASE+'/'
        self.common=self.register('common',prefix+'common.py')
        self.original_read=self.common.read; self.original_tree_files=self.common.tree_files
        self.common.read=self.dispatch_read; self.common.tree_files=self.dispatch_tree
        self.common.source_evidence=self.dispatch_source
        self.cases=self.register('cases',prefix+'cases.py')
        self.custody=self.register('custody',prefix+'custody.py')
        self.reference=self.register('hia_native_owner_export_reference',
            'runtime-source/'+REF+'/scripts/hia_native_owner_export_reference.py')
        self.reference.read=self.dispatch_read
        self.layout=self.register('hia_native_authority_layout',
            'runtime-source/'+REF+'/scripts/hia_native_authority_layout.py')
        relative='runtime-source/'+RET+'/scripts/hia_native_entropy_qualification.py'
        raw=self.preload(relative)
        self.entropy=types.ModuleType('hia_native_entropy_qualification')
        self.entropy.__file__=str(self.root/relative)
        self.entropy.__dict__.update(hashlib=hashlib,struct=struct)
        self.helper_functions=functions(raw,('digest','completion','native_receipt','inspect_elf'),
            self.entropy.__dict__,self.entropy.__file__)
        require('hia_native_entropy_qualification' not in sys.modules,'entropy module already owned')
        sys.modules['hia_native_entropy_qualification']=self.entropy
        self.module_names.append(('hia_native_entropy_qualification',self.entropy))
        relative=prefix+'reader.py'; raw=self.preload(relative)
        self.original_reader=types.ModuleType('reader'); self.original_reader.__file__=str(self.root/relative)
        namespace=self.original_reader.__dict__
        namespace.update(json=json,gzip=gzip,struct=struct,sys=sys,Path=Path,
            BASE=self.common.BASE,ORACLE=self.common.ORACLE,
            read=self.dispatch_read,document=self.common.document,require=require,
            encoded=self.common.encoded,sha=lambda data:pin(data)['sha256'],
            safe_relative=self.common.safe_relative,source_evidence=self.dispatch_source,
            tree_files=self.dispatch_tree,registry_evidence=self.custody.registry_evidence)
        limits=[n for n in ast.parse(raw).body if isinstance(n,ast.Assign)
                and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='LIMITS']
        require(len(limits)==1,'one complete original process deadline table required')
        namespace['LIMITS']=ast.literal_eval(limits[0].value)
        self.reference_functions=functions(raw,('lines','process','attributed','original_evidence'),
            namespace,self.original_reader.__file__)
        namespace['read_capture']=self.read_capture
        require('reader' not in sys.modules,'original reader module name already owned')
        sys.modules['reader']=self.original_reader;self.module_names.append(('reader',self.original_reader))
        self.controls=self.register('controls',prefix+'controls.py')
        self.guard=self.register('verify_readonly',prefix+'verify_readonly.py')
        relative=prefix+'qualify.py';raw=self.preload(relative)
        self.qualification_namespace={'Path':Path,'json':json,'read_capture':self.read_capture,
            'document':self.common.document,'read':self.dispatch_read,'require':require,
            'sha':lambda data:pin(data)['sha256'],'encoded':self.common.encoded}
        self.qualification_functions=functions(raw,('qualification',),self.qualification_namespace,
            str(self.root/relative))

    def read_capture(self, capture, source_root, pins_sha):
        self.check();capture=Path(capture).absolute();source_root=Path(source_root).absolute()
        require(pins_sha==self.source_sha and source_root in (capture/'source',self.root/'source'),
                'fixed independent source/capture selection differs')
        require(ACTIVE.get() is None,'semantic reader cannot borrow an active context')
        self.recheck(); observation={}
        def action(view):
            state=SemanticEvidence(self,view)
            token=ACTIVE.set(state)
            try:
                result=state.evaluate()
                return json.loads(encoded(result),object_pairs_hook=self.capsule.unique)
            finally: ACTIVE.reset(token)
        try:
            return self.capsule.read_semantics(capture,pins_sha,action,observation=observation)
        finally:
            self.observations.append(observation)
            self.recheck()

    def close(self):
        self.check()
        try: self.recheck()
        finally:
            self.closed=True
            if self.core_finder in sys.meta_path:sys.meta_path.remove(self.core_finder)
            for name,module in reversed(self.module_names):
                if sys.modules.get(name) is module:del sys.modules[name]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture',type=Path,required=True)
    parser.add_argument('--source-sha256',required=True)
    parser.add_argument('--phase',choices=('read','controls','readonly','qualification','verify'),required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--foreign-path',type=Path)
    args=parser.parse_args()
    require(sys.flags.isolated==1 and sys.dont_write_bytecode and not sys.flags.optimize,
            'isolated complete original-budget reader process required')
    driver=Driver(args.capture,args.source_sha256)
    try:
        if args.phase=='controls':
            require(args.output is not None,'independent mutation output required')
            driver.controls.run(args.capture,args.output,args.source_sha256)
            # Preserve the original 16 controls and their exact stdout. This
            # extra observation identifies the layer that actually refused.
            layers={'schema':'hia.current-readonly-actual-refusal-layers.v1',
                'observations':driver.observations,'new_native_or_rust_calls':0}
            driver.common.put(args.output/'REFUSAL_LAYERS.json',layers)
            return
        if args.phase in ('qualification','verify'):
            require(args.output is not None,'whole original four-stage output required')
            run=lambda:driver.qualification_namespace['qualification'](args.output,args.source_sha256)
            if args.phase=='verify':
                expected=driver.original_read(args.output/'QUALIFICATION.json')
                result=driver.guard.guarded(run,roots=[args.output],
                    foreign_path=args.output.parent/'outside-the-capture')
                require(driver.common.encoded(result['evidence'])==expected,
                        'existing complete final qualification report differs')
            else:result=run()
        elif args.phase=='readonly':
            require(args.foreign_path is not None,'actual foreign-read control required')
            result=driver.guard.guarded(lambda:driver.read_capture(args.capture,args.capture/'source',args.source_sha256),
                roots=[args.capture],foreign_path=args.foreign_path)
        else:result=driver.read_capture(args.capture,args.capture/'source',args.source_sha256)
        driver.recheck()
        sys.stdout.buffer.write(driver.common.encoded(result))
    finally:driver.close()


if __name__=='__main__': main()
