#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit exact current sources through a separate full physical predecessor."""
import argparse, hashlib, json, os, types
from pathlib import Path
HERE = 'authoring/public_dispatch_compact_v1/'
SELF = HERE + 'source_domain.py'
AUTHOR = HERE + 'integrate_source.py'
AUTHOR_PIN = {'bytes': 18771, 'sha256': '18fb7b671a7db42e828bb9b2011cda26409fb69fe5bde7bfc46ad24a56fb4f23'}

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def author_at(root):
    path = Path(root) / AUTHOR
    require(path.resolve(strict=True) == path and path.is_file() and (path.stat().st_nlink == 1), 'canonical compact source author required')
    raw = path.read_bytes()
    require(pin(raw) == AUTHOR_PIN, 'complete compact source author differs')
    m = types.ModuleType('physical_compact_dispatch_author')
    m.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), m.__dict__)
    require(m.__file__ == str(path), 'source author moved its origin')
    return m

def create_domain(root, area, binding_raw, *, capture=None, expected_runtime=None, check_budget=None, fixture_only=False):
    author = author_at(root)
    api = author.api_at(root)

    class SourceDomain(api.SourceDomain):

        def __init__(self):
            self.root, self.area = (Path(root).absolute(), Path(area).absolute())
            require(self.root.resolve(strict=True) == self.root and (not self.area.exists()) and (self.area.parent.resolve(strict=True) == self.area.parent) and (not self.area.is_relative_to(self.root)), 'fresh independent compact source view required')
            self.capture_callback, self.budget = (capture, check_budget or (lambda: None))
            self.current_rows, self.views, self.current = ({}, {}, {})
            self.expected_runtime, self.predecessor = (expected_runtime, None)
            require((expected_runtime is None) == (fixture_only is True), 'compact fixtures and exact Git admission must be explicitly distinct')
            self.members = api.git_members(self.root, expected_runtime) if expected_runtime else None
            self.current_binding = binding_raw
            require(self.take(author.BINDING) == binding_raw, 'source binding changed before admission')
            binding = api.decode(binding_raw)
            old = author.retained(self.root, self.take)
            prior = api.decode(old[author.BINDING])
            require(binding.get('schema') == prior['schema'] and type(binding.get('sources')) is dict and (set(binding['sources']) == set(prior['sources']) | set(author.SOURCES)) and (len(binding['sources']) == author.CURRENT_COUNT), 'complete current compact source domain differs')
            for name, expected in sorted(binding['sources'].items()):
                self.budget()
                require(pin(self.take(name)) == expected, 'compact current source is not physically bound: ' + name)
            extras = {author.BINDING, author.PREPARE, author.README, author.MIGRATION, 'native/migration_target.json'}
            for name in extras:
                self.take(name)
            require(api.inventory(self.root / HERE) == {name.removeprefix(HERE) for name in author.SOURCES if name.startswith(HERE)}, 'attachment directory contains an undeclared source')
            self.capsule_relation = author.expected_relation(self.root)
            require(self.current[author.RELATION] == api.encode(self.capsule_relation), 'complete physical provider derivation differs')
            self.selection = author.generate(self.root, write=False)
            require(self.selection['current_binding'] == pin(binding_raw) and self.selection['predecessor_source_count'] == 2698 and (self.selection['whole_predecessor_inverse_exact'] is True), 'complete compact selection differs')
            self.area.mkdir(mode=448)
            self.prior_root = self.area / 'postfork-2698'
            self.materialize(self.prior_root, prior, old, extras)
            prior_api = api.module(self.prior_root, author.BASE_API)
            require(Path(prior_api.__file__) == self.prior_root / author.BASE_API, 'old source reader did not execute its physical source')
            self.predecessor = prior_api.SourceDomain(self.prior_root, self.area / 'retained-source-admission', old[author.BINDING], check_budget=self.budget, fixture_only=True)
            require(self.predecessor.report()['status'] == 'SOURCE_FIXTURE_PASS' and self.predecessor.report()['current_source_count'] == 2698, 'complete physical predecessor did not pass its original fixture')
            self.original_binding = self.predecessor.original_binding
            self.exact25_binding = self.predecessor.exact25_binding
            self.inverse_chain = [dict(name='published-df909-postfork', source_count=2698, **pin(old[author.BINDING])), *self.predecessor.inverse_chain]
            self.recheck()
            self.receipt_path = self.area / 'SOURCE_READBACK.json'
            api.put(self.area, self.receipt_path.name, api.encode(self.report()))

        def recheck(self):
            api.SourceDomain.recheck(self)
            if self.predecessor is not None:
                self.predecessor.recheck()
            self.budget()

        def report(self):
            return dict(schema='hepta.runtime.compact-dispatch-source-admission.v1', status='SOURCE_ADMISSION_PASS' if self.members is not None else 'SOURCE_FIXTURE_PASS', runtime=self.expected_runtime, current_binding=pin(self.current_binding), current_source_count=author.CURRENT_COUNT, complete_current_physical_sources=len(self.current_rows), current_git_members_verified=self.members is not None, source_relation=pin(api.encode(self.capsule_relation)), predecessor=dict(commit=author.PRIOR_COMMIT, tree=author.PRIOR_TREE, physical_root=str(self.prior_root), source_count=2698), inverse_chain=self.inverse_chain, physical_views={str(view): dict(files=len(rows), inventory=pin(api.encode({name: {key: value for key, value in row.items() if key != 'identity'} for name, row in rows.items()}))) for view, rows in self.views.items()}, retained_source_fixture=self.predecessor.report(), all_registered_routes_unchanged=True, original_aggregate_seconds=300, original_cold_wall_seconds=180, **dict.fromkeys(author.FALSE_FLAGS, False))
    return SourceDomain()

def admit_provider(provider, binding_raw):
    return create_domain(provider.root, provider.area.with_name(provider.area.name + '-source'), binding_raw, capture=provider.capture, expected_runtime=provider.expected_runtime, check_budget=provider.check_budget)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree'):
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    root = a.source.resolve(strict=True)
    require(Path(__file__).absolute() == root / SELF, 'admission must execute its selected source')
    author = author_at(root)
    domain = create_domain(root, a.output.absolute(), author.api_at(root).read(root, author.BINDING), expected_runtime=dict(commit=a.runtime_commit, tree=a.runtime_tree))
    print(json.dumps(domain.report(), sort_keys=True, indent=2))
if __name__ == '__main__':
    os.umask(18)
    main()
