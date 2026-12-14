# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit fixed compiler selections for complete retained post-fork gates.

Original programs remain physical, fixed Git inputs. Derived programs have
their own physical files and source relations. No old image pin or deadline is
changed, and the ordinary current public compiler performs the full admission.
"""
from __future__ import annotations
import ast
from hashlib import sha1, sha256
import importlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import types

HERE = 'authoring/ssh_master_async'
SELF = HERE + '/current_compiler_provider.py'
PROFILE = 'native/current_hia_compiler_fc5e8e05.json'
PROFILE_PIN = {'bytes': 734, 'sha256': 'dc5fa540fe3138186aaf2f91035dc013f351b1cec4dc31d27c64ceb9e4e07ed2'}
COMMIT = 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
TREE = '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
PRIOR_COMMIT = 'd5e29598a4834e65e283099c20b3cfb6cb69c0e2'
PRIOR_TREE = 'c676011df0d5e6edf312fffcc1f7d4927582d47e'
IMAGE = {'bytes': 646696, 'sha256': 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'}
REFERENCE_COLD = {'bytes': 263545, 'sha256': '0befbd701183aec776391bec943f3200ab9d2ff76d723a111bd2658fea59b63d'}
REFERENCE_OWNER = {'bytes': 464, 'sha256': '6d9e908aeb9ed48e57e417c2fd72a22a0feac8aec8389e8700e50ba7780242d4'}
PROFILE_7D = 'native/current_hia_compiler_7dffa867.json'
PROFILE_7D_PIN = {'bytes': 734, 'sha256': 'cb7a480c8ac6b899e565424307bc35d8b4af5f5d8f386a656e6ebcdec64a246b'}
COMMIT_7D = '7dffa867f8fa6cea68ecc1eafb373196850c0468'
TREE_7D = '130667e9d57b92df699d141ce003bfbfa786fa96'
REFERENCE_7D_COLD = {'bytes': 263544, 'sha256': 'ca2b3ae374a0e46d5f43ba7f0cb25c5a60e0bb707b12c82ee26b256db1b33bca'}
REFERENCE_7D_OWNER = {'bytes': 464, 'sha256': '37a10974221cce57556246272876aad19841c749acb7868ddf38d47a7f1b0cc6'}
PROFILE_7D_REBUILT = 'native/current_hia_compiler_7dffa867_rebuilt_20261209.json'
PROFILE_7D_REBUILT_PIN = PROFILE_7D_PIN
REFERENCE_7D_REBUILT_COLD = {'bytes': 263545, 'sha256': '0728aad20de0855a6814f0fddd3a7c60ec869057980fea1c76f4b6cb25c399cf'}
REFERENCE_7D_REBUILT_OWNER = {'bytes': 464, 'sha256': 'f38d32d910d68a232043694b06558eb0fe047e50d329da489b4ab5bb2b9ad6e6'}
REBUILT_RELATION = HERE + '/REBUILT_20261209_SOURCE_RELATION.json'
REBUILT_PRIOR_COMMIT = '53ce7d73e4e849aea6eeb96d7d0591f6213d626f'
REBUILT_PRIOR_BINDING = {'bytes': 547807, 'sha256': 'a663cdd74387c53b27137bcf608f7bd942986ce62e6cd8b9d1304a036ee9c1cc'}
REBUILT_PRIOR_MAP = {'bytes': 419256, 'sha256': '1a9d8a18e311b2c9c9d90886816d8e12a0194f80bcf19b876dcef29921e81870'}
REBUILT_PRIOR_OWNER = {'bytes': 21508, 'sha256': '1563337c10c03615c686f885931587e5c20795f620bd5aa4bb12e98bf2096afb'}
REBUILT_PRIOR_SOURCES = {
    SELF: {'bytes': 37915, 'sha256': 'ef5780fea47884a1d2728cd71b414daeec87fa037259959b0e82f8ba89236cd1'},
    'tests/test_hia_source_capture.py': {'bytes': 44109, 'sha256': '981fd5202c386093f383095b52e5f7b45d6488625f75d1a87f11c1295892847e'},
}
ORIGINAL_LIMIT_SECONDS = 300
PRIOR_BINDING = {'bytes': 543924, 'sha256': '9a4d66c855810023988f4ce9d29916c761cc2bfa2a61719ea12fa2a2db33a148'}
ORIGINALS = {
    'qualify_root.py': (17945, 'cfc89c1ff6824900555f59b8e44713254ba5a2135b9f3f58fcb2deb85ccbe430'),
    'qualify_worker.py': (9680, '1b2b0ea3828a6b2175bf44229037fea5293760b2020f1cd6479d42969728ee39'),
    'qualify_parent.py': (11493, 'eeb0d1ad4fb25243c2b82f003ed4d6aea993683c4e1b51efce54da27a0c0d596'),
    'qualify_effects.py': (14819, 'b1e99ea63f76e60333a25d779146982396903266b8b2fdde38008e560b27725c'),
    'qualify_custody.py': (14476, 'e5a669749d8c5f49270baa7aebc21134b95b7d584e3d1e336bc2ef46b9962e50'),
    'qualify_prequeue.py': (16391, 'aaf2d35b539f5417786b2e5bb8b00946c39e415494045dad0e85b5186f30760a'),
    'qualify_spawn_error.py': (9512, '6e769059ea0f35b516d6ac89fb5e25cd63ffca6e726e507a53f851850ed393aa'),
    'qualify_postfork.py': (11676, '663f98760ce48170611d92c963033af1e4de5a905fa88aa5d30e21ff66b76802'),
}
READERS = {
    'scripts/public_current_member_compiler.py': (22373, '3a7ee4cef0a770c4118bf60695813e77a624807fb63368d86fc02ef27d3bdb34'),
    'scripts/public_hia_service_compiler.py': (30054, '811fd31316e53fd5ed83d9cd5713aed094e37e8c094e160630466f6614e5c108'),
    'native/current_hia_compiler_d5e29598.json': (734, 'ad06801878449dcb39a82a3004f1cc6f543102adc019178a85ff83830946ef2b'),
    'authoring/current_ssh_mux/qualify.py': (23635, '59062f67152e12d898607f51e92fd0ed66dfa9836834854c0e92829b8ddcb217'),
    HERE + '/read_postfork.py': (19370, '8384a48c90b32f46ca852baf53d476f9f2ee6c3cb8191c37cb6592b5de6f5424'),
    HERE + '/read_root.py': (6700, '1b0d90db1c8b44596e5d7b8f200ed0308f78f59b5b868564039d38a8f6d20653'),
    HERE + '/read_parent.py': (8908, '768a1d46e941c8642a6cd989dba49cf57d2f4ac6d345ede94258eb746a507e97'),
    'native/current_ssh_mux_d5e29598.json': (12464, '1dfea955844fe26ee67a0d27ce803b541546dd5dfed33be939df0c9f768ada17'),
}
NEW_SOURCES = (PROFILE, SELF, HERE + '/qualify_postfork_fc5e.py',
               HERE + '/read_postfork_fc5e.py', HERE + '/test_current_compiler_provider.py',
               HERE + '/CURRENT_COMPILER_PROVIDER.md')
RETAINED_BINDINGS = tuple(HERE + '/' + name for name in (
    'qualify_root.py', 'qualify_worker.py', 'qualify_parent.py', 'qualify_effects.py',
    'qualify_custody.py', 'qualify_prequeue.py', 'qualify_spawn_error.py',
    'read_root.py', 'read_parent.py'))
BINDING_ADDITIONS = NEW_SOURCES + RETAINED_BINDINGS
CAPTURE_RELATION = 'authoring/source_capture_20261209/RELATION.json'
CAPTURE_RELATION_PIN = {'bytes': 72560, 'sha256': '8e2a3af52ea5b55772bece0a81aeaf3101002861f16727aac61557675f6e4c61'}
PROVIDER_RELATION = 'authoring/source_capture_20261209/PROVIDER_RELATION.json'
CAPTURE_MAP = '.github/scripts/hia_runtime_public_source_relation.json'
CAPTURE_OWNER = 'scripts/hia_native_public_source.py'
CAPTURE_HELPER = 'authoring/current_public_compiler/service_helper_image_composition.json'
CAPTURE_PRIOR_MAP = {'bytes': 410213, 'sha256': '0fcb97bc6ef3cd36982a5c7f2dc3a13e8b2f96ada0e05d26678509f8c02b30c4'}
CAPTURE_PRIOR_BINDING = {'bytes': 546454, 'sha256': '1490568e99c107ed41b12187d84c8d8a340019a9c8bbca7dfd8e5cb83509c79e'}
CAPTURE_PRIOR_OWNER = {'bytes': 19123, 'sha256': '7f1121a13d0f70f603bbfdf2bd82c010c4d129424545c1ea03a668341534c6a5'}
CAPTURE_PRIOR_HELPER = {'bytes': 17161, 'sha256': '79cda715d206ec10835c93bb9841308414cd3b1355e443d2551bd20abdbc16f1'}
CAPTURE_ADDITIONS = ('tests/test_hia_source_capture.py', CAPTURE_RELATION,
                     'docs/hia-source-capture-20261209.md', PROVIDER_RELATION)
SELECTION_ADDITIONS = (PROFILE_7D, HERE + '/qualify_postfork_7dffa867.py',
                       HERE + '/read_postfork_7dffa867.py',
                       HERE + '/test_7dffa867_compiler_provider.py')
REBUILT_ADDITIONS = (PROFILE_7D_REBUILT,
    HERE + '/qualify_postfork_7dffa867_rebuilt_20261209.py',
    HERE + '/read_postfork_7dffa867_rebuilt_20261209.py',
    HERE + '/test_7dffa867_rebuilt_20261209_compiler_provider.py',
    HERE + '/author_rebuilt_20261209_campaign.py', REBUILT_RELATION)
SELECTION_ADDITIONS += REBUILT_ADDITIONS
REGISTRY_CAPTURE_MEMBER = 'scripts/hia_native_route_registry.py'
READER_FOLLOWUP_PRIOR_COMMIT = '413d0984dd5e3cf40909c264a728d69780668d04'
READER_FOLLOWUP_PRIOR_TREE = '1647b6964b2112a2f7ff35bd643568267894d7a8'
READER_FOLLOWUP_PRIOR_BINDING = {'bytes': 548939, 'sha256': '6312d74131ce3d813cbd85db60637ee715a5a872b573a07b6c997064ac052a8d'}
READER_FOLLOWUP_PRIOR_MAP = {'bytes': 420874, 'sha256': 'cb9476bd96720c26895c1e6b5e023d3c93b756c3213d83d184efe73606f57536'}
READER_FOLLOWUP_PRIOR_OWNER = {'bytes': 21508, 'sha256': 'd4bc95e9f8ab45dece92fd54c12362f13731d9ef0c83cfa13a450307a0047ea4'}
READER_FOLLOWUP_PRIOR_PROVIDER_RELATION = {'bytes': 58683, 'sha256': '5f53b134df15edf2d99ce6830a0f00a081091acbef24fa9c2291b35d84d12c7f'}
READER_FOLLOWUP_PRIOR_SOURCES = {'scripts/hia_native_route_registry.py': {'bytes': 34088, 'sha256': 'a99f5909e9c6bd3552278574aa6a64c6c55aaa75c1b5a4a1d0b3d190df3180e6'}, 'authoring/main_runtime_composition/ADMISSION_PROGRAMS.json': {'bytes': 237744, 'sha256': '161480c179463039e7cc1b2c1a7d89cfdf15308311717b3ee7beae6a2019bddd'}, 'authoring/source_capture_20261209/RELATION.json': {'bytes': 54287, 'sha256': '5b6e5769ef48e53876b91038da494420abeb6217039b411455e4c6fba7a92fe5'}, 'authoring/ssh_master_async/current_compiler_provider.py': {'bytes': 44640, 'sha256': '8bfa45730957ae2e94e06a596fad2e53c3c76c2e76af98a2f59911475fcde1da'}, 'tests/test_hia_source_capture.py': {'bytes': 44652, 'sha256': '1fd0d4637a49e1bd6e3f247a1f4bcd77b08aa4e89d53e2aacd45fde681fe4b16'}, 'docs/hia-source-capture-20261209.md': {'bytes': 13400, 'sha256': 'c65520236c4b379ae46c82b5e77195bb0a03245d0bae3cc1da4af512b031b6b4'}}
MAIN_CAPTURE_MEMBERS = ('authoring/main_runtime_composition/read_relation.py', 'authoring/main_runtime_composition/compose.py', 'authoring/main_runtime_composition/rust_inputs.json', 'authoring/main_runtime_composition/ADMISSION_PROGRAMS.json', 'authoring/public_observation_composition/author_configuration.py', 'native/public_observation_config_validation_composition.json')
PROVIDER_REPLACEMENTS = (SELF, HERE + '/test_current_compiler_provider.py',
                         HERE + '/CURRENT_COMPILER_PROVIDER.md')
BINDING_REPLACEMENTS = {'authoring/ssh_master_lifecycle/author_postfork_custody.py': {'before': {'bytes': 6128, 'sha256': 'e32bbaca3f7004985df4cb48fb8eb824892aa1c6a9190d427a483693776bad4c'}, 'after': {'bytes': 17768, 'sha256': 'decd191eef8bda5bbd45339a2636521bd3bec1d591868b85ede8757ace0092ec'}}, 'authoring/ssh_master_lifecycle/postfork_custody.pseudo': {'before': {'bytes': 21076, 'sha256': '5835fcc31adbf8f20f6e9f33e7baa20962b4313cce660656754f828b2f60b338'}, 'after': {'bytes': 21552, 'sha256': 'e064f4c3c3f5ad3dacf41c9f50fabc1acee9ed5bec4dcc96f8767ad29eb949e7'}}, 'authoring/ssh_master_lifecycle/postfork_custody.hepta': {'before': {'bytes': 245094, 'sha256': '8dc00f1d276e64e269cd63c5954d817de00a5a9f0e24d7f8447294d14dc1b7fb'}, 'after': {'bytes': 236272, 'sha256': '193e3ec189a3ea2b81a45727e47611ba324b53f28fd9bff5fd0832bb133f40a1'}}, 'authoring/ssh_master_lifecycle/postfork_custody_composition.json': {'before': {'bytes': 4974, 'sha256': 'c2b1ea907a8070c2126a9080527b9993cc28b4139a66406d31a47ee89cda8ab4'}, 'after': {'bytes': 15984, 'sha256': '67b06e4ddb388582b1a3c9b0c0bf7c1e90f764e0f5c28046eb24ef0b310dfd91'}}}
_EXECUTED_PATH = Path(__file__).absolute()
_EXECUTED_SOURCE = _EXECUTED_PATH.read_bytes()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def expected(pair):
    return {'bytes': pair[0], 'sha256': pair[1]}


def compiler_selection(profile):
    """Select a distinct physical campaign without changing any earlier tuple."""
    require(type(profile) is str and profile in (PROFILE, PROFILE_7D, PROFILE_7D_REBUILT),
            'an explicitly supported complete compiler campaign is required')
    if profile == PROFILE:
        return {'profile': PROFILE, 'profile_pin': PROFILE_PIN, 'commit': COMMIT,
                'tree': TREE, 'image': IMAGE, 'cold': REFERENCE_COLD,
                'owner': REFERENCE_OWNER, 'relation_schema':
                'hepta.runtime.fc5e-qualifier-source-relation.v1'}
    if profile == PROFILE_7D_REBUILT:
        return {'profile': PROFILE_7D_REBUILT, 'profile_pin': PROFILE_7D_REBUILT_PIN,
                'commit': COMMIT_7D, 'tree': TREE_7D, 'image': IMAGE,
                'cold': REFERENCE_7D_REBUILT_COLD, 'owner': REFERENCE_7D_REBUILT_OWNER,
                'relation_schema': 'hepta.runtime.7dffa867_rebuilt_20261209-qualifier-source-relation.v1'}
    return {'profile': PROFILE_7D, 'profile_pin': PROFILE_7D_PIN, 'commit': COMMIT_7D,
            'tree': TREE_7D, 'image': IMAGE, 'cold': REFERENCE_7D_COLD,
            'owner': REFERENCE_7D_OWNER, 'relation_schema':
            'hepta.runtime.7dffa867-qualifier-source-relation.v1'}


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate provider JSON key')
        value[key] = item
    return value


def physical(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'canonical single-link provider input required')
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
    identity = {key: getattr(before, key) for key in fields}
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        require(all(getattr(opened, key) == value for key, value in identity.items()),
                'provider input changed before physical open')
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        observed = os.fstat(descriptor)
        require(all(getattr(observed, key) == value for key, value in identity.items()),
                'provider input changed during physical read')
        after = path.lstat()
        require(all(getattr(after, key) == value for key, value in identity.items())
                and len(raw) == before.st_size, 'provider path changed during physical read')
        return raw, identity
    finally:
        os.close(descriptor)


def read(path):
    return physical(path)[0]


def file_identity(path):
    path = Path(path).absolute()
    status = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(status.st_mode)
            and status.st_nlink == 1 and status.st_uid == os.geteuid(),
            'ordinary owned physical evidence required')
    return {key: getattr(status, key) for key in
            ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def put(path, raw):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw if isinstance(raw, bytes) else encode(raw))


def source_capture_relation():
    root = _EXECUTED_PATH.parents[2]
    raw = read(root / CAPTURE_RELATION)
    require(pin(raw) == CAPTURE_RELATION_PIN, 'fixed source capture correction differs')
    return json.loads(raw, object_pairs_hook=unique)


def exact_inverse(raw, row):
    require(pin(raw) == row['current'], 'current source correction pin differs')
    text = raw.decode('utf-8')
    for change in reversed(row['changes']):
        require(type(change['count']) is int and change['count'] > 0
                and change['before'] != change['after']
                and text.count(change['after']) == change['count'],
                'source correction inverse anchor differs')
        text = text.replace(change['after'], change['before'])
    previous = text.encode()
    require(pin(previous) == row['prior'], 'complete preceding source correction differs')
    for change in row['changes']:
        require(text.count(change['before']) == change['count'], 'source correction forward anchor differs')
        text = text.replace(change['before'], change['after'])
    require(text.encode() == raw, 'source correction forward reconstruction differs')
    return previous



def reader_followup_relation():
    """Read the additional relation without altering the retained 413 campaign."""
    root = _EXECUTED_PATH.parents[2]
    raw = read(root / PROVIDER_RELATION)
    value = json.loads(raw, object_pairs_hook=unique)
    correction = value.pop('reader_followup_413', None)
    require(type(correction) is dict
            and set(correction) == {'schema', 'prior_commit', 'prior_tree', 'files',
                                    'historical_qualification_transferred',
                                    'native_campaigns_qualified', 'current_product_qualified'}
            and correction['schema'] == 'hepta.runtime.rebuilt-reader-followup-source.v1'
            and correction['prior_commit'] == READER_FOLLOWUP_PRIOR_COMMIT
            and correction['prior_tree'] == READER_FOLLOWUP_PRIOR_TREE
            and set(correction['files']) == set(READER_FOLLOWUP_PRIOR_SOURCES)
            and all(correction[key] is False for key in (
                'historical_qualification_transferred', 'native_campaigns_qualified',
                'current_product_qualified')),
            'complete reader-followup source domain or qualification differs')
    previous = encode(value)
    require(pin(previous) == READER_FOLLOWUP_PRIOR_PROVIDER_RELATION,
            'complete retained provider relation differs')
    for name, expected in READER_FOLLOWUP_PRIOR_SOURCES.items():
        row = correction['files'][name]
        require(set(row) == {'prior', 'current', 'changes'} and row['prior'] == expected,
                'reader-followup changed a complete retained source identity')
    return correction, raw, previous


def reader_followup_source_predecessor(name, raw):
    require(name in READER_FOLLOWUP_PRIOR_SOURCES,
            'unknown reader-followup source predecessor')
    correction, _, _ = reader_followup_relation()
    return exact_inverse(raw, correction['files'][name])


def reader_followup_binding_predecessor(raw):
    """Project the current complete physical tuple to the unmodified 413 tuple.

    The old campaign then executes its original complete 413-to-53 relation.
    Both original campaign source reads and terminal checks remain mandatory.
    No file contents or admission outcomes are memoized across calls.
    """
    root = _EXECUTED_PATH.parents[2]
    correction, relation_raw, previous_relation = reader_followup_relation()
    value = json.loads(raw, object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.public-source-closure.v2'
            and type(value.get('sources')) is dict and len(value['sources']) == 2623,
            'complete current reader-followup binding domain differs')
    names = set(READER_FOLLOWUP_PRIOR_SOURCES) | {PROVIDER_RELATION, CAPTURE_MAP, CAPTURE_OWNER}
    current = {name: read(root / name) for name in sorted(names)}
    require(current[PROVIDER_RELATION] == relation_raw,
            'reader-followup provider relation changed between physical reads')
    for name, body in current.items():
        require(value['sources'].get(name) == pin(body),
                'reader-followup source is not physically bound: ' + name)
    previous = {name: exact_inverse(current[name], correction['files'][name])
                for name in READER_FOLLOWUP_PRIOR_SOURCES}
    previous[PROVIDER_RELATION] = previous_relation
    mapping = json.loads(current[CAPTURE_MAP], object_pairs_hook=unique)

    def record(body):
        return {**pin(body), 'mode': 0o644,
                'git_blob': sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()}

    for name, body in previous.items():
        require(mapping['additions'].get(name) == record(current[name]),
                'reader-followup current complete public source member differs: ' + name)
        mapping['additions'][name] = record(body)
        value['sources'][name] = pin(body)
    previous[CAPTURE_MAP] = encode(mapping)
    require(pin(previous[CAPTURE_MAP]) == READER_FOLLOWUP_PRIOR_MAP,
            'complete retained 413 public source map differs')
    owner = current[CAPTURE_OWNER].decode()
    selected = 'MAP_PIN = ' + repr(pin(current[CAPTURE_MAP])) + '\n'
    retained = 'MAP_PIN = ' + repr(READER_FOLLOWUP_PRIOR_MAP) + '\n'
    require(owner.count(selected) == 1, 'reader-followup public source map selection differs')
    previous[CAPTURE_OWNER] = owner.replace(selected, retained, 1).encode()
    require(pin(previous[CAPTURE_OWNER]) == READER_FOLLOWUP_PRIOR_OWNER,
            'complete retained 413 public source owner differs')
    value['sources'][CAPTURE_MAP] = READER_FOLLOWUP_PRIOR_MAP
    value['sources'][CAPTURE_OWNER] = READER_FOLLOWUP_PRIOR_OWNER
    require(value['public_hia_service_extension']['source_relation'] == pin(current[CAPTURE_MAP]),
            'reader-followup current public metadata differs')
    value['public_hia_service_extension']['source_relation'] = READER_FOLLOWUP_PRIOR_MAP
    restored = encode(value)
    require(pin(restored) == READER_FOLLOWUP_PRIOR_BINDING,
            'complete retained 413 binding or metadata differs')
    return restored, current, previous


def rebuilt_relation():
    root = _EXECUTED_PATH.parents[2]
    value = json.loads(read(root / REBUILT_RELATION), object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.rebuilt-20261209-source-relation.v1'
            and value.get('predecessor_commit') == REBUILT_PRIOR_COMMIT
            and value.get('predecessor_tree') == '70dee76a39d52469c3248f64c9eddeaefdc8a4d0'
            and value.get('predecessor_binding') == REBUILT_PRIOR_BINDING
            and value.get('predecessor_map') == REBUILT_PRIOR_MAP
            and value.get('predecessor_owner') == REBUILT_PRIOR_OWNER
            and value.get('additions') == list(REBUILT_ADDITIONS)
            and value.get('selection') == compiler_selection(PROFILE_7D_REBUILT)
            and value.get('actual_cold_profile_author') == {
                'bytes': 34381, 'sha256': 'fdb04d7ff7c1db3a1bba965dba8d4d6facbc4ad34aa6da84f011b95a3137f642'}
            and set(value.get('files', {})) == set(REBUILT_PRIOR_SOURCES)
            and all(value.get(key) is False for key in (
                'native_postfork_qualified', 'historical_qualification_transferred',
                'original_limits_changed', 'original_native_cases_changed',
                'current_product_qualified', 'production_activated')),
            'complete rebuilt campaign source relation differs')
    for name, prior in REBUILT_PRIOR_SOURCES.items():
        require(value['files'][name]['prior'] == prior,
                'rebuilt campaign changed a complete preceding source identity')
    return value


def rebuilt_source_predecessor(name, raw):
    require(name in REBUILT_PRIOR_SOURCES, 'unknown rebuilt campaign source predecessor')
    raw = reader_followup_source_predecessor(name, raw)
    return exact_inverse(raw, rebuilt_relation()['files'][name])


def rebuilt_binding_predecessor(raw):
    """Reconstruct all 2,617 preceding inputs and metadata before the old inverses."""
    raw, followup_captured, followup_previous = reader_followup_binding_predecessor(raw)
    root = _EXECUTED_PATH.parents[2]
    relation = rebuilt_relation()
    value = json.loads(raw, object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.public-source-closure.v2'
            and type(value.get('sources')) is dict
            and len(value['sources']) == 2617 + len(REBUILT_ADDITIONS),
            'complete rebuilt campaign source inventory differs')
    names = set(REBUILT_ADDITIONS) | set(REBUILT_PRIOR_SOURCES) | {CAPTURE_MAP, CAPTURE_OWNER}
    current = {name: read(root / name) for name in sorted(names)}
    for name, body in tuple(current.items()):
        if name in followup_previous:
            require(body == followup_captured[name],
                    'reader-followup input changed during original campaign readback: ' + name)
            current[name] = followup_previous[name]
    for name, body in current.items():
        require(value['sources'].get(name) == pin(body),
                'rebuilt campaign current source is not physically bound: ' + name)
    mapping = json.loads(current[CAPTURE_MAP], object_pairs_hook=unique)
    def record(body):
        return {**pin(body), 'mode': 0o644,
                'git_blob': sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()}
    for name in (*REBUILT_ADDITIONS, *REBUILT_PRIOR_SOURCES):
        require(mapping['additions'].get(name) == record(current[name]),
                'rebuilt campaign complete current public map member differs')
    previous_sources = {name: exact_inverse(current[name], relation['files'][name])
                        for name in REBUILT_PRIOR_SOURCES}
    for name in REBUILT_ADDITIONS:
        del mapping['additions'][name]
        del value['sources'][name]
    for name, body in previous_sources.items():
        mapping['additions'][name] = record(body)
        value['sources'][name] = pin(body)
    previous_map = encode(mapping)
    require(pin(previous_map) == REBUILT_PRIOR_MAP,
            'complete preceding 53ce7d73 public source map differs')
    owner = current[CAPTURE_OWNER].decode()
    selected = 'MAP_PIN = ' + repr(pin(current[CAPTURE_MAP])) + '\n'
    previous = 'MAP_PIN = ' + repr(REBUILT_PRIOR_MAP) + '\n'
    require(owner.count(selected) == 1, 'rebuilt public owner map selection differs')
    previous_owner = owner.replace(selected, previous, 1).encode()
    require(pin(previous_owner) == REBUILT_PRIOR_OWNER,
            'complete preceding 53ce7d73 public owner differs')
    value['sources'][CAPTURE_MAP] = REBUILT_PRIOR_MAP
    value['sources'][CAPTURE_OWNER] = REBUILT_PRIOR_OWNER
    require(value['public_hia_service_extension']['source_relation'] == pin(current[CAPTURE_MAP]),
            'rebuilt campaign public map metadata differs')
    value['public_hia_service_extension']['source_relation'] = REBUILT_PRIOR_MAP
    restored = encode(value)
    require(pin(restored) == REBUILT_PRIOR_BINDING,
            'complete preceding 53ce7d73 binding or metadata differs')
    return restored


def reader_predecessor(name, raw):
    correction = source_capture_relation()
    row = correction['files'].get(name)
    return raw if row is None else exact_inverse(raw, row)


def provider_predecessor(name, raw):
    if name == SELF:
        raw = rebuilt_source_predecessor(name, raw)
    root = _EXECUTED_PATH.parents[2]
    relation = json.loads(read(root / PROVIDER_RELATION), object_pairs_hook=unique)
    require(relation.get('schema') == 'hepta.runtime.capture-provider-source-relation.v1'
            and relation.get('native_qualified') is False
            and set(relation['files']) == set(PROVIDER_REPLACEMENTS),
            'explicit provider integration source relation differs')
    row = relation['files'][name]
    fixed = source_capture_relation()['source_graph_preservation']['previously_unregistered_inputs'][name]
    require(row['prior'] == fixed, 'provider integration changed its original source pin')
    return exact_inverse(raw, row)


def main_source_predecessor(name, raw):
    correction = source_capture_relation()['main_source_capture']
    require(set(correction['files']) == set(MAIN_CAPTURE_MEMBERS)
            and correction['current_product_qualified'] is False
            and correction['historical_qualification_transferred'] is False,
            'complete main capture source domain or qualification differs')
    require(name in MAIN_CAPTURE_MEMBERS, 'unknown main capture predecessor')
    row = correction['files'][name]
    def complete(body):
        return {**pin(body), 'git_blob': sha1(
            b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()}
    require(complete(raw) == row['current'], 'complete current main capture source differs')
    selected = {**row, 'prior': {key: row['prior'][key] for key in ('bytes', 'sha256')},
                'current': {key: row['current'][key] for key in ('bytes', 'sha256')}}
    previous = exact_inverse(raw, selected)
    require(complete(previous) == row['prior'], 'complete prior main capture Git source differs')
    return previous


def registry_source_predecessor(raw):
    correction = source_capture_relation()['registry_source_owner']
    require(set(correction['files']) == {REGISTRY_CAPTURE_MEMBER}
            and correction['current_product_qualified'] is False
            and correction['historical_qualification_transferred'] is False,
            'complete registry capture source domain or qualification differs')
    row = correction['files'][REGISTRY_CAPTURE_MEMBER]
    def complete(body):
        return {**pin(body), 'git_blob': sha1(
            b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()}
    require(complete(raw) == row['current'], 'complete current registry source differs')
    selected = {**row, 'prior': {key: row['prior'][key] for key in ('bytes', 'sha256')},
                'current': {key: row['current'][key] for key in ('bytes', 'sha256')}}
    previous = exact_inverse(raw, selected)
    require(complete(previous) == row['prior'], 'complete prior registry Git source differs')
    return previous


def capture_binding_predecessor(raw):
    """Compose the descriptor correction before the unchanged 2,609-source gate.

    The current helpers remain the executable sources. Only complete checked
    source identities are projected for the historical relationship; no old
    helper is imported, and no native/case/deadline qualification is inherited.
    """
    rebuilt_binding_predecessor(raw)
    root = _EXECUTED_PATH.parents[2]
    correction = source_capture_relation()
    value = json.loads(raw, object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.public-source-closure.v2'
            and type(value.get('sources')) is dict
            and len(value['sources']) == 2613 + len(SELECTION_ADDITIONS),
            'complete capture-corrected provider source domain required')
    retained = correction['source_graph_preservation']
    require(tuple(retained['new_sources']) == CAPTURE_ADDITIONS
            and retained['prior_binding'] == CAPTURE_PRIOR_BINDING,
            'capture correction changed its complete preceding domain')
    names = (set(CAPTURE_ADDITIONS) | set(SELECTION_ADDITIONS)
             | set(correction['files']) | set(PROVIDER_REPLACEMENTS))
    names.update((CAPTURE_MAP, CAPTURE_OWNER, CAPTURE_HELPER))
    names.update(MAIN_CAPTURE_MEMBERS)
    names.add(REGISTRY_CAPTURE_MEMBER)
    physical_sources = {name: read(root / name) for name in sorted(names)}
    for name, body in physical_sources.items():
        require(value['sources'].get(name) == pin(body), 'capture provider source is not bound: ' + name)
    previous_sources = {name: reader_predecessor(name, physical_sources[name])
                        for name in correction['files']}
    previous_sources.update({name: provider_predecessor(name, physical_sources[name])
                             for name in PROVIDER_REPLACEMENTS})
    previous_sources.update({name: main_source_predecessor(name, physical_sources[name])
                             for name in MAIN_CAPTURE_MEMBERS})
    previous_sources[REGISTRY_CAPTURE_MEMBER] = registry_source_predecessor(
        physical_sources[REGISTRY_CAPTURE_MEMBER])
    helper = json.loads(physical_sources[CAPTURE_HELPER], object_pairs_hook=unique)
    helper_row = helper['files']['scripts/public_current_service_helper.py']
    capture_row = correction['files']['scripts/public_current_service_helper.py']
    count = len(capture_row['changes'])
    require(helper_row['current'] == capture_row['current']
            and helper_row['changes'][-count:] == capture_row['changes'],
            'complete helper capture composition differs')
    helper_row['changes'] = helper_row['changes'][:-count]
    helper_row['current'] = capture_row['prior']
    previous_sources[CAPTURE_HELPER] = encode(helper)
    require(pin(previous_sources[CAPTURE_HELPER]) == CAPTURE_PRIOR_HELPER,
            'complete preceding helper composition differs')
    mapping = json.loads(physical_sources[CAPTURE_MAP], object_pairs_hook=unique)
    for name in (*CAPTURE_ADDITIONS, *SELECTION_ADDITIONS,
                 *retained['previously_unregistered_inputs']):
        body = read(root / name)
        require(mapping['additions'].get(name) == {**pin(body), 'mode': 0o644,
                    'git_blob': sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()},
                'capture source map member differs: ' + name)
        del mapping['additions'][name]
    for name in (*correction['files'], CAPTURE_HELPER, *MAIN_CAPTURE_MEMBERS, REGISTRY_CAPTURE_MEMBER):
        current, previous = physical_sources[name], previous_sources[name]
        require(mapping['additions'].get(name) == {**pin(current), 'mode': 0o644,
                    'git_blob': sha1(b'blob ' + str(len(current)).encode() + b'\0' + current).hexdigest()},
                'capture source map replacement differs: ' + name)
        mapping['additions'][name] = {**pin(previous), 'mode': 0o644,
            'git_blob': sha1(b'blob ' + str(len(previous)).encode() + b'\0' + previous).hexdigest()}
    previous_sources[CAPTURE_MAP] = encode(mapping)
    require(pin(previous_sources[CAPTURE_MAP]) == CAPTURE_PRIOR_MAP,
            'complete preceding public source map differs')
    owner = physical_sources[CAPTURE_OWNER].decode()
    actual_line = 'MAP_PIN = ' + repr(pin(physical_sources[CAPTURE_MAP])) + '\n'
    require(owner.count(actual_line) == 1, 'current producer does not bind its actual complete source map')
    owner_relation = correction['public_source_owner']
    owner = owner.replace(actual_line, owner_relation['prior_map_pin_line'], 1)
    require(pin(owner.encode()) == owner_relation['corrected_with_prior_map_pin'],
            'complete corrected public source producer differs')
    for change in reversed(owner_relation['changes']):
        require(owner.count(change['after']) == 1, 'source producer inverse anchor differs')
        owner = owner.replace(change['after'], change['before'], 1)
    require(pin(owner.encode()) == owner_relation['prior'], 'preceding source producer inverse differs')
    owner = owner.replace(owner_relation['prior_map_pin_line'],
                          'MAP_PIN = ' + repr(CAPTURE_PRIOR_MAP) + '\n', 1)
    previous_sources[CAPTURE_OWNER] = owner.encode()
    require(pin(previous_sources[CAPTURE_OWNER]) == CAPTURE_PRIOR_OWNER,
            'complete original provider source producer differs')
    for name in CAPTURE_ADDITIONS + SELECTION_ADDITIONS:
        del value['sources'][name]
    for name, previous in previous_sources.items():
        value['sources'][name] = pin(previous)
    require(value['public_hia_service_extension']['source_relation'] == pin(physical_sources[CAPTURE_MAP]),
            'current public metadata source relation differs')
    value['public_hia_service_extension']['source_relation'] = CAPTURE_PRIOR_MAP
    composition = 'native/public_observation_config_validation_composition.json'
    require(value['current_catalog_validator']['composition'] == composition
            and value['current_catalog_validator']['composition_identity'] == pin(physical_sources[composition]),
            'actual current main catalog composition identity differs')
    value['current_catalog_validator']['composition_identity'] = pin(previous_sources[composition])
    previous = encode(value)
    require(pin(previous) == CAPTURE_PRIOR_BINDING,
            'complete source capture predecessor or registration metadata changed')
    return previous


def binding_predecessor(raw):
    raw = capture_binding_predecessor(raw)
    value = json.loads(raw, object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.public-source-closure.v2'
            and type(value.get('sources')) is dict
            and len(value['sources']) == 2609 and set(BINDING_ADDITIONS) <= value['sources'].keys(),
            'exact current provider source extension required')
    for name in RETAINED_BINDINGS:
        fixed = ORIGINALS[name.rsplit('/', 1)[1]] if name.rsplit('/', 1)[1] in ORIGINALS else READERS[name]
        require(value['sources'][name] == expected(fixed), 'complete retained qualification source binding differs')
    for name, relation in BINDING_REPLACEMENTS.items():
        require(value['sources'].get(name) == relation['after'],
                'exact current postfork partition source binding differs')
        value['sources'][name] = relation['before']
    for name in BINDING_ADDITIONS:
        del value['sources'][name]
    original = encode(value)
    require(pin(original) == PRIOR_BINDING, 'complete preceding source binding or registration metadata changed')
    return original


def guard_nodes(raw):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
            if isinstance(node, (ast.Assert, ast.Raise))
            or isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == 'require']


def derive(kind, raw, *, compiler_profile=PROFILE):
    """Only a named compiler selection, source locator and loader binding vary."""
    selection = compiler_selection(compiler_profile)
    require(kind in ORIGINALS and pin(raw) == expected(ORIGINALS[kind]),
            'complete original qualifier source differs')
    text = raw.decode('utf-8')
    require('__provider_' not in text, 'original qualifier already contains a provider')
    changes = []
    def replace(before, after, count):
        nonlocal text
        require(before != after and text.count(before) == count and after not in text,
                'provider source transformation is ambiguous')
        text = text.replace(before, after)
        changes.append({'before': before, 'after': after, 'count': count})
    count = text.count('Path(__file__)')
    require(count >= 1, 'original qualifier has no physical source locator')
    replace('Path(__file__)', 'Path(__provider_source_path__)', count)
    if kind == 'qualify_root.py':
        replace('HEPTA_COMMIT = "' + PRIOR_COMMIT + '"',
                'HEPTA_COMMIT = "' + selection['commit'] + '"', 1)
        replace('HEPTA_TREE = "' + PRIOR_TREE + '"',
                'HEPTA_TREE = "' + selection['tree'] + '"', 1)
        replace('                compiler_profile="native/current_hia_compiler_d5e29598.json")',
                '                compiler_profile="' + selection['profile'] + '")\n'
                '            __provider_context_admitted__(self)', 1)
    loader = 'load' if kind == 'qualify_worker.py' else 'module'
    tree = ast.parse(raw)
    require(sum(isinstance(node, ast.FunctionDef) and node.name == loader for node in tree.body) == 1,
            'original qualifier loader inventory differs')
    tail = '\n' + loader + ' = __provider_bind_loader__(' + loader + ', ' + repr(kind) + ')\n'
    derived = (text + tail).encode()
    require(guard_nodes(derived) == guard_nodes(raw), 'an original guard changed')
    inverse = text
    for row in reversed(changes):
        require(inverse.count(row['after']) == row['count'], 'provider inverse anchor differs')
        inverse = inverse.replace(row['after'], row['before'])
    require(inverse.encode() == raw, 'complete original qualifier inverse differs')
    return derived, {'schema': selection['relation_schema'],
        'path': HERE + '/' + kind, 'original': pin(raw), 'derived': pin(derived),
        'changes': changes, 'adapter_tail': tail, 'loader': loader,
        'complete_original_inverse_exact': True, 'original_assert_raise_and_require_nodes_exact': True,
        'old_d5e_member_image_guards_changed': False, 'original_limits_changed': False,
        'original_case_programs_changed': False, 'native_qualification_granted': False}


class Provider:
    def __init__(self, args, area, started_ns):
        self.args, self.root, self.area, self.started_ns = args, args.runtime, Path(area), started_ns
        self.compiler_profile = args.compiler_profile
        self.selection = selection = compiler_selection(self.compiler_profile)
        require(args.runtime_commit == args.producer_commit,
                'one exact qualification author is required')
        require(self.root.resolve(strict=True) == self.root
                and _EXECUTED_PATH == self.root / 'authoring/public_dispatch_compact_v1/current_compiler_provider.py'
                and read(_EXECUTED_PATH) == _EXECUTED_SOURCE,
                'provider must execute from its actual selected Runtime source')
        require(not self.area.exists() and self.area.parent.resolve(strict=True) == self.area.parent
                and not self.area.is_relative_to(self.root)
                and not self.area.is_relative_to(args.hepta), 'fresh independent provider area required')
        self.captured, self.identities, self.programs, self.evidence_identities = {}, {}, [], {}
        self.context, self.driver = None, None
        self.expected_runtime = {'commit': args.runtime_commit, 'tree': args.runtime_tree}
        require(all(re.fullmatch('[0-9a-f]{40}', value) for value in self.expected_runtime.values()),
                'provider requires an exact Runtime tuple')
        self.check_git()
        binding_raw = self.capture(self.root / 'native/runtime_mcp_sources.json')
        self.source_domain = current_source_admission(self, binding_raw)
        retained_relation = {'before': pin(self.source_domain.original_binding), 'after': pin(self.source_domain.exact25_binding),
            'only_added_sources': list(BINDING_ADDITIONS + CAPTURE_ADDITIONS + SELECTION_ADDITIONS),
            'source_capture_relation': CAPTURE_RELATION_PIN,
            'complete_capture_predecessor': CAPTURE_PRIOR_BINDING,
            'complete_rebuilt_campaign_predecessor': REBUILT_PRIOR_BINDING,
            'rebuilt_campaign_relation': pin(read(self.root / REBUILT_RELATION)),
            'retained_original_sources_newly_bound': list(RETAINED_BINDINGS),
            'changed_postfork_source_records': BINDING_REPLACEMENTS,
            'registration_or_qualification_metadata_changed': False}
        self.binding_relation = {
            'schema': 'hepta.runtime.compact-dispatch-postfork-binding-successor.v1',
            'current_binding': pin(binding_raw),
            'source_domain': self.source_domain.report(),
            'retained_2623_provider_relation': retained_relation,
            'source_registration_changed_from_retained_2623': True,
            'historical_qualification_transferred': False}
        binding = json.loads(binding_raw, object_pairs_hook=unique)
        names = (set(NEW_SOURCES) | set(READERS) | set(BINDING_REPLACEMENTS)
                 | set(CAPTURE_ADDITIONS) | set(SELECTION_ADDITIONS)
                 | set(source_capture_relation()['files'])
                 | {CAPTURE_MAP, CAPTURE_OWNER, CAPTURE_HELPER}
                 | {HERE + '/' + name for name in ORIGINALS})
        require(binding.get('schema') == 'hepta.runtime.public-source-closure.v2'
                and names <= set(binding['sources']), 'provider lacks its complete current source binding')
        self.source_inputs = {}
        for name in sorted(names):
            raw = self.capture(self.root / name)
            require(pin(raw) == binding['sources'][name], 'bound provider source differs: ' + name)
            self.source_inputs[name] = self.git_file(name, raw)
        for name, fixed in READERS.items():
            require(pin(reader_predecessor(name, self.captured[self.root / name])) == expected(fixed),
                    'complete original reader inverse or image authority changed')
        self.originals = {kind: self.captured[self.root / HERE / kind] for kind in ORIGINALS}
        for kind, raw in self.originals.items():
            require(pin(raw) == expected(ORIGINALS[kind]), 'original qualification source changed')
        profile_raw = self.captured[self.root / self.compiler_profile]
        require(pin(profile_raw) == selection['profile_pin'], 'selected campaign profile differs')
        self.profile = json.loads(profile_raw, object_pairs_hook=unique)
        require(self.profile['source_commit'] == selection['commit']
                and self.profile['source_tree'] == selection['tree']
                and self.profile['compiler'] == selection['image'], 'explicit compiler tuple differs')
        cold_raw = self.capture(args.cold)
        require(pin(cold_raw) == selection['cold'], 'selected actual cold receipt differs')
        self.cold_report = json.loads(cold_raw, object_pairs_hook=unique)
        index = json.loads(self.capture(args.cold.with_suffix('.generations.json')), object_pairs_hook=unique)
        require(index.get('source_head') == selection['commit'] and index.get('location_index_only') is True
                and index.get('hosted_qualification_claimed') is False
                and index.get('native_report') == {'path': str(args.cold), **selection['cold']},
                'selected generation locations do not bind the actual receipt')
        rows = index.get('generations')
        require(type(rows) is list and [row.get('name') for row in rows] == ['B1', 'B2', 'B3'],
                'selected campaign requires all three actual generation locations')
        images = [Path(row['produced_image']) for row in rows]
        require(len(set(images)) == 3, 'selected generation locations are not distinct')
        for row, path in zip(rows, images, strict=True):
            require(pin(self.capture(path)) == selection['image']
                    and row['produced_bytes'] == selection['image']['bytes']
                    and row['produced_sha256'] == selection['image']['sha256'],
                    'actual selected generation differs')
        self.owner_path = images[-1].parent.parent.parent / 'process-owner.receipt'
        require(pin(self.capture(self.owner_path)) == selection['owner'],
                'actual selected owner receipt differs')
        self.area.mkdir(mode=0o700)
        self.binding_raw = binding_raw
        self.check_budget()

    def capture(self, path):
        path = Path(path).absolute()
        raw, identity = physical(path)
        require(path not in self.captured or (self.captured[path] == raw
                and self.identities[path] == identity), 'provider physical custody changed')
        self.captured[path], self.identities[path] = raw, identity
        return raw

    def git(self, *args):
        return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(self.root), *args],
            env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0'), timeout=30)

    def check_git(self):
        require({'commit': self.git('rev-parse', 'HEAD').decode().strip(),
                 'tree': self.git('rev-parse', 'HEAD^{tree}').decode().strip()} == self.expected_runtime
                and not self.git('status', '--porcelain=v1', '--untracked-files=all'),
                'provider Runtime tuple or clean source changed')

    def git_file(self, name, raw):
        record = self.git('ls-tree', '-z', self.args.runtime_commit, '--', ':(literal)' + name)
        require(record.count(b'\0') == 1, 'provider Git source member missing')
        meta, actual = record[:-1].split(b'\t')
        mode, kind, blob = meta.split()
        require(actual.decode() == name and kind == b'blob' and mode in (b'100644', b'100755')
                and sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == blob.decode()
                and stat.S_IMODE((self.root / name).stat().st_mode) == (0o755 if mode == b'100755' else 0o644),
                'provider actual source differs from its Git member')
        return {**pin(raw), 'git_blob': blob.decode(), 'mode': mode.decode()}

    def check_budget(self):
        elapsed = time.monotonic_ns() - self.started_ns
        require(0 <= elapsed < ORIGINAL_LIMIT_SECONDS * 1000000000,
                'original aggregate 300-second limit exhausted')
        return elapsed

    def recheck(self):
        self.check_budget()
        self.check_git()
        self.source_domain.recheck()
        for path, raw in tuple(self.captured.items()):
            require(self.capture(path) == raw, 'captured provider input changed')
        for row in self.programs:
            body, identity = physical(Path(row['physical_program']))
            require(pin(body) == row['relation']['derived'] and identity == row['physical_identity'],
                    'executed physical provider program changed')
        for path, identity in self.evidence_identities.items():
            require(file_identity(Path(path)) == identity, 'admitted cold evidence physical custody changed')
        if self.context is not None:
            self.context.recheck()
        self.check_budget()

    def bind_loader(self, original, caller):
        require(caller in ORIGINALS and callable(original), 'unexpected provider loader binding')
        def selected(path, name, *args, **kwargs):
            require(len(args) <= 1 and set(kwargs) <= {'raw'} and not (args and kwargs),
                    'unknown original loader call signature')
            supplied = bool(args) or bool(kwargs)
            raw = args[0] if args else kwargs.get('raw')
            actual_path = Path(path).absolute()
            if actual_path.parent == self.root / HERE and actual_path.name in ORIGINALS:
                require(not supplied or raw is None or raw == self.originals[actual_path.name],
                        'original loader argument was relabelled')
                return self.load(actual_path.name, name)
            value = original(path, name, *args, **kwargs)
            if actual_path == self.root / 'authoring/current_ssh_mux/qualify.py':
                require(pin(read(actual_path)) == expected(READERS['authoring/current_ssh_mux/qualify.py']),
                        'actual original driver differs')
                self.driver = value
            return value
        return selected

    def load(self, kind, name):
        self.check_budget()
        require(type(name) is str and name.isidentifier() and name != '__main__',
                'derived qualifier requires an explicit non-entry module name')
        raw = self.originals[kind]
        require(self.capture(self.root / HERE / kind) == raw, 'original qualification input changed')
        body, relation = derive(kind, raw, compiler_profile=self.compiler_profile)
        target = self.area / 'programs' / (str(len(self.programs)).zfill(3) + '-' + kind)
        put(target, body)
        actual, identity = physical(target)
        require(actual == body, 'physical provider program differs before execution')
        row = {'physical_program': str(target), 'original_source': str(self.root / HERE / kind),
               'relation': relation, 'module_name': name, 'physical_identity': identity}
        self.programs.append(row)
        value = types.ModuleType(name)
        value.__file__ = str(target)
        value.__provider_source_path__ = str(self.root / HERE / kind)
        value.__provider_bind_loader__ = self.bind_loader
        value.__provider_context_admitted__ = self.context_admitted
        exec(compile(read(target), str(target), 'exec', dont_inherit=True), value.__dict__)
        require(value.__file__ == str(target), 'provider module falsified its physical origin')
        return value

    def context_admitted(self, context):
        require(self.context is None, 'provider received a second compiler context')
        compiler = context.compiler
        selection = self.selection
        require({key: compiler.identity[key] for key in ('commit', 'tree')} ==
                {key: selection[key] for key in ('commit', 'tree')}
                and compiler.identity['native_cold_source_count'] == 1911
                and pin(read(compiler.compiler)) == selection['image'],
                'actual complete public compiler admission selected another compiler')
        admission_path = compiler.area / 'COMPILER_ADMISSION.json'
        admission = json.loads(self.capture(admission_path), object_pairs_hook=unique)
        require(admission['original_complete_admission_executed'] is True
                and admission['cold_receipt'] == selection['cold']
                and admission['profile'] == selection['profile_pin']
                and len(admission['original_physical_phase_readback']) == 60,
                'actual complete cold admission or original phase inventory differs')
        self.evidence_identities = {}
        cold_rows = {row['id']: row for row in self.cold_report['phases']}
        phase_seen = set()
        for row in admission['original_physical_phase_readback']:
            name = row['id']
            require(name in cold_rows and name not in phase_seen, 'duplicate or unknown admitted cold phase')
            for role, path in (
                    ('archive', self.owner_path.parent / 'qualification' / (name + '.hiaqar')),
                    ('journal', self.owner_path.parent / 'qualification' / name / 'evidence.hiaqj')):
                require(row[role]['path'] == str(path)
                        and row[role]['sha256'] == cold_rows[name][role + '_sha256'],
                        'admitted cold evidence identity or location differs')
                physical_identity = file_identity(path)
                require(physical_identity['st_size'] == row[role]['bytes'], 'admitted cold evidence extent changed')
                self.evidence_identities[str(path)] = physical_identity
            phase_seen.add(name)
        require(phase_seen == set(cold_rows) and len(phase_seen) == 60,
                'complete admitted cold evidence inventory differs')
        owner_reader = importlib.import_module('tools.export_hia_native_cold_bootstrap')
        owner = owner_reader.owned_receipt(self.captured[self.owner_path])
        require(owner['native_nested_ns'] == self.cold_report['nested_wall_elapsed_ns']
                and owner['native_cleanup_ns'] == self.cold_report['cleanup_wall_elapsed_ns'],
                'actual original owner does not bind the selected cold execution')
        compiler._recheck()
        self.context, self.admission_path, self.owner = context, admission_path, owner
        self.check_budget()


def current_source_admission(provider, binding_raw):
    name = 'authoring/public_dispatch_compact_v1/source_domain.py'
    path = provider.root / name
    raw = provider.capture(path)
    binding = json.loads(binding_raw, object_pairs_hook=unique)
    require(pin(raw) == binding['sources'].get(name),
            'current source admission is not bound')
    provider.git_file(name, raw)
    value = types.ModuleType('physical_process_wait_postfork_source_admission')
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), 'source admission changed its physical origin')
    return value.admit_provider(provider, binding_raw)
