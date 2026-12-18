# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep complete current compiler and member ownership in public build reports.

This adapter reads the actual admitted owner and its retained original records.
It neither compiles a program nor grants execution or behavior qualification.
"""
from collections import namedtuple
import copy
import json
from pathlib import Path

import public_current_member_compiler as current

SELF = 'scripts/public_current_build_custody.py'
COMPILER_FIELDS = frozenset(('compiler_image_sha256', 'compiler_custody',
                            'compiler_custody_sha256', 'compiler_mode'))
MemberAdmission = namedtuple('MemberAdmission', 'metadata build_receipt custody input_paths')
SOURCE_BYTES = current.read(Path(__file__).absolute())


def is_current(build):
    selected = getattr(build, '_v2', False)
    if not selected:
        return False
    current.require(selected is True and type(build) is current.CurrentPublicCompiler,
                    'current build custody requires the admitted CurrentPublicCompiler')
    return True


def adapter_source(build):
    current.require(is_current(build), 'current build custody requires explicit v2 selection')
    path = Path(__file__).absolute()
    current.require(path == build.runtime / SELF
                    and current.read(path) == SOURCE_BYTES
                    and current.pin(SOURCE_BYTES) == build.binding['sources'].get(SELF),
                    'current build custody adapter is not in the admitted Runtime source')
    return path


def compiler_fields(build):
    """Return the original v1 field or the complete live v2 compiler descriptor."""
    if not is_current(build):
        return {'compiler_image_sha256': build.compiler_sha256}
    adapter_source(build)
    descriptor = build.bootstrap()
    current.require(type(descriptor) is dict and set(descriptor) == {'schema', 'record', 'pin'}
                    and descriptor['schema'] == 'hepta.runtime.current-service-compiler-bootstrap.v2'
                    and type(descriptor['pin']) is dict
                    and set(descriptor['pin']) == {'bytes', 'sha256'},
                    'complete current compiler bootstrap descriptor differs')
    raw = current.read_pinned_record({'path': descriptor['record'], **descriptor['pin']})
    custody = json.loads(raw, object_pairs_hook=current.unique)
    current.require(custody == build._core.authority
                    and custody['schema'] == 'hepta.runtime.current-service-compiler-custody.v2'
                    and custody['mode'] == current.CURRENT_MODE
                    and custody['source_identity'] == build.expected_hepta
                    and custody['source_manifest'] == build._core.sources
                    and build.identity == {**build.expected_hepta, 'admission': descriptor['pin'],
                        'compiler_custody_sha256': descriptor['pin']['sha256'],
                        'mode': current.CURRENT_MODE},
                    'current build compiler custody or complete source identity differs')
    build._recheck()
    return {'compiler_custody': copy.deepcopy(descriptor),
            'compiler_custody_sha256': descriptor['pin']['sha256'],
            'compiler_mode': current.CURRENT_MODE}


def check_compiler_fields(build, report):
    """Recheck the actual owner; reject a fabricated single-image v2 identity."""
    expected = compiler_fields(build)
    current.require(type(report) is dict
                    and {key: report[key] for key in COMPILER_FIELDS if key in report} == expected,
                    'public component compiler custody changed')


def admit_member(build, manifest):
    """Return the original producer receipt without extending its directory.

    The public capacity projection lives outside the original producer directory.
    Its CURRENT_PUBLIC_MEMBER.json names the original build.json; callers must
    read that file and retain its ownership instead of creating a replacement.
    """
    adapter = adapter_source(build)
    path = Path(manifest).absolute()
    metadata = build.admit_member(path)
    raw = current.read(path)
    current.require(json.loads(raw, object_pairs_hook=current.unique) == metadata,
                    'current public member changed after original admission')
    record_path = path.parent / 'CURRENT_PUBLIC_MEMBER.json'
    record_raw = current.read(record_path)
    record = json.loads(record_raw, object_pairs_hook=current.unique)
    current.require(record == build.manifests.get(str(path))
                    and record.get('schema') == 'hepta.runtime.current-public-member.v2'
                    and record.get('complete_original_producer_directory_preserved') is True,
                    'current public member is not the registered original projection')
    original_manifest = record['original_native_manifest']
    original_path = Path(original_manifest['path'])
    original_raw = current.read_pinned_record(original_manifest)
    receipt = Path(record['original_build_receipt_path'])
    current.require(receipt.is_absolute() and receipt == original_path.parent / 'build.json',
                    'original current producer build receipt escaped its directory')
    receipt_ref = {'path': str(receipt), **record['original_build_receipt']}
    receipt_raw = current.read_pinned_record(receipt_ref)
    original = json.loads(original_raw, object_pairs_hook=current.unique)
    original_build = json.loads(receipt_raw, object_pairs_hook=current.unique)
    fields = compiler_fields(build)
    current.require(metadata == current.project_manifest(original, record['buffer_profile'])
                    and metadata['compiler_custody'] == fields['compiler_custody']
                    and metadata['compiler_custody_sha256'] == fields['compiler_custody_sha256']
                    and original_build['compiler_dependency'] == build.identity
                    and original_build['producer_receipts'] == metadata['producer_receipts']
                    and original_build['target_executed'] is False
                    and original_build['whole_runtime_replaced'] is False,
                    'complete current producer receipt or projection relation differs')
    custody = {'schema': 'hepta.runtime.current-build-member-custody.v2',
        'public_manifest': {'path': str(path), **current.pin(raw)},
        'public_member_record': {'path': str(record_path), **current.pin(record_raw)},
        'original_native_manifest': copy.deepcopy(original_manifest),
        'original_build_receipt': receipt_ref,
        'compiler_custody': fields['compiler_custody'],
        'producer_path': metadata['producer_path'],
        'producer_receipts': copy.deepcopy(metadata['producer_receipts'])}
    inputs = (adapter, path, record_path, original_path, receipt,
              Path(fields['compiler_custody']['record']),
              *(Path(row['path']) for row in metadata['producer_receipts'].values()))
    build._recheck()
    return MemberAdmission(metadata, receipt, custody, tuple(dict.fromkeys(inputs)))
