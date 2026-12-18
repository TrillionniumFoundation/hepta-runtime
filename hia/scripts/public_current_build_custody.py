# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep complete current compiler and member ownership in public build reports.

This adapter reads the actual admitted owner and its retained original records.
It neither compiles a program nor grants execution or behavior qualification.
"""
from collections import namedtuple
import copy
import json
from pathlib import Path
import threading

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
    result = _member_relation(build, path, metadata, adapter, lambda: compiler_fields(build),
                              current.read, current.read_pinned_record)
    build._recheck()
    return result


def _member_relation(build, path, metadata, adapter, fields_reader, read_input, read_pinned_input):
    """Read every original ownership field using an explicit bounded reader."""
    raw = read_input(path)
    current.require(json.loads(raw, object_pairs_hook=current.unique) == metadata,
                    'current public member changed after original admission')
    record_path = path.parent / 'CURRENT_PUBLIC_MEMBER.json'
    record_raw = read_input(record_path)
    record = json.loads(record_raw, object_pairs_hook=current.unique)
    current.require(record == build.manifests.get(str(path))
                    and record.get('schema') == 'hepta.runtime.current-public-member.v2'
                    and record.get('complete_original_producer_directory_preserved') is True,
                    'current public member is not the registered original projection')
    original_manifest = record['original_native_manifest']
    original_path = Path(original_manifest['path'])
    original_raw = read_pinned_input(original_manifest)
    receipt = Path(record['original_build_receipt_path'])
    current.require(receipt.is_absolute() and receipt == original_path.parent / 'build.json',
                    'original current producer build receipt escaped its directory')
    receipt_ref = {'path': str(receipt), **record['original_build_receipt']}
    receipt_raw = read_pinned_input(receipt_ref)
    original = json.loads(original_raw, object_pairs_hook=current.unique)
    original_build = json.loads(receipt_raw, object_pairs_hook=current.unique)
    fields = fields_reader()
    current.require(metadata == current.project_manifest(original, record['buffer_profile'])
                    and metadata['compiler_custody'] == fields['compiler_custody']
                    and metadata['compiler_custody_sha256'] == fields['compiler_custody_sha256']
                    and original_build['compiler_dependency'] == build.identity
                    and original_build['producer_receipts'] == metadata['producer_receipts']
                    and original_build['target_executed'] is False
                    and original_build['whole_runtime_replaced'] is False,
                    'complete current producer receipt or projection relation differs')
    copies = (path.parent / metadata['source'], path.parent / metadata['image'],
              original_path.parent / original['source'], original_path.parent / original['image'])
    source, image, original_source, original_image = (read_input(item) for item in copies)
    current.require(source == original_source and image == original_image
                    and current.pin(source) == record['source']
                    and current.pin(image) == record['image'],
                    'complete current producer source or image copy differs')
    custody = {'schema': 'hepta.runtime.current-build-member-custody.v2',
        'public_manifest': {'path': str(path), **current.pin(raw)},
        'public_member_record': {'path': str(record_path), **current.pin(record_raw)},
        'original_native_manifest': copy.deepcopy(original_manifest),
        'original_build_receipt': receipt_ref,
        'compiler_custody': fields['compiler_custody'],
        'producer_path': metadata['producer_path'],
        'producer_receipts': copy.deepcopy(metadata['producer_receipts'])}
    inputs = (adapter, path, record_path, original_path, receipt,
              *copies,
              Path(fields['compiler_custody']['record']),
              *(Path(row['path']) for row in metadata['producer_receipts'].values()))
    return MemberAdmission(metadata, receipt, custody, tuple(dict.fromkeys(inputs)))


def admit_members(build, manifests):
    """Read all complete receipts inside one synchronous ownership boundary.

    The original per-member relation is unchanged. The explicit metadata batch
    still reads each registered producer twice between full owner checks. This
    outer reader additionally captures every actual input before its semantic
    use and rereads its bytes and physical identity before returning any result.
    No state is installed on the compiler and no native code is mapped.
    """
    adapter = adapter_source(build)
    current.require(type(manifests) in (tuple, list) and len(manifests) <= 256,
                    'a bounded explicit current custody batch is required')
    paths = tuple(Path(value).absolute() for value in manifests)
    current.require(len(set(paths)) == len(paths), 'duplicate member in current custody batch')
    build._recheck()
    descriptor = copy.deepcopy(build._core.descriptor)
    thread = threading.get_ident()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    observed = {}

    def physical(path):
        info = path.lstat()
        return tuple(getattr(info, name) for name in fields)

    def read_input(value):
        current.require(threading.get_ident() == thread, 'custody read escaped its synchronous thread')
        path = Path(value)
        before = physical(path)
        raw = current.read(path)
        current.require(physical(path) == before, 'current custody input changed while capturing')
        if path in observed:
            current.require(observed[path] == (before, raw), 'current custody input changed within batch')
        else:
            observed[path] = (before, raw)
        return raw

    def read_pinned_input(record):
        # Retain the complete original descriptor-shape and pin validator, with
        # this reader's first physical capture preceding its semantic use.
        current.require(type(record) is dict and type(record.get('path')) is str,
                        'current custody record path differs')
        raw = read_input(Path(record['path']))
        current.require(current.read_pinned_record(record) == raw,
                        'current custody pinned record changed while reading')
        return raw

    read_input(adapter)
    read_pinned_input({'path': descriptor['record'], **descriptor['pin']})
    for path in paths:
        read_input(path)
        read_input(path.parent / 'CURRENT_PUBLIC_MEMBER.json')
    metadata = build.admit_members(paths)
    current.require(type(metadata) is tuple and len(metadata) == len(paths),
                    'complete current metadata batch result differs')
    compiler = compiler_fields(build)
    results = []
    for path, value in zip(paths, metadata, strict=True):
        result = _member_relation(build, path, value, adapter, lambda: compiler,
                                  read_input, read_pinned_input)
        for item in result.input_paths:
            read_input(item)
        results.append(result)
    build._recheck()
    current.require(threading.get_ident() == thread and build._core.descriptor == descriptor,
                    'current custody owner changed before returning complete batch')
    for path, (identity, raw) in observed.items():
        current.require(physical(path) == identity and current.read(path) == raw
                        and physical(path) == identity,
                        'current custody input changed before returning complete batch')
    return tuple(results)
