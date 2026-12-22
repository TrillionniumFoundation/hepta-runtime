#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline installer custody controls. No Runtime, HIA or SSH is executed."""
from __future__ import annotations

import copy
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy'))
import install_hia_pair as installer
import package_private_release as base
import package_hia_release_pair as pair
import qualify_hia_installed_mcp as gate
import hia_installed_worker_entry as entry


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


original = module('installer_original_package_controls', ROOT / 'tests/test_private_release_pair.py')


class Files(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hia-installer-source-control-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir(mode=0o700)

    def file(self, name, raw=b'NONEXECUTED fixture\n', mode=0o600):
        base.write_new(self.bundle / name, raw, mode)
        return self.bundle / name

    def manifest(self):
        self.file('bin/example', mode=0o500)
        scope = {name: True for name in ('same_binary_source_MCP_verified', 'same_source_cold_rebuild_verified',
            'current_author_source_contract_verified', 'complete_current_author_source_replay_verified',
            'relocatable_native_component_bytes_packaged', 'installed_fresh_process_discovery_verified', 'installed_MCP_verified')}
        scope.update({name: False for name in ('installed_cold_rebuild_verified',
            'complete_pipeline_or_Typed_combined_profile_verified', 'whole_worker_native',
            'production_activated', 'mac_activation_authorized')})
        return {'schema': installer.PAIR_SCHEMA, 'status': 'SOURCE_PAIR_AND_INSTALLED_MCP_PASS',
            'target': 'linux-x86_64-lp64', 'hia_tool_count': 12, 'qualification_artifact_only': True,
            'catalog_sha256': 'c' * 64, 'installed_discovery': {name: 'c' * 64 for name in (
                'worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256')},
            'scope': scope, 'files': {'bin/example': installer.capture(self.bundle / 'bin/example')[1]}}

    def save(self, value):
        path = self.bundle / 'manifest.json'
        raw = base.canonical(value) + b'\n'
        path.write_bytes(raw)
        path.chmod(0o600)
        return base.sha256(raw)


class ManifestControls(Files):
    def test_complete_metadata_and_member_inventory_are_bound_without_execution(self):
        expected = self.manifest()
        root, observed, _ = installer.manifest_document(self.bundle, self.save(expected))
        self.assertEqual(observed, expected)
        self.assertEqual(installer.verify_pair_members(root, observed), expected['files'])

    def test_independent_manifest_digest_is_required(self):
        self.save(self.manifest())
        for digest in ('a' * 64, 'A' * 64, 'abc'):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                installer.manifest_document(self.bundle, digest)

    def test_partial_source_only_or_other_platform_is_not_installed_qualification(self):
        original = self.manifest()
        for key, value in (('status', 'SOURCE_PAIR_PASS'), ('target', 'macos-arm64'), ('hia_tool_count', 11),
                           ('hia_tool_count', 12.0), ('qualification_artifact_only', 1)):
            changed = copy.deepcopy(original)
            changed[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                installer.manifest_document(self.bundle, self.save(changed))

    def test_every_scope_flag_is_exact_and_cannot_grant_combined_or_production(self):
        original = self.manifest()
        for key in original['scope']:
            for value in (not original['scope'][key], int(original['scope'][key]), None):
                changed = copy.deepcopy(original)
                changed['scope'][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    installer.manifest_document(self.bundle, self.save(changed))

    def test_member_count_mode_digest_and_closed_shape_are_typed(self):
        original = self.manifest()
        mutations = ({'bytes': True}, {'bytes': -1}, {'mode': '0666'}, {'mode': '4600'}, {'sha256': 'X' * 64}, {'extra': 1})
        for mutation in mutations:
            changed = copy.deepcopy(original)
            changed['files']['bin/example'].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                installer.manifest_document(self.bundle, self.save(changed))

    def test_duplicate_and_nonfinite_json_is_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                installer.document(raw)

    def test_public_identity_record_cannot_inject_host_authority_or_divergent_catalog(self):
        original = self.manifest()
        for mutation in ({'host': 'foreign'}, {'worker_sha256': True}, {'catalog_sha256': 'd' * 64}):
            changed = copy.deepcopy(original)
            changed['installed_discovery'].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                installer.manifest_document(self.bundle, self.save(changed))

    def test_mutated_payload_or_mode_is_rejected(self):
        value = self.manifest()
        path = self.bundle / 'bin/example'
        original = path.read_bytes()
        for raw, mode in ((b'different', 0o500), (original, 0o400)):
            path.chmod(0o600)
            path.write_bytes(raw)
            path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                installer.verify_pair_members(self.bundle, value)

    def test_unlisted_and_missing_members_are_rejected(self):
        value = self.manifest()
        added = self.file('extra.py')
        with self.assertRaises(ValueError):
            installer.verify_pair_members(self.bundle, value)
        added.unlink()
        (self.bundle / 'bin/example').unlink()
        with self.assertRaises(ValueError):
            installer.verify_pair_members(self.bundle, value)

    def test_symbolic_link_fifo_and_writable_root_are_refused(self):
        value = self.manifest()
        link = self.bundle / 'foreign'
        link.symlink_to(self.bundle / 'bin/example')
        with self.assertRaises(ValueError):
            installer.verify_pair_members(self.bundle, value)
        link.unlink()
        os.mkfifo(link)
        with self.assertRaises(ValueError):
            installer.verify_pair_members(self.bundle, value)
        link.unlink()
        digest = self.save(value)
        self.bundle.chmod(0o777)
        with self.assertRaises(ValueError):
            installer.manifest_document(self.bundle, digest)

    def test_input_names_cannot_escape_or_alias(self):
        for name in ('../x', '/x', 'a/../b', 'a//b', 'a/./b', 'a\\b', 'a\nx'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                installer.relative(name)

    def test_new_destinations_cannot_overlap_inputs_or_follow_parent_links(self):
        for output in (self.bundle, self.bundle / 'new', self.root):
            with self.subTest(output=output), self.assertRaises(ValueError):
                installer.new_output(output, (self.bundle,))
        link = self.root / 'alias'
        link.symlink_to(self.bundle, target_is_directory=True)
        with self.assertRaises(ValueError):
            installer.new_output(link / 'new', ())
        self.assertEqual(installer.new_output(self.root / 'fresh', (self.bundle,)), self.root / 'fresh')


class ArchiveControls(Files):
    def archive(self, mutate=lambda rows: rows):
        value = self.manifest()
        digest = self.save(value)
        rows = []
        for name, raw, mode in (('hepta-runtime/manifest.json', (self.bundle / 'manifest.json').read_bytes(), 0o600),
                               ('hepta-runtime/bin/example', (self.bundle / 'bin/example').read_bytes(), 0o500)):
            row = tarfile.TarInfo(name)
            row.size, row.mode = len(raw), mode
            rows.append((row, raw))
        path = self.root / 'pair.tar.gz'
        with tarfile.open(path, 'w:gz') as archive:
            for row, raw in mutate(rows):
                archive.addfile(row, io.BytesIO(raw) if row.isfile() else None)
        path.chmod(0o600)
        return path, digest, value

    def test_safe_unpack_checks_original_bytes_and_executable_modes(self):
        archive, digest, value = self.archive()
        result, identity = installer.unpack_pair(archive, self.root / 'unpacked', digest)
        self.assertEqual(installer.verify_pair_members(result, value), value['files'])
        self.assertEqual(identity, installer.capture(archive)[1])

    def test_untrusted_manifest_digest_is_rejected_before_destination_creation(self):
        archive, _, _ = self.archive()
        output = self.root / 'unpacked'
        with self.assertRaises(ValueError):
            installer.unpack_pair(archive, output, 'a' * 64)
        self.assertFalse(output.exists())

    def test_duplicate_archive_members_are_refused(self):
        archive, digest, _ = self.archive(lambda rows: [*rows, rows[-1]])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)

    def test_archive_link_traversal_and_wrong_root_are_refused(self):
        def changed(rows):
            rows[-1][0].name = 'hepta-runtime/../../escape'
            return rows
        archive, digest, _ = self.archive(changed)
        with self.assertRaises(ValueError):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)
        self.assertFalse((self.root / 'escape').exists())

    def test_archive_symlink_is_refused(self):
        def changed(rows):
            rows[-1][0].type = tarfile.SYMTYPE
            rows[-1][0].linkname = '/tmp/foreign'
            return rows
        archive, digest, _ = self.archive(changed)
        with self.assertRaises(ValueError):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)

    def test_missing_or_mismatched_archive_payload_is_refused(self):
        archive, digest, _ = self.archive(lambda rows: rows[:1])
        with self.assertRaisesRegex(ValueError, 'inventory'):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)

    def test_existing_destination_is_not_reused(self):
        archive, digest, _ = self.archive()
        with self.assertRaises(ValueError):
            installer.unpack_pair(archive, self.bundle, digest)
        self.assertEqual((self.bundle / 'bin/example').read_bytes(), b'NONEXECUTED fixture\n')

    def test_archive_same_length_byte_substitution_is_refused(self):
        def changed(rows):
            row, raw = rows[-1]
            rows[-1] = (row, b'X' + raw[1:])
            return rows
        archive, digest, _ = self.archive(changed)
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)

    def test_archive_changed_executable_mode_is_refused_before_unpack(self):
        def changed(rows):
            rows[-1][0].mode = 0o400
            return rows
        archive, digest, _ = self.archive(changed)
        with self.assertRaisesRegex(ValueError, 'mode differs'):
            installer.unpack_pair(archive, self.root / 'unpacked', digest)
        self.assertFalse((self.root / 'unpacked').exists())

    def test_archive_writable_parent_is_not_a_private_destination(self):
        archive, digest, _ = self.archive()
        parent = self.root / 'unsafe'
        parent.mkdir()
        parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'operator-owned and protected'):
            installer.unpack_pair(archive, parent / 'unpacked', digest)
        self.assertFalse((parent / 'unpacked').exists())


class ArchiveDeclaredSizeControls(Files):
    class HeaderIterator:
        """Model advancement past the last header without allocating payloads."""
        def __init__(self, rows, *, allow_end=False):
            self.rows, self.allow_end = rows, allow_end
            self.next_calls = self.yielded = self.read_calls = 0
            self.closed = self.forbidden_advance = False

        def __enter__(self):
            return self

        def __exit__(self, *error):
            self.closed = True

        def __iter__(self):
            return self

        def __next__(self):
            self.next_calls += 1
            if self.yielded == len(self.rows):
                if self.allow_end:
                    raise StopIteration
                self.forbidden_advance = True
                raise AssertionError('decoder advanced into the refused payload or its next header')
            row = self.rows[self.yielded]
            self.yielded += 1
            return row

        def extractfile(self, member):
            self.read_calls += 1
            raise AssertionError('a declared-size refusal must not read any member payload')

    def row(self, size, index=0, *, directory=False):
        row = tarfile.TarInfo('hepta-runtime' if directory else 'hepta-runtime/file-' + str(index))
        row.size, row.mode = size, 0o700 if directory else 0o600
        row.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
        return row

    def refused_at_header(self, rows, message, *, allow_end=False):
        archive = self.root / 'controlled-header-input.tar.gz'
        if not archive.exists():
            base.write_new(archive, b'CONTROLLED ITERATOR; NO COMPRESSED PAYLOAD\n')
        iterator = self.HeaderIterator(rows, allow_end=allow_end)
        with mock.patch.object(installer.tarfile, 'open', return_value=iterator), self.assertRaisesRegex(ValueError, message):
            installer.unpack_pair(archive, self.root / 'unpacked', 'a' * 64)
        self.assertEqual(iterator.yielded, len(rows))
        self.assertEqual(iterator.next_calls, len(rows) + int(allow_end))
        self.assertEqual(iterator.read_calls, 0)
        self.assertIs(iterator.forbidden_advance, False)
        self.assertIs(iterator.closed, True)
        self.assertFalse((self.root / 'unpacked').exists())

    def test_non_integer_member_size_is_refused_before_advancing(self):
        for size in (True, False, 1.0, '1', None):
            with self.subTest(size=size):
                self.refused_at_header([self.row(size)], 'declared size is outside')

    def test_negative_member_size_is_refused_before_advancing(self):
        self.refused_at_header([self.row(-1)], 'declared size is outside')

    def test_oversized_first_member_never_advances_to_its_payload_or_next_header(self):
        self.refused_at_header([self.row((512 << 20) + 1)], 'declared size is outside')

    def test_directory_payload_is_refused_before_advancing(self):
        self.refused_at_header([self.row(1, directory=True)], 'directory declares a payload')

    def test_cumulative_limit_rejects_the_crossing_member_before_payload_advance(self):
        rows = [self.row(512 << 20, index) for index in range(16)]
        rows.append(self.row(1, 16))
        self.refused_at_header(rows, 'declared file bytes exceed')

    def test_exact_original_limits_and_empty_directory_reach_the_manifest_guard(self):
        rows = [self.row(0, directory=True), *[self.row(512 << 20, index) for index in range(16)]]
        # No manifest is supplied: reaching its independent guard proves the
        # exact 512 MiB / 8 GiB boundaries were not lowered by this change.
        self.refused_at_header(rows, 'no unique bounded manifest', allow_end=True)


class ArchiveMetadataControls(Files):
    @staticmethod
    def header(kind=tarfile.REGTYPE, size=0, name='hepta-runtime/empty'):
        row = tarfile.TarInfo(name)
        row.type, row.size, row.mode = kind, size, 0o600
        return row.tobuf(format=tarfile.GNU_FORMAT)

    @staticmethod
    def pax_values(values):
        records = []
        for name, value in values.items():
            body = b' ' + name.encode() + b'=' + value.encode() + b'\n'
            length = len(body) + 1
            while len(str(length)) + len(body) != length:
                length = len(str(length)) + len(body)
            records.append(str(length).encode() + body)
        return b''.join(records)

    def extension(self, values, kind=tarfile.XHDTYPE):
        raw = self.pax_values(values)
        return self.header(kind, len(raw), './PaxHeaders/metadata') + raw + b'\0' * (-len(raw) % 512)

    def compressed(self, raw):
        self.sequence = getattr(self, 'sequence', 0) + 1
        path = self.root / f'raw-headers-{self.sequence}.tar.gz'
        base.write_new(path, gzip.compress(raw, compresslevel=1, mtime=0))
        return path

    def reject_raw(self, raw, message, *, maximum_read=64 << 10, last_read_offset=None):
        archive = self.compressed(raw)
        reads = []
        original_read = gzip.GzipFile.read
        def observed_read(stream, size=-1):
            position = stream.tell()
            reads.append((position, size))
            if size < 0 or size > maximum_read:
                raise AssertionError('tar metadata requested an oversized payload before refusal')
            if last_read_offset is not None and position > last_read_offset:
                raise AssertionError('tar metadata advanced past the refused raw header')
            return original_read(stream, size)
        with mock.patch.object(gzip.GzipFile, 'read', observed_read), self.assertRaisesRegex(ValueError, message):
            installer.unpack_pair(archive, self.root / 'unpacked', 'a' * 64)
        self.assertFalse((self.root / 'unpacked').exists())
        return reads

    def ordinary_archive(self, *, prefix=b'', size_overrides=False):
        value = self.manifest()
        expected = self.save(value)
        chunks = [prefix]
        for name in ('manifest.json', 'bin/example'):
            raw = (self.bundle / name).read_bytes()
            row = tarfile.TarInfo('hepta-runtime/' + name)
            row.size, row.mode = (0 if size_overrides else len(raw)), (0o600 if name == 'manifest.json' else 0o500)
            if size_overrides:
                chunks.append(self.extension({'size': str(len(raw))}))
            chunks.extend((row.tobuf(), raw, b'\0' * (-len(raw) % 512)))
        chunks.append(b'\0' * 1024)
        return self.compressed(b''.join(chunks)), expected, value

    def test_giant_pax_header_is_rejected_before_implicit_payload_read(self):
        for kind in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE):
            with self.subTest(kind=kind):
                reads = self.reject_raw(self.header(kind, 1 << 40), 'raw member declared size', last_read_offset=0)
                self.assertEqual(reads, [(0, 512)])

    def test_giant_gnu_long_header_is_rejected_before_implicit_payload_read(self):
        for kind in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            with self.subTest(kind=kind):
                reads = self.reject_raw(self.header(kind, 1 << 40), 'raw member declared size', last_read_offset=0)
                self.assertEqual(reads, [(0, 512)])

    def test_extension_limit_precedes_payload_read_for_every_supported_metadata_type(self):
        kinds = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                 tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
        for kind in kinds:
            with self.subTest(kind=kind):
                reads = self.reject_raw(self.header(kind, (64 << 10) + 1), 'metadata member exceeds', last_read_offset=0)
                self.assertEqual(reads, [(0, 512)])

    def test_negative_raw_metadata_size_is_rejected_at_its_header(self):
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            with self.subTest(kind=kind):
                self.assertEqual(self.reject_raw(self.header(kind, -1), 'raw member declared size', last_read_offset=0), [(0, 512)])

    def test_pax_size_override_cannot_enlarge_or_disguise_payload_size(self):
        for value in (str((512 << 20) + 1), '-1', '1.0', 'not-a-size', '9' * 100):
            for kind in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                with self.subTest(value=value, kind=kind):
                    raw = self.extension({'size': value}, kind) + self.header() + b'\0' * 1024
                    self.reject_raw(raw, 'PAX size override')

    def test_bounded_pax_size_override_still_consumes_exact_original_payload(self):
        archive, expected, value = self.ordinary_archive(size_overrides=True)
        root, _ = installer.unpack_pair(archive, self.root / 'unpacked', expected)
        self.assertEqual(installer.verify_pair_members(root, value), value['files'])

    def test_pax_directory_size_override_is_rejected_before_advancing(self):
        raw = self.extension({'size': '1'}) + self.header(tarfile.DIRTYPE, name='hepta-runtime')
        self.reject_raw(raw, 'effective directory declares a payload')

    def test_old_gnu_sparse_header_is_rejected_before_sparse_extension_read(self):
        header = bytearray(self.header(tarfile.GNUTYPE_SPARSE))
        header[482] = 1
        header[148:156] = b' ' * 8
        header[148:156] = ('%06o\0 ' % sum(header)).encode()
        with mock.patch.object(tarfile.TarInfo, '_proc_sparse', side_effect=AssertionError('old GNU sparse parser must not run')) as sparse:
            self.assertEqual(self.reject_raw(bytes(header), 'raw header is not ordinary', last_read_offset=0), [(0, 512)])
        sparse.assert_not_called()

    def test_pax_sparse_versions_are_rejected_before_map_construction_or_read(self):
        variants = ({'GNU.sparse.size': '1', 'GNU.sparse.offset': '0', 'GNU.sparse.numbytes': '1'},
                    {'GNU.sparse.map': '0,1'}, {'GNU.sparse.major': '1', 'GNU.sparse.minor': '0'})
        for values in variants:
            with self.subTest(values=values):
                raw = self.extension(values) + self.header()
                with mock.patch.object(tarfile.TarInfo, '_proc_gnusparse_00', side_effect=AssertionError('sparse 00 must not run')) as zero, \
                     mock.patch.object(tarfile.TarInfo, '_proc_gnusparse_01', side_effect=AssertionError('sparse 01 must not run')) as one, \
                     mock.patch.object(tarfile.TarInfo, '_proc_gnusparse_10', side_effect=AssertionError('sparse 10 must not run')) as ten:
                    self.reject_raw(raw, 'PAX sparse metadata', last_read_offset=len(raw) - 512)
                zero.assert_not_called()
                one.assert_not_called()
                ten.assert_not_called()

    def test_other_pax_sparse_fields_are_not_silently_ignored(self):
        for values in ({'GNU.sparse.realsize': str(1 << 40)}, {'GNU.sparse.name': 'foreign'}, {'GNU.sparse.unknown': '1'}):
            with self.subTest(values=values):
                self.reject_raw(self.extension(values) + self.header(), 'PAX sparse metadata')

    def test_ninth_nested_metadata_header_is_refused_before_its_payload(self):
        raw = self.header(tarfile.XHDTYPE) * 9 + self.header()
        reads = self.reject_raw(raw, 'metadata nesting', last_read_offset=8 * 512)
        self.assertEqual(sum(size == 512 for _, size in reads), 9)
        self.assertEqual(reads[-1], (8 * 512, 512))

    def test_eight_nested_metadata_headers_preserve_the_original_archive(self):
        archive, expected, value = self.ordinary_archive(prefix=self.header(tarfile.XHDTYPE) * 8)
        root, _ = installer.unpack_pair(archive, self.root / 'unpacked', expected)
        self.assertEqual(installer.verify_pair_members(root, value), value['files'])

    def metadata_budget_archive(self, *, crossing):
        payload = self.pax_values({'comment': 'x' * ((64 << 10) - len('65536 comment=\n'))})
        self.assertEqual(len(payload), 64 << 10)
        block = self.header(tarfile.XHDTYPE, len(payload)) + payload
        chunks = []
        for index in range(256):
            chunks.extend((block, self.header(name='hepta-runtime/empty-' + str(index))))
        if crossing:
            chunks.append(self.header(tarfile.XHDTYPE, 1))
        else:
            chunks.append(b'\0' * 1024)
        return b''.join(chunks)

    def test_cumulative_padded_metadata_limit_precedes_the_crossing_payload(self):
        raw = self.metadata_budget_archive(crossing=True)
        reads = self.reject_raw(raw, 'cumulative metadata', last_read_offset=len(raw) - 512)
        self.assertEqual(reads[-1], (len(raw) - 512, 512))

    def test_exact_metadata_member_and_total_bounds_reach_the_independent_manifest_guard(self):
        self.reject_raw(self.metadata_budget_archive(crossing=False), 'no unique bounded manifest')

    def test_raw_header_count_includes_implicit_zero_length_metadata(self):
        path = self.root / 'many-raw-headers.tar.gz'
        with gzip.open(path, 'wb', compresslevel=1) as stream:
            for index in range(50000):
                stream.write(self.header(tarfile.XHDTYPE))
                stream.write(self.header(name='hepta-runtime/empty-' + str(index)))
            stream.write(self.header(tarfile.XHDTYPE))
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'raw header count'):
            installer.unpack_pair(path, self.root / 'unpacked', 'a' * 64)
        self.assertFalse((self.root / 'unpacked').exists())

    def test_actual_stager_tar_add_preserves_pax_long_paths_and_fractional_mtime(self):
        manifest = self.manifest()
        manifest.pop('files')
        stage = base.Stager(self.root / 'real-stage')
        name = 'resources/' + '/'.join('segment-' + 'x' * 72 for _ in range(3)) + '/data.txt'
        stage.bytes(name, b'ordinary long-path payload\n')
        os.utime(stage.root / name, ns=(1700000000125000000, 1700000000125000000))
        published = self.root / 'published'
        value = stage.finish(published, manifest)
        archive = published / 'hepta-runtime-release.tar.gz'
        with tarfile.open(archive, 'r:gz') as stream:
            member = stream.getmember('hepta-runtime/' + name)
            self.assertEqual(member.pax_headers['path'], 'hepta-runtime/' + name)
            self.assertEqual(member.pax_headers['mtime'], '1700000000.125')
        expected = base.sha256((published / 'manifest.json').read_bytes())
        root, _ = installer.unpack_pair(archive, self.root / 'unpacked', expected)
        self.assertEqual(installer.verify_pair_members(root, value), value['files'])

    def test_bounded_gnu_long_name_and_separate_archive_budgets_remain_supported(self):
        value = self.manifest()
        name = 'resources/' + '/'.join('directory-' + 'x' * 70 for _ in range(2)) + '/data.txt'
        value['files'][name] = installer.capture(self.file(name, b'GNU long-name payload\n'))[1]
        expected = self.save(value)
        archive = self.root / 'gnu-names.tar.gz'
        with tarfile.open(archive, 'w:gz', format=tarfile.GNU_FORMAT) as stream:
            stream.add(self.bundle, arcname='hepta-runtime', recursive=True)
        archive.chmod(0o600)
        decoded = gzip.decompress(archive.read_bytes())
        self.assertIn(tarfile.GNUTYPE_LONGNAME, (decoded[offset + 156:offset + 157]
                      for offset in range(0, len(decoded), 512)))
        for suffix in ('one', 'two'):
            root, _ = installer.unpack_pair(archive, self.root / suffix, expected)
            self.assertEqual(installer.verify_pair_members(root, value), value['files'])


class LoaderControls(Files):
    def test_direct_source_loader_ignores_bytecode_and_restores_path(self):
        path = self.file('module.py', b'import sys\nsys.path.insert(0,"forbidden-new-root")\nVALUE=42\n')
        self.file('__pycache__/module.cpython-314.pyc', b'NOT VALID BYTECODE')
        before = list(sys.path)
        self.addCleanup(sys.modules.pop, 'installer_test_unique', None)
        result = installer.load_source('installer_test_unique', path, base.sha256(path.read_bytes()))
        self.assertEqual(result.VALUE, 42)
        self.assertEqual(sys.path, before)
        self.assertEqual(Path(result.__file__), path)

    def test_source_digest_or_preoccupied_module_cannot_be_substituted(self):
        path = self.file('module.py', b'VALUE=42\n')
        with self.assertRaises(ValueError):
            installer.load_source('installer_test_unloaded', path, 'a' * 64)
        with self.assertRaises(ValueError):
            installer.load_source('sys', path, base.sha256(path.read_bytes()))

    def test_failed_source_import_removes_binding_and_restores_path(self):
        path = self.file('module.py', b'import sys\nsys.path.clear()\nraise RuntimeError("fixture refusal")\n')
        before = list(sys.path)
        with self.assertRaises(RuntimeError):
            installer.load_source('installer_test_failed', path, base.sha256(path.read_bytes()))
        self.assertNotIn('installer_test_failed', sys.modules)
        self.assertEqual(sys.path, before)

    def test_all_real_controller_modules_load_in_an_isolated_process(self):
        # No product entry is invoked. This catches missing mcp_tool_contract
        # imports that previously stopped the operator wrapper after source PASS.
        script = '''import importlib.util,json,sys
from pathlib import Path
root=Path(sys.argv[1])
spec=importlib.util.spec_from_file_location("installer_only",root/"deploy/install_hia_pair.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
before=list(sys.path)
manifest={"files":{"deploy/"+name+".py":m.capture(root/"deploy"/(name+".py"))[1] for name in m.MODULES}}
api=m.controllers(root,manifest)
assert list(sys.path)==before
assert api.gate.controller_inventory()["qualifier"]["path"]==str(root/"deploy/qualify_hia_installed_mcp.py")
assert "mcp_tool_contract" in sys.modules
assert not any(name=="hepta" or name.startswith("hepta.") for name in sys.modules)
print(json.dumps({"modules":list(m.MODULES),"product_execution":False}))
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', script, str(ROOT)],
            cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertFalse(json.loads(result.stdout)['product_execution'])


class NativeReceiptControls(unittest.TestCase):
    def setUp(self):
        self.original = original.ReleaseControls()
        self.original.setUp()
        self.addCleanup(self.original.doCleanups)
        self.hepta, self.common, self.cold, self.compiler, self.report = self.original.component_fixture()
        self.root = self.original.root
        self.stage = base.Stager(self.root / 'historical-package')
        self.components = pair.native_components(self.stage, self.common, self.hepta, self.cold, self.compiler, self.report)
        self.manifest = {'files': self.stage.files, 'native_components': self.components,
            'installed_discovery': {'native_helpers_sha256': self.components['relocated_bundle_sha256']}}

    def current(self):
        for _, directory, _, _, _ in pair.COMPONENTS:
            path = self.common / directory / 'build.json'
            value = base.document(path.read_bytes())
            value['cold_report_sha256'] = 'e' * 64
            path.write_bytes(base.canonical(value) + b'\n')
            path.chmod(0o444)
        self.report['cold_report_sha256'] = 'e' * 64
        preview = installer.PreviewStage(base)
        components = pair.native_components(preview, self.common, self.hepta, self.cold, self.compiler, self.report)
        return preview, components

    def test_local_receipts_are_distinct_but_all_selected_machine_bytes_are_original(self):
        preview, components = self.current()
        admitted = installer.match_native_payload(pair, self.stage.root, self.manifest, preview, components)
        result = installer.write_native_instance(SimpleNamespace(base=base, pair=pair),
            SimpleNamespace(native=admitted, common_root=self.common), self.stage.root, self.root / 'instance')
        self.assertEqual(result, {name.removeprefix('native/'): value for name, value in preview.files.items()})
        for role, directory, _, _, _ in pair.COMPONENTS:
            old = admitted['historical_package_build_receipts'][role]
            new = admitted['local_source_build_receipts'][role]
            self.assertNotEqual(old['sha256'], new['sha256'])
            self.assertEqual(base.capture(self.stage.root / old['path'])[1]['sha256'], old['sha256'])
            self.assertEqual((self.root / 'instance' / role / 'build.json').read_bytes(),
                (self.common / directory / 'build.json').read_bytes())
        self.assertTrue(admitted['historical_build_receipts_not_relabelled_as_local'])

    def test_component_source_manifest_image_and_build_substitution_are_refused(self):
        preview, components = self.current()
        role = pair.COMPONENTS[0][0]
        for key in ('source_sha256', 'manifest_sha256', 'image_sha256', 'build_sha256'):
            changed = copy.deepcopy(components)
            changed['components'][role][key] = 'f' * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                installer.match_native_payload(pair, self.stage.root, self.manifest, preview, changed)

    def test_bundle_or_preview_inventory_drift_is_refused(self):
        preview, components = self.current()
        changed = copy.deepcopy(components)
        changed['relocated_bundle_sha256'] = 'f' * 64
        with self.assertRaises(ValueError):
            installer.match_native_payload(pair, self.stage.root, self.manifest, preview, changed)
        preview.bytes('native/extra', b'nonexecuted')
        with self.assertRaises(ValueError):
            installer.match_native_payload(pair, self.stage.root, self.manifest, preview, components)

    def test_receipt_mutation_between_admission_and_copy_is_refused(self):
        preview, components = self.current()
        admitted = installer.match_native_payload(pair, self.stage.root, self.manifest, preview, components)
        path = self.common / pair.COMPONENTS[0][1] / 'build.json'
        path.chmod(0o600)
        path.write_bytes(b'changed receipt')
        with self.assertRaises(ValueError):
            installer.write_native_instance(SimpleNamespace(base=base, pair=pair),
                SimpleNamespace(native=admitted, common_root=self.common), self.stage.root, self.root / 'instance')

    def test_compiler_mismatch_still_uses_the_original_native_source_guard(self):
        with self.assertRaisesRegex(ValueError, 'source/cold/compiler'):
            pair.native_components(installer.PreviewStage(base), self.common, self.hepta, self.cold, 'f' * 64, self.report)


class ProcessControls(Files):
    class Process:
        pid = 999999
        def __init__(self, events):
            self.events = iter(events)
            self.returncode = None
        def poll(self):
            return self.returncode
        def wait(self, timeout):
            value = next(self.events)
            if isinstance(value, BaseException):
                raise value
            self.returncode = value
            return value

    def run_process(self, events):
        process = self.Process(events)
        with mock.patch.object(installer.subprocess, 'Popen', return_value=process) as launch, \
             mock.patch.object(installer.os, 'killpg') as kill, \
             mock.patch.object(installer.time, 'monotonic', return_value=100):
            report = installer.qualifier_process(['NONEXECUTED'], self.root, self.root, 2800)
        self.assertTrue(launch.call_args.kwargs['start_new_session'])
        return report, kill

    def test_exit_zero_alone_does_not_qualify_worker_cleanup(self):
        report, kill = self.run_process([0])
        self.assertIs(report['worker_cleanup_qualified'], False)
        self.assertIs(report['process_reaped'], True)
        self.assertFalse(report['timed_out'])
        kill.assert_not_called()

    def test_timeout_preserves_failure_even_when_cleanup_returns_zero(self):
        report, kill = self.run_process([subprocess.TimeoutExpired('fixture', 1), 0])
        self.assertIs(report['timed_out'], True)
        self.assertIs(report['worker_cleanup_qualified'], False)
        kill.assert_called_once_with(999999, signal.SIGINT)

    def test_own_group_force_cleanup_does_not_become_pass(self):
        report, kill = self.run_process([subprocess.TimeoutExpired('fixture', 1), subprocess.TimeoutExpired('fixture', 1), -9])
        self.assertEqual(report['signals'], ['SIGINT', 'SIGKILL'])
        self.assertEqual(report['returncode'], -9)
        self.assertEqual(kill.call_args_list, [mock.call(999999, signal.SIGINT), mock.call(999999, signal.SIGKILL)])

    def test_unobserved_terminal_remains_unknown(self):
        report, _ = self.run_process([subprocess.TimeoutExpired('fixture', 1)] * 3)
        self.assertEqual(report['terminal_observation'], 'UNKNOWN')
        self.assertIsNone(report['returncode'])
        self.assertFalse(report['process_reaped'])

    def test_interrupt_reaps_only_its_child_and_retains_original_failure(self):
        process = self.Process([KeyboardInterrupt(), -2])
        with mock.patch.object(installer.subprocess, 'Popen', return_value=process), \
             mock.patch.object(installer.os, 'killpg') as kill, self.assertRaises(KeyboardInterrupt):
            installer.qualifier_process(['NONEXECUTED'], self.root, self.root, installer.time.monotonic() + 100)
        report = base.document((self.root / 'installed-process.json').read_bytes())
        self.assertTrue(report['interrupted'])
        self.assertTrue(report['process_reaped'])
        self.assertFalse(report['worker_cleanup_qualified'])
        kill.assert_called_once_with(999999, signal.SIGINT)


class CandidateControls(Files):
    def candidate(self, binding=None):
        api = SimpleNamespace(base=base, pair=pair, gate=gate, entry=entry,
            expected_entry_sha256=base.sha256(Path(entry.__file__).read_bytes()))
        installation = {name: 'a' * 64 for name in ('worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256')}
        binding = {'installed_MCP_verified': True,
            'all_original_positive_and_refusal_controls': len(pair.REQUIRED_CHECKS | gate.EXTRA_CHECKS)} if binding is None else binding
        candidate = installer.write_candidate(api, SimpleNamespace(runtime_source=self.root / 'runtime', hepta=self.root / 'hepta'),
            self.root, {'installed_files': {'hepta/__init__.py': {'sha256': 'a' * 64, 'bytes': 0, 'mode': '0600'}}},
            {'image.bin': {'sha256': 'b' * 64, 'bytes': 1, 'mode': '0400'}}, installation, binding)
        return api, candidate, installation

    def test_no_host_authority_or_active_configuration_is_emitted(self):
        _, value, _ = self.candidate()
        self.assertEqual(value['status'], 'EXPLICIT_HOST_BINDING_REQUIRED')
        self.assertNotIn('host', value['hia_worker_without_host'])
        self.assertNotIn('hosts', value)
        self.assertFalse(value['host_configuration_written'])
        self.assertFalse(value['service_activated'])
        self.assertFalse(value['new_candidate_MCP_executed'])
        self.assertFalse((self.root / 'profile-candidate.json').exists())
        self.assertEqual(value['hia_worker_without_host']['timeout_seconds'], 120)
        for launcher in value['entries'].values():
            self.assertTrue(Path(launcher['path']).read_bytes().splitlines()[0].endswith(b' -ISB'))
            self.assertEqual(launcher['configuration']['python']['path'], str(Path(sys.executable).resolve(strict=True)))

    def test_partial_or_boolean_like_qualification_cannot_create_entries(self):
        for binding in ({}, {'installed_MCP_verified': 1, 'all_original_positive_and_refusal_controls': 20},
                        {'installed_MCP_verified': True, 'all_original_positive_and_refusal_controls': 20.0},
                        {'installed_MCP_verified': True, 'all_original_positive_and_refusal_controls': 19}):
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                self.candidate(binding)
        self.assertFalse((self.root / 'application').exists())

    def test_new_path_discovery_is_separate_from_new_profile_mcp(self):
        api, candidate, installation = self.candidate()
        result = SimpleNamespace(returncode=0, stdout=base.canonical(installation) + b'\n', stderr=b'')
        with mock.patch.object(installer.subprocess, 'run', return_value=result) as observed:
            receipt = installer.candidate_discovery(api, self.root, candidate, installation, 200)
        self.assertTrue(candidate['fresh_local_entry_discovery_verified'])
        self.assertFalse(receipt['new_candidate_MCP_executed'])
        self.assertEqual(observed.call_args.kwargs['timeout'], 30)
        self.assertEqual(observed.call_args.args[0][0], candidate['entries']['worker']['path'])
        self.assertFalse((self.root / 'profile-candidate.json').exists())

    def test_wrong_actual_discovery_never_writes_a_profile_candidate(self):
        api, candidate, installation = self.candidate()
        result = SimpleNamespace(returncode=0, stdout=b'{}\n', stderr=b'')
        with mock.patch.object(installer.subprocess, 'run', return_value=result), self.assertRaises(ValueError):
            installer.candidate_discovery(api, self.root, candidate, installation, 200)
        self.assertFalse((self.root / 'profile-candidate.json').exists())

    def test_installed_qualifier_argv_keeps_explicit_private_profile_and_original_inputs(self):
        args = SimpleNamespace(runtime_source=self.root / 'runtime', expected_runtime_source='a' * 40,
            hepta=self.root / 'hepta', common=self.root / 'common', cold_report=self.root / 'cold.json')
        argv = installer.qualifier_arguments(args, self.root / 'output', self.bundle)
        parsed = dict(zip(argv[:20:2], argv[1:20:2]))
        self.assertIn('--allow-private-local-sshd', argv)
        self.assertNotIn('--allow-disposable-sshd', argv)
        self.assertNotIn('--existing-dev-ssh-target', argv)
        self.assertEqual(argv[argv.index('--environment-profile') + 1], 'private-local-ssh-v1')
        self.assertEqual(parsed['--runtime'], str(self.bundle / 'bin/hepta-runtime'))


class WheelChildControls(Files):
    def inputs(self):
        manifest = self.manifest()
        pin = self.save(manifest)
        wheel, solver = self.file('python/actual-pair.whl'), self.file('python/actual-solver.whl')
        source = {'commit': 'a' * 40, 'tree': 'b' * 40, 'files': {}}
        base.write_json(self.root / 'source.json', source)
        installation = self.root / 'installation'
        installation.mkdir(mode=0o700)
        native = self.root / 'native'
        base.write_new(native / 'image.bin', b'NONEXECUTED', 0o400)
        modules = {'hepta/__init__.py': b'# nonexecuted source fixture\n', 'bin/hia': b'NONEXECUTED CLI\n',
            'hia_core-0.0.dist-info/RECORD': b'fixture\n', 'z3_solver-4.15.4.0.dist-info/RECORD': b'fixture\n'}
        wheel_identity = {**installer.capture(wheel)[1],
            'source_owned_files': {'hepta/__init__.py': base.sha256(modules['hepta/__init__.py'])},
            'module_count': 1, 'resource_count': 0}
        solver_identity = {**installer.capture(solver)[1], 'name': 'z3-solver', 'version': '4.15.4.0'}
        pins = {name: 'c' * 64 for name in ('worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256')}
        record = {'schema': installer.SCHEMA + '.inputs', 'pair_root': str(self.bundle), 'pair_manifest_sha256': pin,
            'installation': str(installation), 'hepta': str(self.root / 'source'), 'hepta_snapshot': str(self.root / 'source.json'),
            'wheel': str(wheel), 'solver': str(solver), 'wheel_identity': wheel_identity, 'solver_identity': solver_identity,
            'native': str(native), 'native_inventory': entry.inventory(native), 'native_helpers_sha256': pins['native_helpers_sha256'],
            'expected_installation': pins}
        discovery = {'installation': pins, 'isolated': True, 'dont_write_bytecode': True,
            'fresh_worker_process': True, 'installed_MCP_executed': False}
        return record, modules, discovery

    def run_child(self, record, modules, discovery, *, wheel_identity=None):
        receipt = self.root / 'inputs.json'
        base.write_json(receipt, record)
        calls = []
        def original_command(command, **options):
            calls.append((command, options))
            if command[3:6] == ['-m', 'pip', 'install']:
                self.assertEqual(command[-2:], [record['solver'], record['wheel']])
                self.assertTrue(all(flag in command for flag in ('--no-index', '--no-deps', '--no-compile', '--target')))
                target = Path(command[command.index('--target') + 1])
                for name, raw in modules.items():
                    base.write_new(target / name, raw, 0o700 if name == 'bin/hia' else 0o600)
                return SimpleNamespace(returncode=0)
            self.assertEqual(command[3], '-c')
            self.assertEqual(command[-2], str(Path(record['native']) / 'native-helpers.json'))
            return SimpleNamespace(returncode=0, stdout=base.canonical(discovery) + b'\n', stderr=b'')
        api = SimpleNamespace(base=base, pair=pair, entry=entry)
        with mock.patch.object(installer, 'controllers', return_value=api), \
             mock.patch.object(pair, 'verify_wheel', return_value=record['wheel_identity'] if wheel_identity is None else wheel_identity), \
             mock.patch.object(pair, 'dependency_wheel', return_value=record['solver_identity']), \
             mock.patch.object(installer.subprocess, 'run', side_effect=original_command):
            result = installer.wheel_child(receipt, base.sha256(receipt.read_bytes()))
        return result, calls

    def test_child_consumes_packaged_wheels_without_running_a_builder(self):
        record, modules, discovery = self.inputs()
        result, calls = self.run_child(record, modules, discovery)
        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all('setup.py' not in command and 'bdist_wheel' not in command for command, _ in calls))
        observed = base.document((Path(record['installation']) / 'wheel-installation.json').read_bytes())
        self.assertEqual(observed['installation_mode'], 'consume_exact_packaged_wheels_without_building')
        self.assertIs(observed['installed_MCP_verified'], False)
        self.assertIs(observed['installed_cold_rebuild_verified'], False)
        self.assertEqual(set(observed['installed_files']), set(modules))
        self.assertNotIn('sdist', observed)

    def test_changed_wheel_receipt_is_refused_before_any_install_command(self):
        record, modules, discovery = self.inputs()
        foreign = {**record['wheel_identity'], 'sha256': 'f' * 64}
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            self.run_child(record, modules, discovery, wheel_identity=foreign)
        self.assertFalse((Path(record['installation']) / 'installed').exists())

    def test_changed_native_inventory_is_refused_before_install(self):
        record, modules, discovery = self.inputs()
        record['native_inventory']['image.bin']['sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            self.run_child(record, modules, discovery)
        self.assertFalse((Path(record['installation']) / 'installed').exists())

    def test_changed_discovery_cannot_be_relabelled_as_a_complete_wheel_install(self):
        record, modules, discovery = self.inputs()
        discovery['installed_MCP_executed'] = True
        with self.assertRaisesRegex(ValueError, 'discovery differs'):
            self.run_child(record, modules, discovery)
        self.assertFalse((Path(record['installation']) / 'wheel-installation.json').exists())


class ShippedEntryControls(unittest.TestCase):
    def test_generated_install_command_binds_real_pair_bytes_without_a_circular_manifest_digest(self):
        pins = {name: 'c' * 64 for name in ('worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256')}
        document = pair.install_instructions(pins, runtime_source='a' * 40,
            runtime_binary_sha256='b' * 64, solver_sha256='d' * 64)
        for option, value in (('runtime-source', 'a' * 40), ('hepta-source', pair.HEPTA_SOURCE),
                              ('runtime-sha256', 'b' * 64), ('solver-sha256', 'd' * 64),
                              ('native-helpers-sha256', 'c' * 64)):
            self.assertIn('--expected-' + option + ' "' + value + '"', document)
        self.assertIn('${PAIR_MANIFEST_SHA256:?independent manifest digest required}', document)
        self.assertIn('--environment-profile private-local-ssh-v1 --allow-private-local-sshd', document)
        self.assertIn('EXPLICIT_HOST_BINDING_REQUIRED', document)
        self.assertNotIn('pip install --no-index --no-deps ./python/*.whl', document)

    def test_original_release_jobs_keep_budgets_and_execute_new_source_controls(self):
        text = (ROOT / '.github/workflows/release.yml').read_text()
        for test in ('test_hia_installed_operator.py', 'test_hia_pair_installer.py'):
            self.assertEqual(text.count('tests/' + test + ' -v'), 3)
            self.assertIn("- 'tests/" + test + "'", text)
        self.assertIn("- 'deploy/install_hia_pair.py'", text)
        self.assertIn('timeout-minutes: 90', text)
        self.assertIn('timeout-minutes: 45', text)
        self.assertIn('contents: read', text)
        self.assertIn('--allow-disposable-sshd', text)
        self.assertNotIn('GITHUB_ACTIONS=true', text)


if __name__ == '__main__':
    unittest.main()
