"""Restore exact public190 inputs before the unchanged historical readers.

This is an additional source-custody layer for the public207 upload graph. It
does not execute or qualify either runtime and leaves the current source alone.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types

PREFIX = Path('tests/hia_native/historical_public58')
PROFILE = PREFIX / 'UPLOAD_PROJECTION.json'
PROFILE_PIN = {'bytes': 6483, 'sha256': '53d4974f782fc42110544990c9539803430ef657bc6eafb93e20866032bf484c', 'git_blob': '6c5da3e754dc25c3ffcb9495460f1c201247295c'}
READER = PREFIX / 'public_routes_projection.py'
READER_SHA256 = '9ddec48957574652f8746ee34c2265b9ca00668f8d268a3c7bfaea4b16627ad1'
MATERIALIZER = PREFIX / 'materialize.py'
MATERIALIZER_FIXTURE = PREFIX / 'upload_projection_source/materialize.py'
MATERIALIZER_SHA256 = '2611e2d63c5b89f9ef4b7d42522104d758be8e76faba1a06ef52a8c254d73c7e'
CURRENT_BINDING_SHA256 = '4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c'
RETAINED_BINDING_SHA256 = '92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f'
RECEIPT = 'UPLOAD_SOURCE_PROJECTION.json'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def materializer_bytes(original, reader_sha256):
    """Retain the complete earlier materializer, adding only outer dispatch."""
    ending = b'if __name__=="__main__":main()\n'
    require(original.endswith(ending), 'complete original materializer ending differs')
    require(hashlib.sha256(original).hexdigest() == MATERIALIZER_SHA256,
            'complete original public190 materializer differs')
    require(len(reader_sha256) == 64 and all(c in '0123456789abcdef' for c in reader_sha256),
            'upload projection reader digest differs')
    addition = '''# The public207 source layer preserves all earlier materializer functions.
materializer_before_upload = main
UPLOAD_PROJECTION_READER_SHA256 = %r

def load_upload_projection_reader(root):
    import types
    path = PREFIX / "upload_projection.py"
    raw = read(root, path)
    if SHA(raw) != UPLOAD_PROJECTION_READER_SHA256:
        raise ValueError("upload projection reader implementation changed")
    module = types.ModuleType("historical_upload_projection")
    module.__file__ = str(root / path)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module

def materializer_with_upload():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if (source / PREFIX / "UPLOAD_PROJECTION.json").is_file():
        upload = load_upload_projection_reader(source)
        if upload.matches(source):
            return upload.main()
    return materializer_before_upload()

main = materializer_with_upload

if __name__=="__main__":main()
''' % reader_sha256
    return original[:-len(ending)] + addition.encode()


def old_reader(source):
    path = source / READER
    require(path.resolve(strict=True) == path and path.is_file(),
            'ordinary original public routes reader required')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == READER_SHA256,
            'complete original public routes reader changed')
    module = types.ModuleType('retained_public_routes_projection')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def manifest(source):
    routes = old_reader(source)
    writer, reader, routes_profile, writer_profile = routes.manifest(source)
    raw = reader.read(source, PROFILE)
    require(reader.pin(raw) == PROFILE_PIN, 'upload projection authority changed')
    value = json.loads(raw)
    require(value['schema'] == 'hepta.historical-public58.upload-source-projection.v1',
            'upload projection schema changed')
    require(value['current_binding']['sha256'] == CURRENT_BINDING_SHA256
            and value['retained_binding']['sha256'] == RETAINED_BINDING_SHA256
            and value['current_bound_sources'] == 1420 and value['retained_bound_sources'] == 1214
            and value['current_runtime_hia_images'] == 207 and value['retained_runtime_hia_images'] == 190
            and value['current_native_sources'] == 289 and value['retained_native_sources'] == 283,
            'complete upload and public190 source extents changed')
    require(value['retained_binding']['sha256'] == routes_profile['current_binding']['sha256'],
            'upload projection does not lead to the original public190 authority')
    require(len(value['restore']) == 6 and len(value['exclude_native_sources']) == 6
            and not set(value['restore']) & set(value['exclude_native_sources']),
            'upload projection domains changed')
    require(set(value['restore']) == {'native/runtime_mcp_sources.json',
            'scripts/hia_native_runtime_mcp_build.py', 'scripts/public_nine_build.py',
            'scripts/runtime_mcp_extra_engine.S', 'scripts/runtime_mcp_filesystem_fixture.S',
            'scripts/runtime_mcp_transport.S'}, 'upload restore domain changed')
    require(value['original_materializer']['path'] == MATERIALIZER.as_posix()
            and value['original_materializer']['fixture'] == MATERIALIZER_FIXTURE.as_posix()
            and value['original_materializer']['retained']['sha256'] == MATERIALIZER_SHA256,
            'original materializer authority changed')
    require(value['historical_reader'] == {'path': READER.as_posix(),
            **reader.pin(reader.read(source, READER))}, 'original public reader identity changed')
    require(all(value[name] is False for name in ('whole_runtime_replaced', 'production_activated',
            'old_stack_removal_qualified', 'historical_pass_relabelled')),
            'source projection cannot qualify runtime behavior')
    current_profile = reader.manifest(source)
    retained_native = {**current_profile['current_native_sources'],
                       **writer_profile['exclude_native_sources'],
                       **routes_profile['exclude_native_sources']}
    require(len(retained_native) == 283
            and not set(retained_native) & set(value['exclude_native_sources']),
            'original public190 native authority changed')
    return routes, writer, reader, value, retained_native


def admit(source):
    require(source.resolve(strict=True) == source, 'ordinary complete upload source root required')
    routes, writer, reader, value, retained_native = manifest(source)
    captured = {}

    def capture(name, expected):
        raw = reader.read(source, name)
        actual = reader.pin(raw)
        require(all(actual[key] == identity for key, identity in expected.items()),
                'upload projection preimage changed: ' + str(name))
        require(str(name) not in captured or captured[str(name)] == raw,
                'upload input changed between captures: ' + str(name))
        captured[str(name)] = raw
        return raw

    for field, count in (('current_binding', 1420), ('retained_binding', 1214)):
        row = value[field]
        binding = json.loads(capture(row['path'],
                            {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}))
        require(len(binding['sources']) == count, 'complete upload source closure changed')
        if field == 'current_binding':
            layout = binding['current_layout']
            require(layout['expected_runtime_hia_images'] == 207
                    and layout['direct_hia_members'] == 141
                    and layout['expected_physical_containers'] == 145
                    and layout['descriptor_slots'] == 95,
                    'complete current upload graph shape changed')
        for name, identity in binding['sources'].items():
            selected = value['restore'].get(name, {}).get('fixture', name) if field == 'retained_binding' else name
            capture(selected, identity)
    native = {path.relative_to(source).as_posix() for path in (source / 'native').rglob('*.hepta')}
    require(native == set(retained_native) | set(value['exclude_native_sources']) and len(native) == 289,
            'complete upload native inventory changed')
    for name, identity in {**retained_native, **value['exclude_native_sources']}.items():
        capture(name, identity)
    for name, row in value['restore'].items():
        capture(name, row['current'])
        capture(row['fixture'], row['retained'])
    original = capture(MATERIALIZER_FIXTURE, value['original_materializer']['retained'])
    current_materializer = reader.read(source, MATERIALIZER)
    self_raw = reader.read(source, PREFIX / 'upload_projection.py')
    require(current_materializer == materializer_bytes(original, hashlib.sha256(self_raw).hexdigest()),
            'complete outer materializer inverse changed')
    captured[MATERIALIZER.as_posix()] = current_materializer
    captured[(PREFIX / 'upload_projection.py').as_posix()] = self_raw
    fixture = source / PREFIX / 'upload_projection_source'
    require({p.relative_to(fixture).as_posix() for p in fixture.rglob('*') if p.is_file()}
            == {'materialize.py'}, 'upload materializer fixture domain changed')
    for name, raw in captured.items():
        require(reader.read(source, name) == raw, 'upload source changed at terminal readback: ' + name)
    require({p.relative_to(source).as_posix() for p in (source / 'native').rglob('*.hepta')} == native,
            'upload native inventory changed at terminal readback')
    return routes, writer, reader, value


def projected_snapshot(original, value):
    expected = dict(original)
    for name, row in value['restore'].items():
        expected[name] = {**row['retained'], 'mode': original[name]['mode']}
    name = MATERIALIZER.as_posix()
    expected[name] = {**value['original_materializer']['retained'], 'mode': original[name]['mode']}
    for name in value['exclude_native_sources']:
        del expected[name]
    return expected


def project(source, output):
    require(sys.flags.optimize == 0, 'upload source projection requires assertions enabled')
    source, output = source.absolute(), output.absolute()
    routes, writer, reader, value = admit(source)
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(source), 'fresh independent upload projection output required')
    original = writer.snapshot(source, reader)
    expected = projected_snapshot(original, value)
    output.mkdir(mode=0o700)
    for name, identity in original.items():
        raw, mode = reader.regular(source, name)
        require({**reader.pin(raw), 'mode': mode} == identity, 'upload source changed before copy: ' + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream: stream.write(raw)
        target.chmod(mode)
    for name, row in value['restore'].items():
        require(reader.pin(reader.read(output, name)) == row['current'], 'upload restore preimage changed')
        raw = reader.read(source, row['fixture'])
        require(reader.pin(raw) == row['retained'], 'retained public190 source changed')
        (output / name).write_bytes(raw)
    (output / MATERIALIZER).write_bytes(reader.read(source, MATERIALIZER_FIXTURE))
    for name, identity in value['exclude_native_sources'].items():
        require(reader.pin(reader.read(output, name)) == identity, 'upload exclusion preimage changed')
        (output / name).unlink()
    require(writer.snapshot(output, reader) == expected, 'undeclared upload projection bytes or modes changed')
    require(writer.snapshot(source, reader) == original, 'current upload source changed during projection')
    routes.admit(output)
    admit(source)
    receipt = dict(schema='hepta.historical-public58.upload-source-projection-receipt.v1',
        status='UPLOAD_SOURCE_PROJECTED', authority=PROFILE_PIN,
        input_source=str(source), output_source=str(output), input_files=original, projected_files=expected,
        restored_paths=sorted(set(value['restore']) | {MATERIALIZER.as_posix()}),
        excluded_native_paths=sorted(value['exclude_native_sources']),
        current_runtime_hia_images=207, retained_runtime_hia_images=190,
        current_bound_sources=1420, retained_bound_sources=1214,
        native_or_rust_executed=False, historical_pass_relabelled=False,
        current_production_sources_unchanged=True, whole_runtime_replaced=False, old_path_removed=False)
    with (output / RECEIPT).open('x') as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2); stream.write('\n')
    verify(source, output)
    return receipt


def verify(source, output):
    source, output = source.absolute(), output.absolute()
    require(output.resolve(strict=True) == output, 'ordinary projected public190 root required')
    routes, writer, reader, value = admit(source)
    receipt = json.loads(reader.read(output, RECEIPT))
    require(receipt['schema'] == 'hepta.historical-public58.upload-source-projection-receipt.v1'
            and receipt['status'] == 'UPLOAD_SOURCE_PROJECTED' and receipt['authority'] == PROFILE_PIN,
            'upload projection receipt authority changed')
    require(receipt['input_source'] == str(source) and receipt['output_source'] == str(output),
            'upload projection receipt belongs to another root')
    require(receipt['restored_paths'] == sorted(set(value['restore']) | {MATERIALIZER.as_posix()})
            and receipt['excluded_native_paths'] == sorted(value['exclude_native_sources']),
            'upload projection receipt scope changed')
    require(receipt['current_runtime_hia_images'] == 207 and receipt['retained_runtime_hia_images'] == 190
            and receipt['current_bound_sources'] == 1420 and receipt['retained_bound_sources'] == 1214,
            'upload projection receipt extents changed')
    require(all(receipt[name] is False for name in ('native_or_rust_executed', 'historical_pass_relabelled',
            'whole_runtime_replaced', 'old_path_removed')) and receipt['current_production_sources_unchanged'] is True,
            'source receipt falsely qualifies runtime behavior')
    original = writer.snapshot(source, reader)
    expected = projected_snapshot(original, value)
    require(receipt['input_files'] == original, 'current upload source drifted')
    require(receipt['projected_files'] == expected and writer.snapshot(output, reader) == expected,
            'complete projected public190 receipt or files changed')
    routes.admit(output)
    require(writer.snapshot(source, reader) == original and writer.snapshot(output, reader) == expected,
            'upload projection changed at terminal readback')
    return dict(status='UPLOAD_SOURCE_PROJECTION_VERIFIED', restored_paths=7,
                excluded_native_paths=6, current_runtime_hia_images=207, retained_runtime_hia_images=190,
                current_bound_sources=1420, retained_bound_sources=1214,
                native_or_rust_executed=False, historical_pass_relabelled=False)


def matches(source):
    return (source / PROFILE).is_file() and hashlib.sha256(
        (source / 'native/runtime_mcp_sources.json').read_bytes()).hexdigest() == CURRENT_BINDING_SHA256


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check-only', action='store_true')
    modes.add_argument('--project-public190', action='store_true')
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            'upload projection must run with -I -B and assertions enabled')
    source = args.source.absolute()

    def compose(output, check=False):
        current = output if args.project_public190 else output.with_name(output.name + '.upload190')
        project(source, current)
        if args.project_public190:
            result = verify(source, current); result['source_root'] = str(current); return result
        command = [sys.executable, '-I', '-B', str(current / MATERIALIZER), '--source', str(current)]
        command += ['--check-only'] if check else ['--output', str(output)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (current / 'retained.stdout').write_bytes(completed.stdout)
        (current / 'retained.stderr').write_bytes(completed.stderr)
        require(completed.returncode == 0, 'unchanged original public190 materializer failed: '
                + completed.stderr.decode(errors='replace'))
        verify(source, current)
        result = json.loads(completed.stdout)
        result['upload_source_projection'] = dict(authority=PROFILE_PIN, current_source=str(source),
            retained_source=str(current), current_runtime_hia_images=207, retained_runtime_hia_images=190,
            native_or_rust_executed=False, historical_pass_relabelled=False)
        return result

    if args.check_only:
        with tempfile.TemporaryDirectory(prefix='hia-upload-source-profile-') as directory:
            result = compose(Path(directory) / 'profile', check=True)
    else:
        require(args.output is not None, 'upload projection output is required')
        result = compose(args.output.absolute())
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__': main()
