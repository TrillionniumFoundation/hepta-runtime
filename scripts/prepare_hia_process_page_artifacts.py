#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind existing complete component outputs; never compile or execute an image.

The caller supplies the original cursor, wire and renderer qualification output
directories. This is artifact preparation, not a replacement for the original
native campaigns or the subsequent current-source stateful Rust tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

NAMES = ('cursor', 'render', 'wire')
SOURCE = {
    'cursor': (25774, 'a61c991d171c0b37ac4f1b1a0f9bb48dc625111f89a073fa6edbe96bfd1ba452'),
    'render': (110728, '3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc'),
    'wire': (20334, '0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a'),
}
RUNTIME = '2a105572947b31bf86f1d6d6adeaf6fcbadd4b25'
CORE = 'e44c2b640af1dd02b7b45462ace6a0e8f85b9551'
COMPILER = 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
DRIVERS = {
    'cursor': ('hia/authoring/public_process_list_page_v1/qualify.py', '8d1e04ca5366a59f40970ddeb7649fa78b0826f8'),
    'wire': ('hia/authoring/public_process_list_page_v1/qualify_wire.py', '4625b885de97afa33408ca57da849e49e36f4881'),
    'render': ('hia/authoring/public_process_list_page_render_v1/qualify.py', '66a3b08c6bba17fbb1c74ec5729dd6fe90942567'),
}

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def identity(s):
    return [s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns]

def read(path, records):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), 'artifact input must be an original regular file: '+str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        require(identity(before) == identity(os.fstat(stream.fileno())), 'artifact changed during open')
        raw = stream.read()
        require(len(raw) == before.st_size and identity(before) == identity(os.fstat(stream.fileno())),
                'artifact changed during complete read')
    require(identity(before) == identity(path.lstat()), 'artifact path changed during complete read')
    records[str(path)] = {**pin(raw), 'native9': identity(before)}
    return raw

def exact_pin(value, raw, label):
    require(isinstance(value, dict) and type(value.get('bytes')) is int,
            label+' pin has invalid types')
    require({key: value[key] for key in ('bytes', 'sha256')} == pin(raw), label+' complete bytes differ')

def integer(report, name, value):
    require(type(report.get(name)) is int and report[name] == value, name+' original count differs')

def source_inputs(root, records):
    sources = {}
    for name in NAMES:
        leaf = 'process_list_page_'+name+'_v1.hepta'
        canonical = read(root/'hia/native'/leaf, records)
        require((len(canonical), hashlib.sha256(canonical).hexdigest()) == SOURCE[name],
                name+' canonical complete source differs')
        packaged = read(root/'src/mcp/runtime/fixtures/hia_process_list_page_v1'/leaf, records)
        require(packaged == canonical, name+' packaged source differs')
        sources[name] = canonical
    return sources

def admit_report(name, directory, root, sources, records):
    raw = read(directory/'REPORT.json', records)
    report = json.loads(raw)
    require(report.get('schema') == 'hepta.runtime.process-list-page-'+name+'-qualification.v1'
            and report.get('status') == 'PASS', name+' original component report differs')
    require(report.get('runtime_original') == RUNTIME and report.get('hepta_source') == CORE
            and report.get('compiler', {}).get('sha256') == COMPILER, name+' original source tuple differs')
    for field in ('public_route_qualified', 'snapshot_lease_owner_replaced', 'whole_runtime_replaced'):
        require(report.get(field) is False, name+' must not transfer a public or stateful qualification')
    driver_path, driver_blob = DRIVERS[name]
    driver = read(root/driver_path, records)
    require(blob(driver) == driver_blob, name+' original qualifier changed')
    exact_pin(report['qualification_inputs']['driver'] if name == 'render' else report['driver'], driver, name+' driver')
    artifacts = report.get('artifacts')
    require(isinstance(artifacts, dict) and artifacts, name+' complete original artifact inventory missing')
    retained = {}
    for leaf, expected in artifacts.items():
        require(isinstance(leaf, str) and Path(leaf).name == leaf and leaf not in ('.', '..', 'REPORT.json'),
                'nonlocal or recursive original artifact name')
        value = read(directory/leaf, records)
        exact_pin(expected, value, name+'/'+leaf)
        retained[leaf] = value
    require(set(artifacts) | {'REPORT.json'} == {p.name for p in directory.iterdir() if p.is_file()},
            name+' original top-level artifact set differs')
    if name == 'cursor':
        for field in ('all_u16_limits_exhausted', 'all_original_results_compared',
                      'original_error_precedence_unchanged', 'all_input_workspace_and_guards_unchanged',
                      'all_preflight_outputs_unchanged'):
            require(report.get(field) is True, name+' comparison incomplete: '+field)
        for field, count in [('semantic_cases',67471), ('abi_refusal_controls',135), ('native_calls',67607)]:
            integer(report, field, count)
    elif name == 'wire':
        for field in ('all_original_wire_bytes_compared', 'all_input_workspace_and_guards_unchanged',
                      'all_preflight_outputs_unchanged', 'all_unused_output_tails_unchanged'):
            require(report.get(field) is True, name+' comparison incomplete: '+field)
        for field,count in [('wire_limit',65536), ('semantic_cases',1090), ('over_budget_cases',16),
                            ('abi_controls',848), ('native_calls',1938)]:
            integer(report,field,count)
    else:
        for field in ('all_original_payload_and_wire_bytes_compared', 'all_input_and_guards_unchanged',
                      'all_preflight_outputs_unchanged'):
            require(report.get(field) is True, name+' comparison incomplete: '+field)
        for field,count in [('wire_limit',65536), ('semantic_cases',729), ('successful_page_cases',563),
                            ('original_error_cases',166), ('abi_controls',381), ('arbitrary_lease_projection_cases',18)]:
            integer(report,field,count)
        require(report.get('native_calls') == {'render':1134,'cursor':20,'wire':587}
                and all(type(x) is int for x in report['native_calls'].values()), 'original renderer call counts differ')
        require(isinstance(report.get('composition_flows'), list) and len(report['composition_flows']) == 4,
                'original four complete pagination traversals missing')
    pins = report['images'] if name == 'render' else {name:report['image']}
    source_pins = report['sources'] if name == 'render' else {name:report['source']}
    images = {}
    for owner, image_pin in pins.items():
        require(owner in NAMES, 'unexpected image owner')
        exact_pin(source_pins[owner], sources[owner], owner+' source')
        matches = [value for value in retained.values() if pin(value) == image_pin]
        require(matches and all(value == matches[0] for value in matches), owner+' original complete image missing')
        images[owner] = matches[0]
    return raw, report, images

def prepare(root, directories, output):
    require(not output.exists(), 'artifact output must be a new private directory')
    records = {}
    sources = source_inputs(root, records)
    reports = {name:admit_report(name, directories[name], root, sources, records) for name in NAMES}
    images = reports['render'][2]
    require(set(images) == set(NAMES), 'renderer composition must bind all three original images')
    for name in ('cursor','wire'):
        require(images[name] == reports[name][2][name], name+' independently qualified image differs from composition')
    manifest = bytearray(b'PJPNI001'+struct.pack('<3Q',1,3,0))
    for name in NAMES:
        source, image, report = sources[name], images[name], reports[name][0]
        manifest.extend(struct.pack('<Q',len(source))+hashlib.sha256(source).digest())
        manifest.extend(struct.pack('<Q',len(image))+hashlib.sha256(image).digest()+hashlib.sha256(report).digest())
    require(len(manifest) == 368, 'complete image manifest extent differs')
    for path, record in list(records.items()):
        again = read(Path(path), {})
        require(pin(again) == {k:record[k] for k in ('bytes','sha256')}
                and identity(Path(path).lstat()) == record['native9'], 'input changed across full artifact preparation')
    output.mkdir(mode=0o700, parents=False)
    for name in NAMES:
        (output/(name+'.bin')).write_bytes(images[name])
        (output/(name+'-REPORT.json')).write_bytes(reports[name][0])
    (output/'manifest.bin').write_bytes(manifest)
    receipt={'schema':'runtime.process-list-page-component-image-preparation.v1','status':'ARTIFACT_BINDING_PASS',
             'inputs':records,'outputs':{p.name:pin(p.read_bytes()) for p in output.iterdir() if p.is_file()},
             'compiler_executed':False,'native_executed':False,'rust_executed':False,
             'stateful_current_source_tests_executed':False,'public_route_qualified':False,
             'whole_runtime_replaced':False,'qualification_transferred':False}
    (output/'PREPARATION.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    return receipt

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    for name in NAMES:parser.add_argument('--'+name+'-qualification',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=prepare(args.source.resolve(strict=True),
                   {name:getattr(args,name+'_qualification').resolve(strict=True) for name in NAMES},
                   args.output.absolute())
    print(json.dumps({k:result[k] for k in ('status','compiler_executed','native_executed','qualification_transferred')}))

if __name__ == '__main__':main()
