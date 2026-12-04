#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh native HIA link/pack of the public Worker component candidate.

The complete previous native graph, source domain and image bytes remain
bound. Four new HIA modules compile with its actual fixed native compiler.
The service is a separately qualified, exact embedded native ELF. This
construction is explicitly not a whole cold/install/public qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.abc
import importlib.machinery
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import types

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
IDENTITY = lambda raw: {'bytes': len(raw), 'sha256': SHA(raw)}
PRIOR_MANIFEST_SHA = '4dead57bf7d5338c00667536eb406fe018e877fe4aa06364704e513ea51a66f0'
PRIOR_ELF_SHA = 'a1b138e3f5c6b43336e159e6e3a52af5d866d9e556756e80cbc38ec7233f453f'
PRIOR_BINDING_SHA = '15e70039a539089dcce04b6b4ffe84a2ba9d53d450c435b1ba88ed5cc88f4ebc'
SERVICE = (9128893, '33054f33e73b268c1d4099c2adaf2aa5320e454b26fdbd17a1e60a433211e81e')


class Buffers(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, root, buffers):
        self.root, self.buffers, self.executed = root, buffers, {}
    def find_spec(self, fullname, path=None, target=None):
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is None or spec.origin is None:
            return None
        file = Path(spec.origin).resolve()
        if not file.is_relative_to(self.root):
            return None
        relative = str(file.relative_to(self.root))
        if relative not in self.buffers:
            raise ValueError('Runtime control import outside admitted source domain: ' + relative)
        spec.loader = self
        return spec
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        path = Path(module.__spec__.origin)
        name = str(path.relative_to(self.root))
        raw = self.buffers[name]
        if path.read_bytes() != raw:
            raise ValueError('control source changed before execution: ' + name)
        module.__file__ = str(path)
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
        self.executed[name] = IDENTITY(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'prior', 'candidate', 'service', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    root = a.runtime.resolve(strict=True)
    prior_raw = a.prior.read_bytes()
    if SHA(prior_raw) != PRIOR_MANIFEST_SHA:
        raise ValueError('complete previous public native manifest differs')
    prior = json.loads(prior_raw)
    binding_raw = (root / 'native/runtime_mcp_sources.json').read_bytes()
    if SHA(binding_raw) != PRIOR_BINDING_SHA:
        raise ValueError('complete previous source domain differs')
    binding = json.loads(binding_raw)
    controls = {}
    for name, expected in binding['sources'].items():
        path = root / name
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError('previous source is not an ordinary file: ' + name)
        raw = path.read_bytes()
        if IDENTITY(raw) != expected:
            raise ValueError('previous source bytes differ: ' + name)
        if name.endswith('.py'):
            controls[name] = raw
    finder = Buffers(root, controls)
    sys.meta_path.insert(0, finder)
    sys.path.insert(0, str(root / 'scripts'))
    import public_nine_build as previous
    from hia_native_build import NativeBuild
    from text_editor_create_private_pack import pack
    before = previous.source_check(root)
    old_elf = (a.prior.parent / prior['elf']).read_bytes()
    if SHA(old_elf) != PRIOR_ELF_SHA or SHA(old_elf) != prior['elf_sha256']:
        raise ValueError('entire previous packed ELF differs')
    image_paths = [Path(path) for path in prior['pack']['image_sources']]
    positions = prior['pack']['image_offsets']
    members = prior['physical_image_members']
    if len(image_paths) != 148 or len(members) != 148 or len(set(members)) != 148:
        raise ValueError('complete previous physical image domain differs')
    retained_images = {}
    for path, at in zip(image_paths, positions, strict=True):
        raw = path.read_bytes()
        if old_elf[at:at + len(raw)] != raw:
            raise ValueError('complete original final-loaded image differs: ' + str(path))
        retained_images[str(path)] = IDENTITY(raw)
    images = dict(zip(members, image_paths, strict=True))
    for row in prior['members']:
        previous.checked_member(types.SimpleNamespace(identity={'commit': prior['compiler_commit']},
                                                       compiler_sha256=prior['compiler_image_sha256']),
                                root, row['name'], Path(row['source']).stem, row['buffer_profile'], Path(row['manifest']))
    service_raw = a.service.read_bytes()
    if (len(service_raw), SHA(service_raw)) != SERVICE or not service_raw.startswith(b'\x7fELF'):
        raise ValueError('complete inherited-controller native service differs')
    service_component_raw = a.service.with_name('component.json').read_bytes()
    service_component = json.loads(service_component_raw)
    if (service_component.get('schema') != 'hepta.hia.mcp.inherited-controller-native-component.v1'
            or service_component.get('passed') is not True
            or service_component.get('all_other_native_roles_retained') is not True
            or {key: service_component['executable'][key] for key in ('bytes', 'sha256')} != IDENTITY(service_raw)):
        raise ValueError('inherited-controller native construction evidence differs')
    for name, expected in service_component['state_sources'].items():
        if IDENTITY((a.candidate / 'service-state' / name).read_bytes()) != expected:
            raise ValueError('complete inherited-controller HIA source differs: ' + name)
    for role, expected in service_component['original_roles'].items():
        if role != 'state' and service_component['output_roles'][role] != expected:
            raise ValueError('unrelated original embedded service role changed: ' + role)
    candidate_before = {str(path.relative_to(a.candidate)): IDENTITY(path.read_bytes())
                        for path in sorted(a.candidate.rglob('*')) if path.is_file()}
    a.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    build_root = a.output / 'build'
    build_root.mkdir()
    shutil.copytree(Path(prior['build_root']) / 'bootstrap', build_root / 'bootstrap')
    native = NativeBuild(a.hepta, build_root)
    native.bootstrap()
    added = {}
    for member, stem in [('mcp','public_hia_worker_frontend_v1'), ('hia_gateway','public_hia_worker_gateway_v1'),
                         ('hia_result','public_hia_worker_result_v1'), ('hia_config_digest','public_hia_raw_config_digest_v1')]:
        source = a.candidate / 'sources' / (stem + '.hepta')
        manifest = native.compile(stem.replace('_','-'), source, standalone=None, buffer_profile='history.v1')
        data = json.loads(manifest.read_bytes())
        image = manifest.parent / data['image']
        images[member] = image
        added[member] = {'manifest': str(manifest), 'manifest_sha256': SHA(manifest.read_bytes()),
                         'source': IDENTITY(source.read_bytes()), 'image': IDENTITY(image.read_bytes())}
    images['hia_service_image'] = a.service
    folder = a.output / 'public'
    folder.mkdir()
    assembly = (a.candidate / 'combined.S').read_bytes()
    projection = json.loads((a.candidate / 'integration.json').read_bytes())
    if IDENTITY(assembly) != projection['assembled_source'] or projection['whole_original_prefix_inverse_exact'] is not True:
        raise ValueError('complete new public assembly is not the recorded strict source projection')
    (folder / 'combined.S').write_bytes(assembly)
    def execute(out, label, command, timeout):
        start = time.monotonic()
        with (out / (label+'.stdout')).open('xb') as stdout, (out / (label+'.stderr')).open('xb') as stderr:
            process = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=timeout)
        record = {'command': command, 'returncode': process.returncode, 'elapsed_seconds': time.monotonic()-start,
                  'stdout': IDENTITY((out/(label+'.stdout')).read_bytes()), 'stderr': IDENTITY((out/(label+'.stderr')).read_bytes())}
        (out/(label+'.process.json')).write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        if process.returncode:
            raise ValueError('actual mechanical process failed: '+label)
        return record
    processes = [execute(folder,'assemble',['as','--64','-o',str(folder/'bridge.o'),str(folder/'combined.S')],60)]
    configuration = {symbol: images[member] for symbol, member in zip(previous.CONFIG_SYMBOLS, previous.CONFIG, strict=True)}
    configuration.update({name: images[name] for name in previous.FENCE})
    configuration.update(text_publication_body=images['publisher_body'], text_publication_codec=images['rf_sha'],
                         text_publication_errno=images['publisher_errno'], publication_worker_pool=images['publisher_worker'],
                         jobs_audit_owner=images['jobs_audit'], jobs_audit_namespace=images['jobs_audit_namespace'],
                         jobs_audit_canonical=images['jobs_audit_canonical'], jobs_audit_sha=images['rf_sha'],
                         jobs_audit_errno=images['publisher_errno'], hia_config_digest=images['hia_config_digest'],
                         hia_service_image=images['hia_service_image'])
    extra = {slot: images[member] for slot, member in enumerate(previous.EXTRA) if member is not None}
    extra.update({57: images['bellman_port'], 98: images['hia_gateway'], 100: images['hia_result']})
    physical = {}
    for member in members:
        physical[images[member]] = [member]
    for member in ('hia_gateway','hia_result','hia_config_digest','hia_service_image'):
        physical[images[member]] = [member]
    if len(physical) != 152:
        raise ValueError('complete new physical image domain differs')
    elf, link, packed, steps = pack(folder,native,physical,configuration,extra,
        {name:images[name] for name in previous.VIEW},previous.VIEW,execute,root,
        create_images=[images[n] for n in ('lc_spec','lc_read','lc_path','lc_mkdir','lc_write','key','cache')],
        body_images=[images[n] for n in ('tb_body','lc_read','key','tb_lock','tb_edit','tb_match','tb_history','tb_atomic','cache','tb_render','tb_unlink','view_error')],
        authority_images=[images[n] for n in ('authority','authority_record','authority_kdf','rf_sha','authority_aead','authority_nonce','authority_scope','authority_entropy','authority_loader')],
        batch_images=[images[n] for n in ('batch_body','batch_lock','key','tb_history','tb_atomic','cache','lc_read','tb_lock','tb_edit','batch_plan','endpoint','batch_verify','batch_apply','batch_render')],
        extract_images=[images[n] for n in ('extract_body','lc_read','key','tb_lock','tb_edit','extract_data','tb_history','tb_atomic','cache','lc_path','lc_mkdir','view_error','endpoint','extract_line_verify')])
    binary = folder/'runtime-hia-worker-v1.elf'
    binary.write_bytes(elf)
    binary.chmod(0o500)
    processes += steps
    processes.append(execute(folder,'readelf',['readelf','-lW',str(binary)],30))
    headers = (folder/'readelf.stdout').read_bytes()
    if b'INTERP' in headers or b'RWE' in headers or b'GNU_STACK' not in headers:
        raise ValueError('native public segment permissions differ')
    native._recheck()
    if previous.source_check(root) != before:
        raise ValueError('complete previous source domain changed during construction')
    for name, expected in retained_images.items():
        if IDENTITY(Path(name).read_bytes()) != expected:
            raise ValueError('retained native image changed')
    candidate_after = {str(path.relative_to(a.candidate)): IDENTITY(path.read_bytes())
                       for path in sorted(a.candidate.rglob('*')) if path.is_file()}
    if candidate_after != candidate_before or a.service.read_bytes() != service_raw:
        raise ValueError('complete candidate source or fixed service changed')
    result = {'schema':'hepta.runtime.public-hia-worker.component-build.v1','status':'NATIVE_CONSTRUCTION_PASS',
              'prior_manifest':IDENTITY(prior_raw),'prior_loaded_elf':IDENTITY(old_elf),
              'prior_source_binding':before,'retained_loaded_images':retained_images,
              'source_before':candidate_before,'source_after':candidate_after,
              'new_native_modules':added,'embedded_service':IDENTITY(service_raw),
              'embedded_service_construction': IDENTITY(service_component_raw),
              'embedded_service_state_sources': service_component['state_sources'],
              'runtime_control_modules_executed_from_admitted_source_buffers':finder.executed,
              'external_hepta_development_imports_raw_bound':False,
              'elf_path':str(binary),'elf':IDENTITY(elf),'link':link,'pack':packed,
              'mechanical_processes':processes,'public_route_qualified':False,
              'native_worker_executed':False,'whole_cold_qualified':False,'whole_install_qualified':False}
    (a.output/'construction.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:result[key] for key in ('status','elf_path','elf','public_route_qualified')},sort_keys=True))


if __name__ == '__main__':
    main()
