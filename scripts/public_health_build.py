# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the fixed health actor and retain every qualified public I/O input."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import time
from public_io_build import source_paths as io_paths, constants as io_constants
from public_io_build import build_images as build_io_images
from hia_native_public_read_dependencies import pin,require,encoded

PREVIOUS_BINDING=dict(bytes=228869,sha256='2e02569c77e019ae707719680e3d17dd05955fa3a2e2e25024bcb26b955a11ae')
ACTOR=dict(bytes=551952,sha256='f0a216ae39b928150467ce533564cdeb597383552f46d440ef6abdefa089e212')


def verify_base(root):
    folder=root/'authoring/host_health/public_base'
    data=json.loads((root/'authoring/host_health/PUBLIC_BASE.json').read_bytes())
    binding=folder/'native/runtime_mcp_sources.json'
    require(pin(binding)==PREVIOUS_BINDING==data['binding'],'whole previous public175 binding differs')
    old=json.loads(binding.read_bytes());retained=set(data['retained_paths'])
    require(len(old['sources'])==1062 and retained<=old['sources'].keys(),
            'previous public175 complete source extent differs')
    selected={}
    for name,expected in old['sources'].items():
        relative=Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts,'previous source path escaped')
        path=(folder if name in retained else root)/name
        require(path.is_file() and not path.is_symlink() and path.resolve()==path,
                'previous public source is not regular: '+name)
        require(pin(path)==expected,'complete public175 source inverse differs: '+name)
        selected[name]=path
    # Compose the prior 856-file admission without changing its frozen pins.
    io_folder=root/'authoring/public_binary_write/public_base'
    io_data=json.loads((root/'authoring/public_binary_write/PUBLIC_BASE.json').read_bytes())
    io_binding=io_folder/'native/runtime_mcp_sources.json'
    require(pin(io_binding)==io_data['binding']==dict(bytes=189491,sha256='4b77517b7c1d6eba96ede8fbfaaed51446ca1908c96ff6c63ce49e328e20c514'),
            'whole previous read binding differs')
    previous=json.loads(io_binding.read_bytes());io_retained=set(io_data['retained_paths'])
    require(len(previous['sources'])==856 and io_retained<=previous['sources'].keys(),
            'previous read source extent differs')
    for name,expected in previous['sources'].items():
        path=io_folder/name if name in io_retained else selected[name]
        require(path.is_file() and not path.is_symlink() and path.resolve()==path and pin(path)==expected,
                'complete previous read inverse differs: '+name)
    # Independently reconstruct the complete qualified public188 source closure.
    rea=root/'authoring/rea_profiles'
    previous_binding=rea/'public_base/native/runtime_mcp_sources.json'
    require(pin(previous_binding)['sha256']=='290e1881098799cf3d9897b48b5ff386df4cda50e3375a504795cd0f35634c86',
            'complete retained public188 binding changed')
    previous=json.loads(previous_binding.read_bytes())
    paths=set(json.loads((rea/'PUBLIC_BASE.json').read_bytes())['retained_paths'])
    require(len(previous['sources'])==1159 and len(paths)==6,'complete retained public188 extent changed')
    for name,expected in previous['sources'].items():
        path=(rea/'public_base' if name in paths else root)/name
        require(path.is_file() and not path.is_symlink() and path.resolve()==path and pin(path)==expected,
                'complete public188 source inverse differs: '+name)
    return selected,binding


def source_paths(root):
    old=json.loads((root/'authoring/host_health/public_base/native/runtime_mcp_sources.json').read_bytes())
    paths=set(old['sources'])|set(io_paths(root))
    paths.update(('scripts/public_health_build.py','native/public_health_component.json',
                  'native/public_health_transport_composition.json','native/public_health_integration_composition.json',
                  'native/public_rea_integration_composition.json',
                  'native/finite_binary64.hepta','src/mcp/runtime/binary_file.py',
                  'src/mcp/runtime/multi_read_host.py','scripts/local_canonical_adapter.S'))
    for directory in ['authoring/host_health','authoring/weight_profiles','authoring/installed_catalog','authoring/rea_profiles']:
        paths.update(p.relative_to(root).as_posix() for p in (root/directory).rglob('*')
                     if p.is_file() and '__pycache__' not in p.parts)
    for name in ['config_health_owner_span','host_health_command','host_health_params','host_health_probe_child',
                 'host_health_probe_io','host_health_probe_result','host_health_value','public_health_frontend',
                 'public_health_gateway','config_weight_profiles_owner_span','weight_profiles_params',
                 'config_catalog_owner_span','public_catalog_frontend',
                 'weight_profiles_value','public_weight_profiles_gateway',
                 'config_json_span_rea','config_validation_span_rea','config_identity_rea',
                 'config_rea_profiles_owner_span','rea_profiles_value','public_rea_profiles_gateway',
                 'public_rea_frontend']:
        paths.add('native/'+name+'.hepta')
        composition=name.replace('_owner_span','_owner') if name.endswith('_owner_span') else name
        paths.add('native/'+composition+'_composition.json')
    return sorted(paths)


def health_layout(raw):
    require(raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',raw,16)[0]==3,
            'fixed health actor requires ELF64 DYN')
    require(struct.unpack_from('<HH',raw,54)==(56,7),'fixed health program table differs')
    segments=[];dynamic=[];symbols={};relocations=[]
    offset=struct.unpack_from('<Q',raw,32)[0]
    for i in range(7):
        kind,flags,at,address,physical,filesz,memsz,align=struct.unpack_from('<II6Q',raw,offset+i*56)
        require(kind!=3,'health actor cannot use an interpreter')
        if kind==2:
            dynamic=[struct.unpack_from('<QQ',raw,n) for n in range(at,at+filesz,16)]
            require(all(tag in {0,5,6,10,11,16,30,0x6ffffef5} for tag,_ in dynamic),
                    'health actor has a loader dependency or relocation')
        if kind==1:
            require(flags in {4,5,6} and address==physical and filesz<=memsz and at+filesz<=len(raw),
                    'fixed health LOAD bounds differ')
            segments.append(dict(offset=at,address=address,file_bytes=filesz,memory_bytes=memsz,flags=flags,alignment=align))
    offset=struct.unpack_from('<Q',raw,40)[0];count=struct.unpack_from('<H',raw,60)[0]
    sections=[struct.unpack_from('<IIQQQQIIQQ',raw,offset+i*64) for i in range(count)]
    for section in sections:
        require(section[1] not in {4,9} or section[5]==0,'health actor retains a relocation')
        if section[1]!=2:continue
        names=sections[section[6]];strings=raw[names[4]:names[4]+names[5]]
        for at in range(section[4],section[4]+section[5],24):
            name,info,other,index,value,size=struct.unpack_from('<IBBHQQ',raw,at)
            if index:
                label=strings[name:strings.index(0,name)].decode()
                if label.startswith('ssh_direct_'):symbols[label]=value
    origin=min(s['address'] for s in segments)&-4096
    memory=(max(s['address']+s['memory_bytes'] for s in segments)+4095)&-4096
    return dict(origin=origin,memory_bytes=memory-origin,segments=segments,exports=symbols)


def constants(root):
    profile=json.loads((root/'native/public_health_component.json').read_bytes())
    require(profile['executable']==ACTOR,'fixed health component identity differs')
    return io_constants(root)+''.join('.equ %s,%d\n'%(key,value) for key,value in profile['assembly_constants'].items())


def build_images(root,build,folder):
    images,io=build_io_images(root,build,folder)
    io_manifest=build.compile('public-health-probe-io',root/'native/host_health_probe_io.hepta',
                              standalone=None,buffer_profile='history.v1')
    output=folder/'public-health-actor'
    command=[sys.executable,'-I','-S','-B',str(root/'authoring/host_health/author_actor_v2.py'),
             '--runtime',str(root),'--hepta',str(build.hepta),'--output',str(output),
             '--io-manifest',str(io_manifest),'--io-manifest-sha256',pin(io_manifest)['sha256'],
             '--bootstrap',str(build.root/'bootstrap')]
    before=time.monotonic()
    with (folder/'health-actor-build.stdout').open('xb') as out,(folder/'health-actor-build.stderr').open('xb') as err:
        process=subprocess.run(command,cwd=root,stdout=out,stderr=err,check=False)
    receipt=dict(command=command,returncode=process.returncode,seconds=time.monotonic()-before,
                 stdout=pin(folder/'health-actor-build.stdout'),stderr=pin(folder/'health-actor-build.stderr'))
    (folder/'health-actor-build.process.json').write_bytes(encoded(receipt))
    require(process.returncode==0 and receipt['stderr']['bytes']==0,'actual fixed health actor build failed')
    report=json.loads((output/'BUILD.json').read_bytes());actor=output/'health-probe-actor.so'
    component=json.loads((root/'native/public_health_component.json').read_bytes())
    require(pin(actor)==report['library_pin']==component['executable']==ACTOR,'complete health actor bytes differ')
    layout=health_layout(actor.read_bytes())
    require(all(layout[k]==component[k] for k in layout),'complete health actor layout differs')
    require((output/'host_health_probe_child.hepta').read_bytes()==(root/'native/host_health_probe_child.hepta').read_bytes(),
            'original health child author reproduction differs')
    for name in ['child','admission','core','io','future']:
        require(pin(output/(name+'.bin'))==component['images'][name],'fixed health HIA member differs: '+name)
    report.update(process=receipt,runtime_hia_images=5,complete_qualified_actor_reproduced=True)
    images['health_ssh']=actor
    result={**io,'schema':'hepta.runtime.public-health.packed-dependencies.v1','health':report,
            'runtime_hia_image_instances':io['runtime_hia_image_instances']+5,
            'public_routes_qualified':False}
    (folder/'PUBLIC_HEALTH_BUILD.json').write_bytes(encoded(result))
    return images,result
