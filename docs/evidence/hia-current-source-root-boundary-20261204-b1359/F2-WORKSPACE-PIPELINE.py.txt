"""The current workspace JSON image must reach native semantic compilation."""
import copy
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from tools.generate_hia_core_workspace_pipeline import MAGIC,BUNDLE_LIMIT,template,document
from hepta.hia_agent_assembly import assemble_program,render_assembly
from tests.test_hia_core_module_graph_native import project
from tests.test_hia_program import b,c,f,i,ret

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'examples/hia_bootstrap/core_workspace_pipeline_packer.hepta'


def executable_project(increment, version=8):
    document = project(increment)
    for module in document['modules']:
        module['core']['schema'] = f'hepta.hia.program.v{version}'
    app = document['modules'][0]
    app['core']['functions'].append(f('start', [], ['u32'], [], [
        b('entry', [], [c('a', 'u32', 41), i('call', ['a'], [('v', 'u32')], function='work')], ret('v'))
    ]))
    app['exports'] = ['start']
    return document



def sha256_project(*, word_memory=False):
    """Split the complete shipping hash into an app, engine and helper module.

    The scalar app owns all buffers and hashes caller-selected repeated bytes.
    Its four digest-word requests expose every output bit without adding a
    borrowed-buffer public ABI. The v9 maintenance edit replaces only the
    hash's bytewise workspace helpers with the existing checked-word authoring.
    """
    from tools.hia_selfhost_bulk import Body
    core=assemble_program((ROOT/'examples/hia_bootstrap/sha256.hepta').read_bytes()).as_dict()
    if word_memory:
        from tools.generate_hia_cli_discovery_json import document as word_document
        from tools.generate_hia_sha256 import source_program
        core=word_document(source_program(word_memory=True),module='sha256',word_memory=True)
    body=Body(3);owners=[];loans=[]
    for size in ['v1',body.const('usize',32),body.const('usize',1088)]:
        owner=body.value('buffer','buffer.new',[size]);loan=body.value('mutbuf','borrow.mut',[owner])
        owners.append(owner);loans.append(loan)
    body.effect('buffer.fill',[loans[0],'v0'])
    body.effect('loan.end',[loans[0]]);loans[0]=body.value('readbuf','borrow.read',[owners[0]])
    body.value('u32','call',loans,{'function':'sha256'})
    base=body.value('usize','int.mul.wrap',['v2',body.const('usize',8)])
    answer=body.const('u64',0)
    for index in range(8):
        at=body.value('usize','int.add.wrap',[base,body.const('usize',index)])
        byte=body.value('u8','buffer.load',[loans[1],at])
        word=body.value('u64','int.cast',[byte],{'mode':'wrap'})
        shifted=body.value('u64','int.shl.checked',[word,body.const('u64',8*index)])
        answer=body.value('u64','bit.or',[answer,shifted])
    for loan in loans:body.effect('loan.end',[loan])
    for owner in owners:body.effect('owner.drop',[owner])
    wrapper=('hia-asm.v1 '+core['schema']+' app\n'
        'fn digest(v0:u8,v1:usize,v2:usize) -> (u64) effects(alloc,read,write,trap) entry(b0)\n'
        'block b0(v0:u8,v1:usize,v2:usize)\n'+body.text()+'  ret('+answer+')\nend\n')
    # Author/check the complete original body before introducing import names.
    checked=assemble_program(wrapper+render_assembly(core).split('\n',1)[1].replace('fn f0(','fn sha256(',1))
    functions=core['functions']
    def module(name,body,exports,imports):
        return {'core':{'schema':core['schema'],'module':name,'functions':body},'exports':exports,'imports':imports}
    return {'schema':'hepta.hia.core-workspace.v1','entry':'app','modules':[
        module('app',[checked.as_dict()['functions'][0]],['digest'],
               [{'alias':'sha256','module':'sha_core','symbol':'f0'}]),
        module('sha_core',[functions[0]],['f0'],
               [{'alias':fn['name'],'module':'sha_helpers','symbol':fn['name']} for fn in functions[1:]]),
        module('sha_helpers',functions[1:],[fn['name'] for fn in functions[1:]],[])]},checked


# Each invocation is a fresh isolated Python process. The remaining host code
# owns files, sealed loading and request framing; it implements no SHA payload,
# Core decoding, semantic checking, module materialization or code generation.
SHA_REPLAY_CHILD=r'''
import ctypes,fcntl,hashlib,json,os,pathlib,sys
def imports(event,args):
    if event=='import' and args[0].split('.')[0] in ('hepta','tools'):
        raise AssertionError('installed replay imported a checkout implementation')
sys.addaudithook(imports)
root=pathlib.Path(sys.argv[1]);selection=json.loads((root/'active.json').read_bytes())
raw=(root/selection['library']).read_bytes()
if hashlib.sha256(raw).hexdigest()!=selection['sha256']:
    raise ValueError('installed library identity differs')
descriptor=os.memfd_create('hia-workspace-installed',os.MFD_ALLOW_SEALING)
try:
    remaining=memoryview(raw)
    while remaining:remaining=remaining[os.write(descriptor,remaining):]
    fcntl.fcntl(descriptor,1033,15)
    if fcntl.fcntl(descriptor,1034)&15!=15:raise ValueError('incomplete installed library seals')
    library=ctypes.CDLL('/proc/self/fd/'+str(descriptor));entry=library.digest
    entry.argtypes=[ctypes.c_uint8,ctypes.c_size_t,ctypes.c_size_t];entry.restype=ctypes.c_uint64
    requests=json.loads((root/'requests.json').read_bytes());results=[]
    for request in requests:
        actual=b''.join(entry(request['byte'],request['size'],index).to_bytes(8,'little') for index in range(4))
        results.append({'id':request['id'],'sha256':actual.hex()})
    print(json.dumps({'version':selection['version'],'library_sha256':selection['sha256'],
                     'sealed_loaded_image':True,'results':results},sort_keys=True))
finally:os.close(descriptor)
'''


def frame(workspace,admission,frontend,compiler,profile=1):
    return struct.pack('<6Q',MAGIC,len(workspace),len(admission),len(frontend),len(compiler),profile)+workspace+admission+frontend+compiler


def expected_image(workspace,admission,frontend,compiler):
    prefix,holes=template();data=bytearray(prefix+workspace+admission+frontend+compiler)
    struct.pack_into('<QQ',data,96,len(data),len(data))
    for name,start in [('workspace',len(prefix)),('admission',len(prefix)+len(workspace)),
                       ('frontend',len(prefix)+len(workspace)+len(admission)),
                       ('compiler',len(prefix)+len(workspace)+len(admission)+len(frontend))]:
        struct.pack_into('<i',data,holes[name],start-holes[name]-4)
    return bytes(data)


def vm_pack(wire,capacity):
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    checked=assemble_program(SOURCE.read_bytes());machine=_Machine(checked,2000000,16<<20,None,256)
    owners=[_Owner(-1,bytearray(wire)),_Owner(-2,bytearray(b'\xa5'*capacity)),_Owner(-3,bytearray())]
    entry=next(fn for fn in checked.as_dict()['functions'] if fn['name']=='f0')
    status=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
    return status,bytes(owners[1].data[:status]) if status<=capacity else bytes(owners[1].data)


class CoreWorkspacePipelineSourceTests(unittest.TestCase):
    def test_real_SHA_modules_have_an_independent_VM_before_native_compilation(self):
        from hepta.hia_program import execute_program
        for word_memory in (False,True):
            workspace,checked=sha256_project(word_memory=word_memory)
            self.assertEqual([len(module['core']['functions']) for module in workspace['modules']],[1,1,4])
            result=execute_program(checked,'digest',[97,3,0],max_steps=3000000)
            self.assertEqual(result['result'],int.from_bytes(sha256(b'aaa').digest()[:8],'little'))
            self.assertEqual(result['resources']['live_owners'],0)
            self.assertEqual(result['resources']['live_local_loans'],0)

    def test_actual_kernel_code_seals_without_named_fcntl_constants(self):
        import fcntl
        from tools.compile_hia_core_workspace import _seal_code_descriptor
        absent={'F_ADD_SEALS','F_GET_SEALS','F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK','F_SEAL_SEAL'}
        descriptor=os.memfd_create('hia-workspace-seal-control',os.MFD_ALLOW_SEALING)
        try:
            os.write(descriptor,b'actual kernel seal control')
            remaining={name:value for name,value in vars(fcntl).items() if name not in absent}
            with patch.dict(fcntl.__dict__,remaining,clear=True):
                _seal_code_descriptor(descriptor)
            self.assertEqual(fcntl.fcntl(descriptor,1034)&15,15)
            with self.assertRaises(PermissionError):os.write(descriptor,b'forbidden')
        finally:os.close(descriptor)

    def test_incomplete_or_untyped_kernel_seal_readback_refuses(self):
        import fcntl
        from tools.compile_hia_core_workspace import _seal_code_descriptor
        actual=fcntl.fcntl
        for observed in (0,7,True,15.0):
            with self.subTest(observed=observed):
                descriptor=os.memfd_create('hia-workspace-seal-refusal',os.MFD_ALLOW_SEALING)
                try:
                    os.write(descriptor,b'actual kernel seal control')
                    def readback(fd,command,*arguments):
                        return observed if command==1034 else actual(fd,command,*arguments)
                    with patch.object(fcntl,'fcntl',side_effect=readback):
                        with self.assertRaisesRegex(OSError,'complete kernel seals'):
                            _seal_code_descriptor(descriptor)
                finally:os.close(descriptor)

    def test_incomplete_builder_refuses_before_output_creation_and_no_mixed_selection(self):
        from tools.build_hia_core_workspace_pipeline import build
        from tools.compile_hia_core_workspace import compile_workspace
        with tempfile.TemporaryDirectory(prefix='hia-pipeline-cold-refusal-') as folder:
            root=Path(folder);compiler=root/'compiler';cold=root/'cold.json';output=root/'output'
            compiler.write_bytes(b'untrusted');cold.write_text('{}')
            with self.assertRaisesRegex(ValueError,'completed matching-source cold'):
                build(output,compiler,cold)
            self.assertFalse(output.exists())
            with self.assertRaisesRegex(ValueError,'no mixed image or fallback'):
                compile_workspace(b'{}',root/'graph',None,None,output,pipeline_manifest=root/'manifest')
            self.assertFalse(output.exists())

    def test_independent_VM_complete_packer_bytes_before_new_native_seed(self):
        self.assertEqual(SOURCE.read_text(),render_assembly(document()))
        from tools.qualify_hia_selfhost_cli import inspect_executable
        parts=(b'\xc3',b'\x31\xc0\xc3',b'\x90\xc3',b'\x90\x90\x31\xc0\xc3')
        wire=frame(*parts);wanted=expected_image(*parts)
        self.assertEqual(vm_pack(wire,len(wanted)+8),(len(wanted),wanted));inspect_executable(wanted)
        for bad,capacity,status in [(wire,len(wanted)-1,0xfffffffe),(wire+b'x',4096,0xffffffff),
            (frame(*parts,profile=0),4096,0xffffffff),(frame(*parts,profile=2),4096,0xffffffff),
            (frame(b'',*parts[1:]),4096,0xffffffff),(frame(parts[0],b'',*parts[2:]),4096,0xffffffff),
            (struct.pack('<Q',int.from_bytes(b'HIAWCP01','little'))+wire[8:],4096,0xffffffff),
            (b'',4096,0xffffffff)]:
            self.assertEqual(vm_pack(bad,capacity),(status,b'\xa5'*capacity))



class CoreWorkspacePipelineCustodyTests(unittest.TestCase):
    """Real Git/filesystem boundaries; substituted cold/compile/pack are not qualification."""

    def setUp(self):
        from tools import build_hia_core_workspace_pipeline as builder
        from tools.hia_cold_compiler import NATIVE_CUSTODY_INPUTS
        from tools.hia_native_worker_source_authority import SOURCE_SUFFIXES
        self.builder=builder
        temporary=tempfile.TemporaryDirectory(prefix='hia-workspace-campaign-control-')
        self.addCleanup(temporary.cleanup);self.base=Path(temporary.name).resolve()
        self.authoring=self.base/'authoring';self.authoring.mkdir()
        self.captured={name:(ROOT/name).read_bytes() for name in set(builder.INPUTS)|set(NATIVE_CUSTODY_INPUTS)}
        for name,raw in self.captured.items():
            path=self.authoring/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        self.git('init','-q');self.git('add','--all');self.commit()
        self.head=self.git('rev-parse','HEAD').strip()
        self.sources={name:sha256(raw).hexdigest() for name,raw in self.captured.items()
                      if Path(name).suffix in SOURCE_SUFFIXES}
        self.compiler_bytes=b'nonexecuting workspace custody compiler fixture'
        self.compiler=self.base/'B3.flat';rows=[]
        for number in range(1,4):
            path=self.base/('B'+str(number)+'.flat');path.write_bytes(self.compiler_bytes)
            rows.append({'name':'B'+str(number),'produced_image':str(path),
                'produced_bytes':len(self.compiler_bytes),'produced_sha256':sha256(self.compiler_bytes).hexdigest()})
        self.cold=self.base/'cold.json'
        self.index={'schema':'hepta.hia.native-cold-generation-index.v1',
            'source_head':self.head,'generations':rows,'location_index_only':True,'hosted_qualification_claimed':False}
        self.counter=0;self.mutation=None;self.write_cold()

    def git(self,*args):
        return subprocess.check_output(['git',*args],cwd=self.authoring,text=True,stderr=subprocess.PIPE)

    def commit(self):
        self.git('-c','user.name=Workspace custody control','-c','user.email=control@example.invalid',
                 'commit','--allow-empty','-qm','Nonexecuting cold/compile custody control')

    def write_cold(self):
        from tools.hia_native_cold_admission import SCHEMA
        self.cold.write_text(json.dumps({'schema':SCHEMA,'source_manifest':self.sources,
            'generation_sha256':[sha256(self.compiler_bytes).hexdigest()]*3}))
        raw=self.cold.read_bytes()
        self.index['native_report']={'path':str(self.cold),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
        self.cold.with_suffix('.generations.json').write_text(json.dumps(self.index))

    def build_control(self,*,legacy=False,compiler=None):
        from contextlib import ExitStack,nullcontext
        self.counter+=1;self.output=self.base/('output-'+str(self.counter));self.compiles=0;self.packed=False
        selected=self.sources;cold=self.cold
        if legacy:
            selected={name:sha256(raw).hexdigest() for name,raw in self.captured.items()}
            cold=self.base/'legacy-control.json'
            cold.write_text(json.dumps({'schema':'hepta.hia.selfhost-cold-replay.v1',
                'source_manifest':selected,'scope':'isolated nonexecuting custody control'}))
        def component(directory,chosen,cold_path,*,candidate):
            self.compiles+=1
            self.assertEqual(chosen.name,'captured-compiler.image.bin')
            self.assertEqual(chosen.read_bytes(),self.compiler_bytes)
            self.assertEqual(chosen.stat().st_mode&0o222,0)
            directory.mkdir();image=directory/'component.bin'
            image.write_bytes(('nonexecuting component fixture '+candidate).encode())
            manifest=directory/'manifest.json'
            manifest.write_text(json.dumps({'image_path':image.name,'image_sha256':sha256(image.read_bytes()).hexdigest()}))
            return manifest
        def compile_setup(directory,label,chosen,source):
            self.compiles+=1
            self.assertEqual(chosen.read_bytes(),self.compiler_bytes)
            path=directory/'packer-control.bin';path.write_bytes(b'nonexecuting packer fixture')
            if self.mutation is not None:
                mutation,self.mutation=self.mutation,None;mutation()
            return path,{'scope':'SUBSTITUTED_BUILD_SETUP_NOT_COLD_OR_NATIVE_QUALIFICATION'}
        owner=self
        class NonexecutingPacker:
            def __init__(self,*unused):pass
            def _entry(self,source,size,output,capacity,*unused):
                wire=ctypes.string_at(source,size);words=struct.unpack_from('<6Q',wire)
                owner.assertEqual((words[0],words[5]),(MAGIC,1))
                at=48;parts=[]
                for length in words[1:5]:parts.append(wire[at:at+length]);at+=length
                owner.assertEqual(at,len(wire))
                packed=expected_image(*parts);owner.assertLessEqual(len(packed),capacity)
                ctypes.memmove(output,packed,len(packed));owner.packed=True
                return len(packed)
        with ExitStack() as stack:
            stack.enter_context(patch.object(self.builder,'ROOT',self.authoring))
            stack.enter_context(patch.object(self.builder,'admit_cold_build',return_value=selected))
            stack.enter_context(patch('tools.build_hia_json_preflight.admit_cold_build',return_value=selected))
            stack.enter_context(patch.object(self.builder,'current_sources',return_value=selected))
            stack.enter_context(patch.object(self.builder,'build_candidate',side_effect=component))
            stack.enter_context(patch.object(self.builder,'compile_stage',side_effect=compile_setup))
            stack.enter_context(patch.object(self.builder,'release_compiler_calls',side_effect=lambda raw:nullcontext()))
            stack.enter_context(patch.object(self.builder,'NativeHiaJsonImage',NonexecutingPacker))
            path=self.builder.build(self.output,compiler or self.compiler,cold)
        return path,json.loads((self.output/'build.json').read_bytes())

    def assert_unpublished(self):
        for name in ('hia-workspace-compile','build.json'):
            self.assertFalse((self.output/name).exists(),name)

    def test_control_binds_native_campaign_and_separates_host_authoring(self):
        from tools.hia_cold_compiler import NATIVE_CUSTODY_INPUTS
        path,report=self.build_control()
        self.assertEqual(self.compiles,4);self.assertTrue(self.packed)
        self.assertEqual(report['cold_source_head'],self.head)
        self.assertEqual(report['component_input_custody']['source_head'],self.head)
        self.assertEqual(report['cold_generation_index_sha256'],
                         sha256(self.cold.with_suffix('.generations.json').read_bytes()).hexdigest())
        self.assertEqual(set(report['development_inputs']),set(NATIVE_CUSTODY_INPUTS))
        self.assertFalse(report['component_input_custody']['host_authoring_is_native_qualified'])
        self.assertFalse(report['whole_native_delivery_qualified'])
        self.assertEqual(path.read_bytes()[:4],b'\x7fELF')

    def test_missing_original_index_or_generation_refuses_before_compilation(self):
        for name in ('cold.generations.json','B1.flat','B2.flat'):
            path=self.base/name;raw=path.read_bytes();path.unlink()
            try:
                with self.subTest(missing=name),self.assertRaises(ValueError):self.build_control()
                self.assertEqual(self.compiles,0);self.assertFalse(self.output.exists())
            finally:path.write_bytes(raw)

    def test_foreign_campaign_and_other_compiler_refuse_before_compilation(self):
        self.index['source_head']='0'*40;self.write_cold()
        with self.assertRaisesRegex(ValueError,'commit differs'):self.build_control()
        self.assertEqual(self.compiles,0);self.assertFalse(self.output.exists())
        self.index['source_head']=self.head;self.write_cold()
        other=self.base/'other.flat';other.write_bytes(b'foreign nonexecuting compiler')
        with self.assertRaisesRegex(ValueError,'compiler or report differs'):self.build_control(compiler=other)
        self.assertEqual(self.compiles,0);self.assertFalse(self.output.exists())

    def test_compile_time_generation_and_index_changes_cannot_publish(self):
        for name in ('B1.flat','B2.flat','B3.flat','cold.generations.json','cold.json'):
            path=self.base/name;raw=path.read_bytes()
            self.mutation=lambda path=path,raw=raw:path.write_bytes(raw+b' changed')
            try:
                with self.subTest(changed=name),self.assertRaisesRegex(ValueError,'inputs changed|custody changed'):
                    self.build_control()
                self.assertTrue(self.packed);self.assert_unpublished()
            finally:path.write_bytes(raw)

    def test_authoring_commit_drift_during_compile_cannot_publish(self):
        self.mutation=self.commit
        with self.assertRaisesRegex(ValueError,'custody changed'):self.build_control()
        self.assertTrue(self.packed);self.assert_unpublished()

    def test_legacy_retains_original_input_domain_without_native_index(self):
        self.cold.with_suffix('.generations.json').unlink()
        path,report=self.build_control(legacy=True)
        self.assertEqual(self.compiles,4);self.assertTrue(self.packed)
        self.assertNotIn('cold_source_head',report);self.assertNotIn('development_inputs',report)
        self.assertIsNone(report['component_input_custody'])
        self.assertEqual(path.read_bytes()[:4],b'\x7fELF')


class CoreWorkspacePipelineNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CoreWorkspacePipelineSourceTests().test_independent_VM_complete_packer_bytes_before_new_native_seed()
        CoreWorkspacePipelineSourceTests().test_real_SHA_modules_have_an_independent_VM_before_native_compilation()
        from tests.test_hia_selfhost_shared_linker import SelfhostSharedLinkerSourceTests
        SelfhostSharedLinkerSourceTests.setUpClass()
        source_control=SelfhostSharedLinkerSourceTests()
        for name in unittest.defaultTestLoader.getTestCaseNames(SelfhostSharedLinkerSourceTests):
            getattr(source_control,name)()
        from tests.test_hia_core_workspace_json_native import CoreWorkspaceJsonSourceTests
        CoreWorkspaceJsonSourceTests().test_complete_independent_vm_before_any_native_image()
        from tests.test_hia_core_admission_native import VALID,borrowed_owner,interpreted,wire
        assert interpreted(wire(VALID))==0 and interpreted(wire(borrowed_owner()))==0xfffffff8
        from tools.qualify_hia_selfhost import build_seed,compile_stage
        from hepta.hia_json_preflight_native import NativeHiaJsonImage
        root=os.environ.get('HEPTA_HIA_WORKSPACE_PIPELINE_EVIDENCE')
        cls.temporary=None
        if root:cls.folder=Path(root);cls.folder.mkdir(mode=0o700)
        else:cls.temporary=tempfile.TemporaryDirectory(prefix='hia-workspace-pipeline-');cls.folder=Path(cls.temporary.name)
        selected=os.environ.get('HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT')
        cls.cold_inputs=None
        if selected:
            from tools.hia_cold_compiler import read_cold_build_inputs
            cls.cold_inputs=read_cold_build_inputs(Path(selected))
            compiler=cls.cold_inputs.compiler
        else:
            seed,_=build_seed(cls.folder);source=(ROOT/'examples/hia_bootstrap/selfhost.hepta').read_bytes()
            first,_=compile_stage(cls.folder,'B1',seed,source,image_format='seed-shared')
            compiler,_=compile_stage(cls.folder,'B2',first,source);assert first.read_bytes()==compiler.read_bytes()
        def load(path):
            raw=path.read_bytes();return NativeHiaJsonImage(raw,sha256(raw).hexdigest())
        cls.compiler=load(compiler);images={}
        for name,path in [('workspace','core_workspace_json'),('admission','core_admission'),('frontend','core_json_frontend'),
                          ('packer','core_workspace_pipeline_packer'),('linker','elf_static_linker'),
                          ('shared-linker','elf_shared_linker'),('shared-packer','direct_shared_linker_filter_packer')]:
            image,_=compile_stage(cls.folder,name,compiler,(ROOT/'examples/hia_bootstrap'/ (path+'.hepta')).read_bytes())
            images[name]=image.read_bytes()
        cls.packer=NativeHiaJsonImage(images['packer'],sha256(images['packer']).hexdigest())
        cls.linker=NativeHiaJsonImage(images['linker'],sha256(images['linker']).hexdigest())
        from hepta.hia_core_workspace_json_native import NativeCoreWorkspaceJson
        cls.workspace=NativeCoreWorkspaceJson(images['workspace'],sha256(images['workspace']).hexdigest())
        parts=(images['workspace'],images['admission'],images['frontend'],compiler.read_bytes());wanted=expected_image(*parts)
        cls.parts=parts
        size,packed=cls.call(cls.packer,frame(*parts),BUNDLE_LIMIT,0)
        assert size==len(wanted) and packed==wanted
        cls.executable=cls.folder/'hia-workspace-compile';cls.executable.write_bytes(packed);cls.executable.chmod(0o700)
        from tools.generate_hia_native_filter import DIRECT_LINK_FILTER_MAGIC
        shared_packer=NativeHiaJsonImage(images['shared-packer'],sha256(images['shared-packer']).hexdigest())
        shared_frame=struct.pack('<2Q',DIRECT_LINK_FILTER_MAGIC,len(images['shared-linker']))+images['shared-linker']
        size,shared_executable=cls.call(shared_packer,shared_frame,1<<20,0)
        assert 64<size<=1<<20 and shared_executable[:4]==b'\x7fELF'
        cls.shared_executable=cls.folder/'hia-workspace-link-shared'
        cls.shared_executable.write_bytes(shared_executable);cls.shared_executable.chmod(0o700)
        cls.source_pins={name:sha256((ROOT/'examples/hia_bootstrap'/ (path+'.hepta')).read_bytes()).hexdigest()
            for name,path in [('workspace','core_workspace_json'),('admission','core_admission'),('frontend','core_json_frontend'),
                              ('packer','core_workspace_pipeline_packer'),('compiler','selfhost'),
                              ('linker','elf_static_linker'),('shared-linker','elf_shared_linker'),
                              ('shared-packer','direct_shared_linker_filter_packer')]}
        (cls.folder/'development-build.json').write_text(json.dumps({'status':'DEVELOPMENT_NOT_COLD_QUALIFICATION',
            'source_sha256':cls.source_pins,'image_sha256':{n:sha256(v).hexdigest() for n,v in images.items()},
            'compiler_image_sha256':cls.compiler.image_sha256,'executable_sha256':sha256(packed).hexdigest(),
            'bundle_limit':BUNDLE_LIMIT,'compiler_caps_unchanged':True,'whole_native_delivery_qualified':False},indent=2)+'\n')
        if cls.cold_inputs is not None:cls.cold_inputs.unchanged()
        cls.qualified_manifest=None

    def qualified_public_bridge(self):
        from tools.build_hia_core_workspace_pipeline import build
        cls=type(self)
        if cls.qualified_manifest is None:
            selected=os.environ.get('HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT')
            if not selected:self.skipTest('native public workspace custody requires matching cold report')
            cold=Path(selected);from tools.hia_cold_compiler import compiler_from_cold_report
            compiler=compiler_from_cold_report(cold)
            executable=build(cls.folder/'qualified-public-bridge',compiler,cold)
            cls.qualified_manifest=executable.parent/'build.json'
        return cls.qualified_manifest

    def test_public_pipeline_seals_actual_native_code_without_named_constants(self):
        import fcntl
        from tools.compile_hia_core_workspace import compile_pipeline
        manifest=self.qualified_public_bridge();wire=json.dumps(project()).encode()
        expected=self.run_cli(wire);self.assertEqual((expected.returncode,expected.stderr),(0,b''))
        absent={'F_ADD_SEALS','F_GET_SEALS','F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK','F_SEAL_SEAL'}
        remaining={name:value for name,value in vars(fcntl).items() if name not in absent}
        with patch.dict(fcntl.__dict__,remaining,clear=True):
            image=compile_pipeline(wire,manifest,self.folder/'sealed-public-output')
        self.assertEqual(image.read_bytes(),expected.stdout)
        receipt=json.loads((image.parent/'workspace.receipt.json').read_bytes())
        self.assertIs(receipt['sealed_code_descriptor'],True)

    def test_public_pipeline_refuses_incomplete_seals_before_exec_and_closes_fd(self):
        import fcntl
        from tools.compile_hia_core_workspace import compile_pipeline
        manifest=self.qualified_public_bridge();opened=[];actual_create=os.memfd_create;actual_fcntl=fcntl.fcntl
        def create(*arguments,**keywords):
            descriptor=actual_create(*arguments,**keywords);opened.append(descriptor);return descriptor
        def incomplete(fd,command,*arguments):
            return 7 if command==1034 else actual_fcntl(fd,command,*arguments)
        output=self.folder/'refused-public-output'
        with patch.object(os,'memfd_create',side_effect=create),patch.object(fcntl,'fcntl',side_effect=incomplete), \
             patch('subprocess.run',side_effect=AssertionError('execution before complete kernel seals')) as execute:
            with self.assertRaisesRegex(OSError,'complete kernel seals'):
                compile_pipeline(json.dumps(project()).encode(),manifest,output)
            execute.assert_not_called()
        self.assertEqual(len(opened),1)
        for descriptor in opened:
            with self.assertRaises(OSError):os.fstat(descriptor)
        self.assertFalse(output.exists())

    @classmethod
    def tearDownClass(cls):
        if cls.temporary:cls.temporary.cleanup()

    @staticmethod
    def call(image,wire,capacity,scratch):
        source=ctypes.create_string_buffer(wire,max(1,len(wire)))
        output=ctypes.create_string_buffer(b'\xa5'*(capacity+64),capacity+64)
        state=ctypes.create_string_buffer(scratch+64);ctypes.memset(ctypes.addressof(state)+scratch,0x5a,64)
        status=image._entry(source,len(wire),output,capacity,state,scratch)
        assert output.raw[capacity:]==b'\xa5'*64 and state.raw[scratch:]==b'\x5a'*64
        return status,ctypes.string_at(output,status) if status<=capacity else output.raw[:capacity]

    @staticmethod
    def native_limits():
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_CPU,(10,10))
        resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))

    def run_cli(self,wire,*args,**kwargs):
        kwargs.setdefault('preexec_fn',self.native_limits)
        return subprocess.run([str(self.executable),*args],input=wire,capture_output=True,env={'PATH':''},timeout=20,**kwargs)

    def test_complete_Core_gate_is_mandatory_before_frontend_compiler_and_has_no_fallback(self):
        # The real four-image pipeline accepts this workspace. A selected Core
        # image refusal must stop it, even though the unchanged compiler would
        # admit it. This observes the actual native call, not manifest prose.
        wire=json.dumps(project()).encode()
        self.assertEqual(self.run_cli(wire).returncode,0)
        for status,expected in ((0xfffffff8,2),(0xfffffffe,3),(0xfffffffd,2)):
            admission=b'\xb8'+struct.pack('<I',status)+b'\xc3'
            parts=(self.parts[0],admission,*self.parts[2:])
            size,raw=self.call(self.packer,frame(*parts),BUNDLE_LIMIT,0)
            self.assertEqual((size,raw),(len(expected_image(*parts)),expected_image(*parts)))
            target=self.folder/('mandatory-core-gate-'+str(status));target.write_bytes(raw);target.chmod(0o700)
            result=subprocess.run([str(target)],input=wire,capture_output=True,env={'PATH':''},timeout=20,preexec_fn=self.native_limits)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(expected,b'',b''))

    def test_copied_native_pipeline_and_actual_original_modified_projects(self):
        from hepta.hia_core_workspace_json_native import link_workspace
        from hepta.hia_program import execute_program
        from tools.generate_hia_elf_linker import MAGIC as LINK_MAGIC,WORKSPACE_BYTES as LINK_SCRATCH
        cases=[]
        for version, inc in ((6, 1), (7, 7), (8, 1), (8, 7)):
            wire=json.dumps(executable_project(inc, version)).encode()
            checked,_=link_workspace(wire,native=self.workspace);assembly=render_assembly(checked).encode()
            self.assertEqual(checked.as_dict()['schema'], f'hepta.hia.program.v{version}')
            oracle=execute_program(checked,'start',[])['result'];status,obj=self.call(self.compiler,assembly,1<<20,1<<20)
            self.assertTrue(0<status<=1<<20);self.assertEqual(oracle,41+inc);cases.append((version,inc,wire,obj,oracle))
        copied=self.folder/'copied';copied.mkdir();target=copied/'compile'
        shutil.copyfile(self.executable,target);target.chmod(0o700);tracer=shutil.which('strace');self.assertIsNotNone(tracer)
        rows=[]
        with patch('json.loads',side_effect=AssertionError('host payload decoder')), \
             patch('hepta.hia_core_workspace_json_native.link_workspace',side_effect=AssertionError('host Core verification bridge')), \
             patch('hepta.hia_core_module_graph_native.link_workspace',side_effect=AssertionError('host materializer')), \
             patch('hepta.hia_agent_assembly.render_assembly',side_effect=AssertionError('host renderer')), \
             patch('hepta.hia_program.verify_program',side_effect=AssertionError('host semantic checker')):
            for version,inc,wire,wanted,oracle in cases:
                name=f'project-v{version}-{inc}'
                trace=copied/(name+'.trace')
                result=subprocess.run([tracer,'-f','-e','trace=execve,openat,clone,fork,vfork','-o',str(trace),str(target)],
                    input=wire,capture_output=True,env={'PATH':''},cwd=copied,timeout=20,preexec_fn=self.native_limits)
                self.assertEqual((result.returncode,result.stdout,result.stderr),(0,wanted,b''))
                text=trace.read_text();self.assertEqual(text.count('execve('),1)
                for forbidden in ('openat(','clone(','fork(','vfork('):self.assertNotIn(forbidden,text)
                entry=b'start';link_frame=struct.pack('<4Q',LINK_MAGIC,1,len(entry),0)+entry+struct.pack('<Q',len(wanted))+wanted
                size,elf=self.call(self.linker,link_frame,65536,LINK_SCRATCH);self.assertTrue(0<size<65536)
                folder=copied/name;folder.mkdir()
                payloads={'workspace.json':wire,'program.o':wanted,'linker.input':link_frame,'program.elf':elf}
                for name,data in payloads.items():(folder/name).write_bytes(data)
                executable=folder/'program.elf';executable.chmod(0o700)
                actual=subprocess.run([str(executable)],capture_output=True,env={'PATH':''},cwd=folder,timeout=3)
                self.assertEqual((actual.returncode,actual.stdout,actual.stderr),(oracle,b'',b''))
                rows.append({'schema_version':version,'increment':inc,'actual_kernel_exit':actual.returncode,'independent_Core_VM_result':oracle,
                    'empty_PATH_one_exec_no_open_or_child':True,'sha256':{n:sha256(v).hexdigest() for n,v in payloads.items()}})
        (self.folder/'actual-projects.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_real_SHA_multimodule_install_restart_saved_requests_and_rollback_without_host_compilation(self):
        import hepta.hia_program_native
        folder=self.folder/'sha256-multimodule';folder.mkdir();installed=folder/'installed';installed.mkdir()
        target=folder/'compile';shutil.copyfile(self.executable,target);target.chmod(0o700)
        linker_target=folder/'link-shared';shutil.copyfile(self.shared_executable,linker_target);linker_target.chmod(0o700)
        tracer=shutil.which('strace');self.assertIsNotNone(tracer)
        requests=[{'id':'hash-'+str(index),'byte':value,'size':size} for index,(value,size) in enumerate(
            [(0,0),(97,3),(255,55),(37,56),(91,64),(8,119),(9,120),(63,127),(64,128),(65,129),(5,1024)])]
        request_bytes=json.dumps(requests,sort_keys=True).encode();(installed/'requests.json').write_bytes(request_bytes)
        expected=[{'id':row['id'],'sha256':sha256(bytes([row['byte']])*row['size']).hexdigest()} for row in requests]
        sources=[]
        for word_memory in (False,True):
            workspace,_=sha256_project(word_memory=word_memory)
            sources.append(json.dumps(workspace,separators=(',',':')).encode())
        builds=[]
        with patch('json.loads',side_effect=AssertionError('host payload decoder')), \
             patch('hepta.hia_core_workspace_json_native.link_workspace',side_effect=AssertionError('host Core verification bridge')), \
             patch('hepta.hia_core_module_graph_native.link_workspace',side_effect=AssertionError('host materializer')), \
             patch('hepta.hia_agent_assembly.render_assembly',side_effect=AssertionError('host renderer')), \
             patch('hepta.hia_program.verify_program',side_effect=AssertionError('host semantic checker')), \
             patch('hepta.hia_program_native.emit_program_machine',side_effect=AssertionError('host code generator')):
            for version,wire in zip((8,9),sources):
                trace=folder/('v'+str(version)+'.trace')
                result=subprocess.run([tracer,'-f','-e','trace=execve,openat,clone,fork,vfork','-o',str(trace),str(target)],
                    input=wire,capture_output=True,env={'PATH':''},cwd=folder,timeout=20,preexec_fn=self.native_limits)
                self.assertEqual((result.returncode,result.stderr),(0,b''));self.assertEqual(result.stdout[:4],b'\x7fELF')
                text=trace.read_text();self.assertEqual(text.count('execve('),1)
                for forbidden in ('openat(','clone(','fork(','vfork('):self.assertNotIn(forbidden,text)
                name='sha256-v'+str(version);obj=folder/(name+'.o');obj.write_bytes(result.stdout)
                (folder/(name+'.workspace.json')).write_bytes(wire)
                library=installed/(name+'.so')
                link_trace=folder/('v'+str(version)+'-link.trace')
                linked=subprocess.run([tracer,'-f','-e','trace=execve,openat,clone,fork,vfork','-o',str(link_trace),str(linker_target)],
                    input=result.stdout,capture_output=True,env={'PATH':''},cwd=folder,timeout=20,preexec_fn=self.native_limits)
                self.assertEqual((linked.returncode,linked.stderr),(0,b''));self.assertEqual(linked.stdout[:4],b'\x7fELF')
                self.assertEqual(struct.unpack_from('<H',linked.stdout,16),(3,))
                link_text=link_trace.read_text();self.assertEqual(link_text.count('execve('),1)
                for forbidden in ('openat(','clone(','fork(','vfork('):self.assertNotIn(forbidden,link_text)
                library.write_bytes(linked.stdout)
                builds.append({'version':version,'library':library.name,'sha256':sha256(library.read_bytes()).hexdigest(),
                    'workspace_sha256':sha256(wire).hexdigest(),'object_sha256':sha256(result.stdout).hexdigest()})
        self.assertNotEqual(builds[0]['sha256'],builds[1]['sha256'])
        self.assertNotEqual(builds[0]['object_sha256'],builds[1]['object_sha256'])
        replays=[]
        # Normal install, process restart, maintenance adoption, process restart,
        # then exact old-image rollback. All five processes read the same saved
        # request bytes and run all 256 digest bits through the loaded machine.
        for build in (builds[0],builds[0],builds[1],builds[1],builds[0]):
            (installed/'active.json').write_text(json.dumps(build,sort_keys=True))
            child=subprocess.run([sys.executable,'-I','-S','-c',SHA_REPLAY_CHILD,str(installed)],
                cwd=installed,env={'PATH':''},capture_output=True,timeout=20,preexec_fn=self.native_limits)
            self.assertEqual((child.returncode,child.stderr),(0,b''))
            replay=json.loads(child.stdout);self.assertEqual(replay['results'],expected)
            self.assertEqual(replay['library_sha256'],build['sha256']);self.assertIs(replay['sealed_loaded_image'],True)
            self.assertEqual((installed/'requests.json').read_bytes(),request_bytes);replays.append(replay)
        bad={**builds[0],'sha256':'0'*64};(installed/'active.json').write_text(json.dumps(bad))
        refused=subprocess.run([sys.executable,'-I','-S','-c',SHA_REPLAY_CHILD,str(installed)],
            cwd=installed,env={'PATH':''},capture_output=True,timeout=20,preexec_fn=self.native_limits)
        self.assertNotEqual(refused.returncode,0);self.assertEqual(refused.stdout,b'')
        self.assertIn(b'installed library identity differs',refused.stderr)
        (installed/'active.json').write_text(json.dumps(builds[0],sort_keys=True))
        (folder/'actual-replay.json').write_text(json.dumps({'builds':builds,'replays':replays,
            'saved_request_sha256':sha256(request_bytes).hexdigest(),'mismatched_image_refused':True,
            'native_pipeline_empty_PATH_one_exec_no_open_or_child':True,
            'host_payload_decoder_materializer_renderer_checker_codegen_disabled':True,
            'native_shared_linker_empty_PATH_one_exec_no_open_or_child':True,
            'external_linker_used':False,'host_loader_and_filesystem_request_custody_remain':True,
            'whole_native_delivery_qualified':False},indent=2,sort_keys=True)+'\n')

    def test_selfhost_shared_linker_all_metadata_refusals_publish_no_bytes(self):
        from tests.test_hia_selfhost_shared_linker import selfhost_refusals
        for name,wire in selfhost_refusals():
            with self.subTest(name=name):
                result=subprocess.run([str(self.shared_executable)],input=wire,capture_output=True,
                    env={'PATH':''},cwd=self.folder,timeout=20,preexec_fn=self.native_limits)
                self.assertEqual((result.returncode,result.stdout,result.stderr),(2,b'',b''))

    def test_semantic_policy_and_feature_refusals_keep_empty_stdout(self):
        cases=[b'',b'null',b'{}',b'\xff',b'{"entry":1,"entry":2}']
        for label in ('undefined','private','duplicate','empty-exports','old-version','mixed-version','nominal','invalid-private'):
            doc=project()
            if label=='undefined':doc['modules'][1]['core']['functions'][0]['blocks'][0]['ops'][1]['args'][0]='undefined_SSA'
            if label=='private':doc['modules'][1]['exports']=[]
            if label=='duplicate':doc['modules'].append(copy.deepcopy(doc['modules'][0]))
            if label=='empty-exports':doc['modules'][0]['exports']=[]
            if label=='old-version':
                for module in doc['modules']:module['core']['schema']='hepta.hia.program.v5'
            if label=='mixed-version':doc['modules'][1]['core']['schema']='hepta.hia.program.v7'
            if label=='nominal':doc['modules'][0]['core']['types']=[]
            if label=='invalid-private':doc['modules'][1]['core']['functions'].append(f('unused',[],['u32'],[],[b('entry',[],[],ret('undefined'))]))
            cases.append(json.dumps(doc).encode())
        loan=f('start',[],['u32'],['alloc','read','write','trap'],[b('entry',[],[
            c('n','usize',1),i('buffer.new',['n'],[('owner','buffer')]),i('borrow.mut',['owner'],[('view','mutbuf')]),
            i('owner.drop',['owner']),c('zero','u32',0)],ret('zero'))])
        cases.append(json.dumps({'schema':'hepta.hia.core-workspace.v1','entry':'a','modules':[
            {'core':{'schema':'hepta.hia.program.v8','module':'a','functions':[loan]},'exports':['start'],'imports':[]}]}).encode())
        for wire in cases:
            with self.subTest(wire=wire):
                r=self.run_cli(wire);self.assertEqual((r.returncode,r.stdout,r.stderr),(2,b'',b''))

    def test_actual_descriptor_memory_and_EINTR_controls(self):
        wire=json.dumps(project()).encode();wanted=self.run_cli(wire);self.assertEqual(wanted.returncode,0)
        tracer=shutil.which('strace');self.assertIsNotNone(tracer);trace=self.folder/'eintr.trace'
        result=subprocess.run([tracer,'-qq','-o',str(trace),'-e','inject=read:error=EINTR:when=1',
            '-e','inject=write:error=EINTR:when=1',str(self.executable)],input=wire,capture_output=True,env={'PATH':''},timeout=20)
        self.assertEqual((result.returncode,result.stdout,result.stderr),(0,wanted.stdout,b''));self.assertEqual(trace.read_bytes().count(b'(INJECTED)'),2)
        self.assertEqual(self.run_cli(wire,'unexpected').returncode,64)
        r=self.run_cli(b' '*(8<<20)+b'0');self.assertEqual((r.returncode,r.stdout),(3,b''))
        for descriptor in (0,1):
            r=self.run_cli(wire,preexec_fn=lambda fd=descriptor:os.close(fd));self.assertEqual((r.returncode,r.stdout),(4,b''))
        import resource
        def insufficient():resource.setrlimit(resource.RLIMIT_AS,(64<<20,64<<20))
        r=self.run_cli(wire,preexec_fn=insufficient);self.assertEqual((r.returncode,r.stdout),(4,b''))

    def test_actual_128_function_partial_output_and_129_semantic_refusal(self):
        doc=project()
        for n in range(126):doc['modules'][1]['core']['functions'].append(f('unused_'+str(n),[],['u32'],[],[b('entry',[],[c('v','u32',n)],ret('v'))]))
        wire=json.dumps(doc).encode();r=self.run_cli(wire);self.assertEqual(r.returncode,0);wanted=r.stdout;self.assertGreater(len(wanted),4096)
        over=copy.deepcopy(doc);over['modules'][1]['core']['functions'].append(f('one_past',[],['u32'],[],[b('entry',[],[c('v','u32',0)],ret('v'))]))
        r=self.run_cli(json.dumps(over).encode());self.assertEqual((r.returncode,r.stdout),(2,b''))
        import fcntl
        read_fd,write_fd=os.pipe()
        try:
            fcntl.fcntl(write_fd,fcntl.F_SETPIPE_SZ,4096)
            fcntl.fcntl(write_fd,fcntl.F_SETFL,fcntl.fcntl(write_fd,fcntl.F_GETFL)|os.O_NONBLOCK)
            result=subprocess.run([str(self.executable)],input=wire,stdout=write_fd,stderr=subprocess.PIPE,env={'PATH':''},timeout=20)
            os.close(write_fd);write_fd=-1;prefix=b''
            while chunk:=os.read(read_fd,65536):prefix+=chunk
            self.assertEqual((result.returncode,result.stderr),(4,b''));self.assertGreater(len(prefix),0)
            self.assertLess(len(prefix),len(wanted));self.assertEqual(prefix,wanted[:len(prefix)])
        finally:
            os.close(read_fd)
            if write_fd!=-1:os.close(write_fd)

    def test_native_packer_full_four_image_capacity_and_transactional_refusal(self):
        parts=(b'\x01'*(1<<20),b'\x02'*(1<<20),b'\x03'*(1<<20),b'\x04'*(1<<20));wanted=expected_image(*parts);wire=frame(*parts)
        self.assertEqual(self.call(self.packer,wire,BUNDLE_LIMIT,0),(len(wanted),wanted))
        for bad,capacity,status in [(wire,len(wanted)-1,0xfffffffe),(wire+b'x',BUNDLE_LIMIT,0xffffffff),
            (frame(*parts,profile=0),BUNDLE_LIMIT,0xffffffff),
            (frame(parts[0]+b'x',*parts[1:]),BUNDLE_LIMIT,0xffffffff),
            (frame(parts[0],parts[1]+b'x',*parts[2:]),BUNDLE_LIMIT,0xffffffff)]:
            self.assertEqual(self.call(self.packer,bad,capacity,0),(status,b'\xa5'*capacity))


if __name__=='__main__':unittest.main()
