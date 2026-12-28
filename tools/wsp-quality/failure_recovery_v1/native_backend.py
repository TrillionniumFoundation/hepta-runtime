"""Actual isolated Runtime tensor operations for recovery fault qualification."""
import hashlib,json,os,stat,struct
from pathlib import Path
from common import Writer,read_regular,need
from mcp_bounded import Mcp
RUNTIME_SHA='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
class NativeBackend:
    def __init__(self,binary,root,parent,candidate,template):
        self.root=Path(root);self.state=self.root/'controller-state';self.parent=parent;self.candidate=candidate
        self.server=self.fd=None;self.closed=False;self.attempts={};self.successes={};self.errors=[];self.close_receipt=None
        cfg=dict(template);cfg['controller_workspace_roots']=[str(self.root)];cfg['state_dir']=str(self.state);cfg['weight_workers']={}
        config=self.root/'runtime-config.json';config.write_text(json.dumps(cfg,sort_keys=True)+'\n');os.chmod(config,0o600)
        logs=self.root/'native_logs';logs.mkdir(mode=0o700);self.writer=Writer(logs)
        self.path=self.root/'NATIVE_PARENT.safetensors';self.path.write_bytes(parent);os.chmod(self.path,0o600)
        try:
            self.fd=os.open(binary,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            st=os.fstat(self.fd);need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==61627936,'retained binary file')
            h=hashlib.sha256()
            while True:
                b=os.read(self.fd,65536)
                if not b:break
                h.update(b)
            need(h.hexdigest()==RUNTIME_SHA,'retained Runtime SHA');os.lseek(self.fd,0,os.SEEK_SET)
            self.server=Mcp(self.fd,self.root,config,self.writer)
            self.server.request('initialize',{'protocolVersion':'2026-07-28','capabilities':{},'clientInfo':{'name':'wsp29b-recovery-qualification','version':'1'}})
            self.server.send({'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
            tools=self.server.request('tools/list',{})['tools']
            patch=next(t for t in tools if t['name']=='weight_artifact_patch')
            need('F64' in patch['description'],'actual retained F64 API')
            offset=8+struct.unpack('<Q',parent[:8])[0];p=parent[offset:];c=candidate[offset:]
            need(len(p)==len(c)==1176 and parent[:offset]==candidate[:offset],'same typed header')
            edits=[{'index':i,'expected_hex':p[8*i:8*i+8].hex(),'replacement_hex':c[8*i:8*i+8].hex()} for i in range(147)]
            self.patch=self.call('weight_artifact_patch',{'path':str(self.path),'expected_sha256':hashlib.sha256(parent).hexdigest(),'tensor_name':'head147','edits':edits})
            need(self.artifact(self.patch)==candidate,'actual native candidate exact')
        except BaseException:
            self.close();raise
    def call(self,name,args):
        self.attempts[name]=self.attempts.get(name,0)+1
        try:
            r=self.server.call(name,args);self.successes[name]=self.successes.get(name,0)+1;return r
        except BaseException as ex:
            self.errors.append({'tool':name,'error_type':type(ex).__name__,'error':str(ex),'request_unknown_observed':self.server.unresolved})
            raise
    def artifact(self,r):
        p=Path(r['artifact_path']);p.resolve().relative_to(self.state.resolve())
        b=read_regular(p,65536)
        need(hashlib.sha256(b).hexdigest()==r['sha256'] and len(b)==r['byte_length'],'native artifact identity')
        need(r['source_modified'] is False and r['production_eligible'] is False,'native immutable research scope')
        return b
    def restore_and_readback(self,mode='normal'):
        ident=self.patch['artifact_id']
        if mode=='invalid_restore_id':
            ident=ident[:-1]+('0' if ident[-1]!='0' else '1')
        r=self.call('weight_artifact_restore',{'artifact_id':ident})
        parent=self.artifact(r);need(parent==self.parent,'native inverse full parent')
        path=r['artifact_path']
        info=self.call('rea_inspect_model',{'path':path,'collection':'tensors','hash':'full','offset':0,'limit':16})
        expected=hashlib.sha256(parent).hexdigest()
        if mode=='wrong_readback_sha':expected='f'*64
        readback=self.call('rea_read_model',{'path':path,'expected_version':info['source']['observed_version'],
          'expected_header_sha256':info['source']['header_sha256'],'expected_full_sha256':expected,
          'tensor_name':'head147','offset':0,'length':1176})
        offset=8+struct.unpack('<Q',parent[:8])[0]
        need(bytes.fromhex(readback['result']['bytes_hex'])==parent[offset:],'native readback all147 words')
        return parent
    def kill_owned_child(self):
        need(self.server is not None and self.server.child.poll() is None,'live owned Runtime child')
        self.server.child.kill();code=self.server.child.wait(timeout=5)
        need(code==-9,'owned Runtime actually SIGKILLed');return code
    def close(self):
        if self.closed:return self.close_receipt
        self.closed=True
        if self.server is not None:
            try:self.close_receipt=self.server.close()
            except BaseException as ex:
                self.close_receipt={'error_type':type(ex).__name__,'error':str(ex),
                    'child_exit_code':self.server.child.poll(),'request_unknown_observed':self.server.unresolved}
        if self.fd is not None:os.close(self.fd);self.fd=None
        return self.close_receipt
