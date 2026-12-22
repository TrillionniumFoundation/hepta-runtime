"""Bounded stdio client for the seven existing Runtime tensor tools only."""
import os, resource, selectors, subprocess, time
from common import need, loads, encoded

TOOLS={'rea_inspect_model','rea_model_session_open','rea_model_session_query',
       'rea_model_session_read','rea_read_model','weight_artifact_patch','weight_artifact_restore'}

def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU,(10,25))
    resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,64*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(512,512))

class Mcp:
    def __init__(self,binary_fd,root,config,writer):
        self.writer=writer;self.sequence=0;self.counts={};self.tool_total=0
        self.stdout=b'';self.lines=[];self.stderr_bytes=0;self.stdout_bytes=0
        self.closed=False;self.unresolved=False
        env=dict(os.environ)
        env.update(TOKIO_WORKER_THREADS='1',RAYON_NUM_THREADS='1')
        self.child=subprocess.Popen(['/proc/self/fd/'+str(binary_fd),'mcp','--path',str(root),
            '--runtime-config',str(config)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            cwd=root,env=env,pass_fds=(binary_fd,),preexec_fn=child_limits)
        self.selector=selectors.DefaultSelector()
        for role,pipe in [('stdout',self.child.stdout),('stderr',self.child.stderr)]:
            os.set_blocking(pipe.fileno(),False);self.selector.register(pipe,selectors.EVENT_READ,role)
        os.set_blocking(self.child.stdin.fileno(),False)

    def log(self,side,value):
        self.writer.append('MCP_TRANSCRIPT.jsonl',encoded({'side':side,'value':value}))

    def send(self,value):
        raw=encoded(value);need(len(raw)<=16384,'MCP request byte cap')
        self.log('request',value);view=memoryview(raw);deadline=time.monotonic()+5
        while view:
            need(time.monotonic()<deadline,'MCP request write timeout')
            try:
                n=os.write(self.child.stdin.fileno(),view);need(n>0,'MCP short write');view=view[n:]
            except BlockingIOError:self.pump(.01)

    def pump(self,timeout):
        for key,_ in self.selector.select(timeout):
            raw=os.read(key.fileobj.fileno(),65536)
            if not raw:self.selector.unregister(key.fileobj);continue
            if key.data=='stderr':
                self.stderr_bytes+=len(raw);need(self.stderr_bytes<=65536,'MCP stderr cap')
                self.writer.append('MCP_STDERR.log',raw)
            else:
                self.stdout_bytes+=len(raw);need(self.stdout_bytes<=2*1024*1024,'MCP total stdout cap')
                self.stdout+=raw;need(len(self.stdout)<=1024*1024,'MCP line cap')
                while b'\n' in self.stdout:
                    line,self.stdout=self.stdout.split(b'\n',1)
                    self.lines.append(line);need(len(self.lines)<=16,'MCP queued messages cap')

    def request(self,method,params):
        self.sequence+=1;ident=self.sequence;matched_response=False
        try:
            # A partial write can already have dispatched a mutation. Preserve
            # that uncertainty exactly like an unanswered complete request.
            self.send({'jsonrpc':'2.0','id':ident,'method':method,'params':params})
            deadline=time.monotonic()+5;notifications=0
            while time.monotonic()<deadline:
                while self.lines:
                    response=loads(self.lines.pop(0));self.log('response',response)
                    if response.get('id')!=ident:
                        notifications+=1;need(notifications<=16,'unexpected notifications');continue
                    matched_response=True
                    need('error' not in response,'MCP protocol rejection')
                    return response['result']
                need(self.selector.get_map(),'MCP closed before reply')
                self.pump(min(.05,max(0,deadline-time.monotonic())))
            raise TimeoutError('MCP response unknown; do not replay')
        except BaseException:
            if not matched_response:self.unresolved=True
            raise

    def call(self,name,args):
        need(name in TOOLS and self.tool_total<13,'MCP frozen tool/call budget')
        self.tool_total+=1;self.counts[name]=self.counts.get(name,0)+1
        result=self.request('tools/call',{'name':name,'arguments':args})
        need(result.get('isError') is not True,'MCP tool rejected: '+name)
        texts=[x['text'] for x in result.get('content',[]) if x.get('type')=='text']
        need(len(texts)==1,'MCP result content shape')
        return loads(texts[0])

    def close(self):
        if self.closed:raise RuntimeError('MCP close repeated')
        self.closed=True;forced=None;failure=None;trailing=True
        try:
            self.child.stdin.close();deadline=time.monotonic()+5
            while (self.selector.get_map() or self.child.poll() is None) and time.monotonic()<deadline:
                self.pump(.02)
        except BaseException as ex:failure=ex
        finally:
            if self.child.poll() is None:
                forced='terminate-owned-child'
                try:self.child.terminate()
                except ProcessLookupError:pass
                try:self.child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    forced='kill-owned-child'
                    try:self.child.kill()
                    except ProcessLookupError:pass
                    self.child.wait(timeout=2)
            try:
                # Unknown late replies are retained, never replayed. A prior
                # bounded-I/O failure is not ignored just because exit was 0.
                if failure is None:
                    deadline=time.monotonic()+1
                    while self.selector.get_map() and time.monotonic()<deadline:self.pump(.01)
                    for line in self.lines:self.log('late-response',loads(line))
                trailing=bool(self.stdout)
            except BaseException as ex:
                if failure is None:failure=ex
            finally:
                self.selector.close();self.child.stdout.close();self.child.stderr.close()
        if failure is not None:raise failure
        return {'exit_code':self.child.returncode,'forced_close':forced,'trailing_partial_line':trailing,
                'request_unknown_observed':self.unresolved,'stdout_bytes':self.stdout_bytes,'stderr_bytes':self.stderr_bytes}
