#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare actual original and HIA Linux pidfd effects on owned fixture processes."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,importlib.util,json,os,selectors,signal,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2]
ORIGINAL='5a8c03b281221eda9d95eba4ee8f811d304cad4b9d198995082bc91743d2fec1'
MAGIC=int.from_bytes(b'HSIGQ001','little');MASK=(1<<64)-1
def compact(value):
 return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def frame(pid,number,expected=None):
 raw=b'' if expected is None else expected.encode()
 return struct.pack('<8Q',MAGIC,1,pid&MASK,number&MASK,int(expected is not None),len(raw),0,0)+raw
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--executable',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 original_path=ROOT/'src/mcp/runtime/process_ops.py';original=original_path.read_bytes();assert sha256(original).hexdigest()==ORIGINAL
 spec=importlib.util.spec_from_file_location('whole_original_process_operations',original_path)
 old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 executable=a.executable.resolve(strict=True);elf=executable.read_bytes()
 results=[];start=time.monotonic()
 def compare(name,pid,number,expected=None):
  request={'pid':pid,'signal':number}
  if expected is not None:request['expected_identity']=expected
  failure=None
  try:want=old.send_signal(request)
  except Exception as error:want=None;failure=type(error).__name__+': '+str(error)
  wire=frame(pid,number,expected)
  got=subprocess.run([str(executable)],input=wire,capture_output=True,timeout=3)
  directory=a.output/str(len(results)).zfill(4);directory.mkdir()
  for key,raw in [('request.bin',wire),('original.json',compact(want)),('native.stdout',got.stdout),('native.stderr',got.stderr)]:
   (directory/key).write_bytes(raw)
  if failure is None:
   assert got.returncode==0 and not got.stderr,(name,got.returncode,got.stdout,got.stderr)
   actual=json.loads(got.stdout);assert actual==want,(name,actual,want)
  else:
   assert got.returncode!=0 and got.stdout==b'',(name,failure,got.returncode,got.stdout)
  row={'name':name,'pid':pid,'signal':number,'expected_identity':expected,'original':want,'original_exception':failure,
       'native_exit':got.returncode,'native_stdout_sha256':sha256(got.stdout).hexdigest(),'native_stderr_sha256':sha256(got.stderr).hexdigest()}
  results.append(row);return want
 self_pid=os.getpid();identity=old.identity(self_pid)
 for i,expected in enumerate([None,identity,'','changed','linux:no-such-boot:0','界🙂','x'*256,'x'*3000]):
  compare('own-zero-probe-'+str(i),self_pid,0,expected)
 compare('kernel-permission-zero-probe',1,0)
 for pid in [0,-1,2147483648,2147483647]:
  compare('pid-domain-'+str(pid),pid,0)
 for number in [-1,32,33,65]:
  compare('unsupported-signal-'+str(number),self_pid,number)
 child_program="""import ctypes,json,os,signal,sys
name=bytes.fromhex(sys.argv[1]);libc=ctypes.CDLL(None)
assert libc.prctl(15,ctypes.c_char_p(name),0,0,0)==0
count=0
def receive(sig,frame):
 global count
 count+=1
 print('event:'+str(count),flush=True)
signal.signal(signal.SIGUSR1,receive)
print('ready:'+str(os.getpid()),flush=True)
while True:signal.pause()
"""
 children=[]
 def fixture(name):
  child=subprocess.Popen([sys.executable,'-u','-c',child_program,name.hex()],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  children.append(child)
  ready=child.stdout.readline();assert ready==('ready:'+str(child.pid)+'\n').encode(),ready
  return child
 def event(child,expected):
  with selectors.DefaultSelector() as poll:
   poll.register(child.stdout,selectors.EVENT_READ)
   assert poll.select(2),'owned fixture signal event missing'
   line=child.stdout.readline();assert line==('event:'+str(expected)+'\n').encode(),line
 try:
  for i,name in enumerate([b'normal',b'evil) (a) name',b'line\nbreak',b'a b c d e f g',b'bad\xffname','界🙂界🙂界'.encode()]):
   child=fixture(name);compare('proc-stat-name-'+str(i),child.pid,0)
   if i==0:
    stable=old.identity(child.pid)
    # Both actual invocations target this same owned, stable process.
    want=old.send_signal({'pid':child.pid,'signal':signal.SIGUSR1,'expected_identity':stable});event(child,1)
    wire=frame(child.pid,signal.SIGUSR1,stable)
    got=subprocess.run([str(executable)],input=wire,capture_output=True,timeout=3);event(child,2)
    assert got.returncode==0 and not got.stderr and json.loads(got.stdout)==want,(got.returncode,got.stdout,got.stderr,want)
    folder=a.output/'actual-usr1';folder.mkdir()
    (folder/'request.bin').write_bytes(wire);(folder/'original.json').write_bytes(compact(want));(folder/'native.stdout').write_bytes(got.stdout);(folder/'native.stderr').write_bytes(got.stderr)
    results.append({'name':'actual-owned-SIGUSR1-twice','pid':child.pid,'original':want,'native':json.loads(got.stdout),'actual_events':2,'no_automatic_replay':True})
    compare('identity-mismatch-no-signal',child.pid,signal.SIGUSR1,'changed')
    with selectors.DefaultSelector() as poll:
     poll.register(child.stdout,selectors.EVENT_READ);assert not poll.select(0.05),'identity mismatch sent a signal'
    for number in [signal.SIGSTOP,signal.SIGCONT]:
     compare('actual-owned-'+str(number),child.pid,number,stable)
    # Lost acknowledgements are one original effect each, never a retry.
    for mode in ['original','native']:
     readfd,writefd=os.pipe();os.close(readfd)
     if mode=='original':
      command=[sys.executable,'-B',str(original_path)]
      input_bytes=compact({'op':'signal','pid':child.pid,'signal':signal.SIGUSR1,'expected_identity':stable})
     else:
      command=[str(executable)];input_bytes=frame(child.pid,signal.SIGUSR1,stable)
     try:
      process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=writefd,stderr=subprocess.PIPE)
     finally:os.close(writefd)
     _,stderr=process.communicate(input_bytes,timeout=3)
     event(child,3 if mode=='original' else 4)
     assert process.returncode!=0
     (folder/(mode+'-lost-ack.stderr')).write_bytes(stderr)
     results.append({'name':mode+'-lost-ack-one-effect','pid':child.pid,'exit_code':process.returncode,'actual_effects':1,'acknowledgement_missing':True,'automatic_retry':False})
 finally:
  for child in children:
   if child.poll() is None:
    try:os.kill(child.pid,signal.SIGCONT)
    except ProcessLookupError:pass
    child.terminate()
   try:child.wait(timeout=3)
   except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
   if child.stdout:child.stdout.close()
   if child.stderr:child.stderr.close()
 base=frame(self_pid,0)
 invalid=[base[:i] for i in range(64)]
 for offset,value in [(0,0),(8,0),(8,2),(16,0),(16,MASK),(24,65),(24,32),(24,33),(32,2),(40,1),(48,1),(56,1)]:
  raw=bytearray(base);struct.pack_into('<Q',raw,offset,value);invalid.append(bytes(raw))
 invalid.extend([base+b'\0',base[:-1],struct.pack('<8Q',MAGIC,1,self_pid,0,1,1,0,0)+b'\xff'])
 for i,wire in enumerate(invalid):
  got=subprocess.run([str(executable)],input=wire,capture_output=True,timeout=3)
  assert got.returncode!=0 and not got.stdout and not got.stderr,(i,got.returncode,got.stdout,got.stderr)
  folder=a.output/('rejection-'+str(i).zfill(3));folder.mkdir()
  (folder/'input.bin').write_bytes(wire);(folder/'stdout.bin').write_bytes(got.stdout);(folder/'stderr.bin').write_bytes(got.stderr)
 assert original_path.read_bytes()==original and executable.read_bytes()==elf
 report={'schema':'hepta.runtime.host-linux-signal.actual.v1','passed':True,'original_sha256':ORIGINAL,'executable_sha256':sha256(elf).hexdigest(),
         'cases':results,'ABI_refusals':len(invalid),'all_owned_fixture_processes_reaped':all(c.returncode is not None for c in children),
         'elapsed_seconds':time.monotonic()-start,'public_handler_qualified':False,'native_HIA_packer_qualified':False,'darwin_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k!='cases'},sort_keys=True))
if __name__=='__main__':main()
