#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real OpenSSH qualification with a process-private user and mount namespace.

The production ssh_base argv is unchanged. bubblewrap mounts the original .ssh
directory read-only and then covers only known_hosts with this task's private
trust file. No host trust file, ssh_config, or authorized_keys is written.
The private server remains outside the client namespace, preserving target UIDs.
"""
from pathlib import Path
import hashlib,json,os,pwd,signal,socket,stat,subprocess,time

SSH_BASE=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=8","-o","StrictHostKeyChecking=yes","-o","ForwardAgent=no"]
def sha(raw):return hashlib.sha256(raw).hexdigest()
def capture(path):
 path=Path(path)
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  s=os.fstat(fd)
  if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:
   raise ValueError("qualification requires an existing ordinary known_hosts file")
  h=hashlib.sha256()
  while True:
   part=os.read(fd,65536)
   if not part:break
   h.update(part)
  return {"sha256":h.hexdigest(),"device":s.st_dev,"inode":s.st_ino,
   "mode":stat.S_IMODE(s.st_mode),"uid":s.st_uid,"gid":s.st_gid,"size":s.st_size,
   "mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns,"nlink":s.st_nlink}
 finally:os.close(fd)

class LoopbackSSH:
 def __init__(self,area):
  self.area=Path(area).absolute();self.agent=None;self.server=None;self.files=[];self.closed=False
 def command(self,argv):
  return ["/usr/bin/bwrap","--unshare-user","--bind","/","/","--dev-bind","/dev","/dev",
   "--ro-bind",str(self.system_config),"/etc/ssh/ssh_config",
   "--ro-bind",str(self.system_config_directory),"/etc/ssh/ssh_config.d",
   "--ro-bind",str(self.ssh_directory),str(self.ssh_directory),
   "--ro-bind",str(self.private_trust),str(self.trust),"--",*map(str,argv)]
 def run(self,argv,**kwargs):
  env=dict(self.env);env.update(kwargs.pop("env",{}))
  return subprocess.run(self.command(argv),env=env,**kwargs)
 def stage_system_configs(self):
  self.system_config=self.area/"system-ssh-config";self.system_config_directory=self.area/"system-ssh-config.d"
  self.system_config_directory.mkdir(mode=0o700)
  records=[]
  for path in [Path("/etc/ssh/ssh_config"),*sorted(Path("/etc/ssh/ssh_config.d").iterdir())]:
   resolved=path.resolve(strict=True);before=capture(resolved);raw=resolved.read_bytes()
   if capture(resolved)!=before or sha(raw)!=before["sha256"]:raise AssertionError("system SSH config changed while captured")
   destination=self.system_config if path.name=="ssh_config" else self.system_config_directory/path.name
   destination.write_bytes(raw);destination.chmod(before["mode"])
   records.append({"original_path":str(path),"resolved_path":str(resolved),"captured":before,
    "private_path":str(destination),"private_sha256":sha(destination.read_bytes()),"same_complete_bytes":True})
  self.receipt["system_client_configuration"]=records
 def write_receipt(self):
  (self.area/"receipt.json").write_text(json.dumps(self.receipt,indent=2)+"\n")
 def __enter__(self):
  self.area.mkdir(parents=True,exist_ok=False,mode=0o700);self.started=time.monotonic()
  user=pwd.getpwuid(os.getuid());self.user=user.pw_name
  self.ssh_directory=Path(user.pw_dir)/".ssh";self.trust=self.ssh_directory/"known_hosts"
  self.trust_before=capture(self.trust)
  self.parent_namespaces={k:os.readlink("/proc/self/ns/"+k) for k in ("user","mnt")}
  self.receipt={"schema":"hepta.runtime.process-private-loopback-ssh.v3","status":"PREPARING",
   "real_openssh":True,"same_production_ssh_base_argv":True,"ssh_base":SSH_BASE,
   "client_isolation":"bubblewrap user and mount namespaces",
   "host_known_hosts_written":False,"production_ssh_config_modified":False,
   "production_authorized_keys_modified":False,"no_remote_business_stub":True,
   "host_known_hosts_before":self.trust_before,"parent_namespaces":self.parent_namespaces,
   "ssh_elf_sha256":sha(Path("/usr/bin/ssh").read_bytes()),
   "sshd_elf_sha256":sha(Path("/usr/sbin/sshd").read_bytes()),
   "bwrap_elf_sha256":sha(Path("/usr/bin/bwrap").read_bytes())}
  self.client_key=self.area/"client";self.server_key=self.area/"host"
  self.private_trust=self.area/"known_hosts";self.socket=self.area/"agent.sock"
  try:
   self.stage_system_configs()
   if len(str(self.socket).encode())>=108:raise ValueError("private agent socket pathname is too long")
   for p in (self.client_key,self.server_key):
    subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-C","hia-process-private-loopback","-f",str(p)],check=True,capture_output=True)
   with socket.socket() as s:s.bind(("127.0.0.1",0));self.port=s.getsockname()[1]
   self.target="ssh://"+self.user+"@127.0.0.1:"+str(self.port)
   public=self.server_key.with_suffix(".pub").read_text().split()
   self.private_trust.write_text("[127.0.0.1]:"+str(self.port)+" "+public[0]+" "+public[1]+" hia-process-private-loopback\n")
   self.private_trust.chmod(0o600)
   config="\n".join(["Port "+str(self.port),"ListenAddress 127.0.0.1","HostKey "+str(self.server_key),
    "PidFile "+str(self.area/"sshd.pid"),"AuthorizedKeysFile "+str(self.client_key)+".pub",
    "PasswordAuthentication no","KbdInteractiveAuthentication no","AuthenticationMethods publickey",
    "PubkeyAuthentication yes","UsePAM no","PermitRootLogin no","AllowUsers "+self.user,
    "StrictModes yes","PrintMotd no","LogLevel VERBOSE",""])
   (self.area/"sshd_config").write_text(config);(self.area/"sshd_config").chmod(0o600)
   self.env=dict(os.environ,SSH_AUTH_SOCK=str(self.socket))
   proof_code="""from pathlib import Path
import hashlib,json,os
p=Path(__import__('sys').argv[1])
s=p.stat()
print(json.dumps({'namespaces':{k:os.readlink('/proc/self/ns/'+k) for k in ('user','mnt')},
 'uid':os.getuid(),'gid':os.getgid(),'uid_map':Path('/proc/self/uid_map').read_text(),
 'known_hosts_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),
 'known_hosts_device':s.st_dev,'known_hosts_inode':s.st_ino,
 'mounts':[x for x in Path('/proc/self/mountinfo').read_text().splitlines()
  if x.split()[4] in [str(p),str(p.parent)]]}))
"""
   proof=self.run(["/usr/bin/python3","-c",proof_code,str(self.trust)],capture_output=True,timeout=15,check=True)
   (self.area/"namespace-probe.stdout").write_bytes(proof.stdout)
   (self.area/"namespace-probe.stderr").write_bytes(proof.stderr)
   observed=json.loads(proof.stdout)
   if any(observed["namespaces"][k]==self.parent_namespaces[k] for k in ("user","mnt")):
    raise AssertionError("client namespace was not separated")
   private=capture(self.private_trust)
   if observed["known_hosts_sha256"]!=private["sha256"] or observed["known_hosts_inode"]!=private["inode"]:
    raise AssertionError("client did not see the private known_hosts inode")
   if len(observed["mounts"])!=2 or any("ro" not in line.split()[5].split(",") for line in observed["mounts"]):
    raise AssertionError("private SSH mounts are not read-only")
   if capture(self.trust)!=self.trust_before:raise AssertionError("host known_hosts changed during namespace setup")
   self.receipt.update(private_known_hosts=private,client_namespace_proof=observed,target=self.target,
    bwrap_prefix=self.command([]))
   original_options=subprocess.run([*SSH_BASE,"-G",self.target],env=self.env,capture_output=True,check=True,timeout=15)
   private_options=self.run([*SSH_BASE,"-G",self.target],capture_output=True,check=True,timeout=15)
   if original_options.stdout!=private_options.stdout or original_options.stderr!=private_options.stderr:
    raise AssertionError("effective client configuration differs in private namespace")
   self.receipt["effective_ssh_configuration_sha256"]=sha(original_options.stdout)
   self.receipt["effective_ssh_configuration_equal"]=True
   subprocess.run(["/usr/sbin/sshd","-t","-f",str(self.area/"sshd_config")],check=True,capture_output=True)
   agent_log=(self.area/"agent.log").open("xb");self.files.append(agent_log)
   self.agent=subprocess.Popen(["/usr/bin/ssh-agent","-D","-a",str(self.socket)],stdout=agent_log,stderr=subprocess.STDOUT,start_new_session=True)
   for unused in range(200):
    if self.socket.exists():break
    if self.agent.poll() is not None:raise RuntimeError("private ssh-agent exited")
    time.sleep(.01)
   else:raise TimeoutError("private ssh-agent socket not ready")
   subprocess.run(["/usr/bin/ssh-add","-t","3600",str(self.client_key)],env=self.env,check=True,capture_output=True)
   sshlog=(self.area/"sshd.log").open("xb");self.files.append(sshlog)
   self.server=subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(self.area/"sshd_config")],stdout=sshlog,stderr=subprocess.STDOUT,start_new_session=True)
   for unused in range(200):
    if self.server.poll() is not None:raise RuntimeError("private sshd exited: "+(self.area/"sshd.log").read_text())
    try:
     with socket.create_connection(("127.0.0.1",self.port),timeout=.1):break
    except OSError:time.sleep(.01)
   else:raise TimeoutError("private sshd not listening")
   check=self.run([*SSH_BASE,self.target,"/usr/bin/true"],capture_output=True,timeout=15)
   (self.area/"ssh-check.stdout").write_bytes(check.stdout);(self.area/"ssh-check.stderr").write_bytes(check.stderr)
   if check.returncode or check.stdout or check.stderr:raise RuntimeError(("real strict SSH failed",check.returncode,check.stderr.decode(errors="replace")))
   if capture(self.trust)!=self.trust_before:raise AssertionError("host known_hosts changed during SSH")
   self.receipt.update(status="ACTIVE",strict_ssh_exit_code=check.returncode,
    daemon_pid=self.server.pid,agent_pid=self.agent.pid,host_known_hosts_unchanged_after_ssh=True)
   self.write_receipt();return self
  except BaseException as e:
   self.receipt.update(status="FAILED",error=repr(e));self.write_receipt();self.close();raise
 def close(self):
  if self.closed:return
  self.closed=True
  for p in (self.server,self.agent):
   if p is not None and p.poll() is None:
    os.killpg(p.pid,signal.SIGTERM)
    try:p.wait(timeout=10)
    except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
  for stream in self.files:stream.close()
  self.files=[]
  for p in (getattr(self,"client_key",None),getattr(self,"server_key",None)):
   if p is not None and p.exists():p.unlink()
  if hasattr(self,"receipt"):
   after=capture(self.trust);same=after==self.trust_before
   self.receipt.update(status="CLOSED" if self.receipt["status"]!="FAILED" else "FAILED",
    host_known_hosts_after=after,host_known_hosts_entire_capture_unchanged=same,
    daemon_and_agent_reaped=True,ephemeral_private_key_files_removed=True,
    elapsed_seconds=time.monotonic()-self.started)
   self.write_receipt()
   if not same:raise AssertionError("host known_hosts changed externally during qualification; no restoration was attempted")
 def __exit__(self,*unused):self.close()
