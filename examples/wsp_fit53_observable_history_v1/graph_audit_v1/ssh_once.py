import json, subprocess, shlex, time
REMOTE_ARGV = ['/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12', '-I', '-B', '/home/qian-qi/wsp_fit53_observable_history_20261215_5177_v1/source/run_audit.py', '--protocol', '/home/qian-qi/wsp_fit53_observable_history_20261215_5177_v1/source/PROTOCOL_FROZEN.json', '--protocol-sha256', 'b032e44b1fc56878328cb861d94226951cce7118df63cc379d5ae3095ae7c2af', '--output', '/home/qian-qi/wsp_fit53_observable_history_20261215_5177_v1/run_v1']
start=time.monotonic()
command=["/usr/bin/ssh","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(REMOTE_ARGV)]
try:
    p=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=80,check=False)
    result={"status":"SSH_RETURNED","returncode":p.returncode,"stdout":p.stdout[:65536].decode("utf-8","replace"),"stderr":p.stderr[:65536].decode("utf-8","replace"),"output_truncated":len(p.stdout)>65536 or len(p.stderr)>65536}
except subprocess.TimeoutExpired as e:
    result={"status":"TRANSPORT_UNKNOWN","returncode":None,"stdout":(e.stdout or b"")[:65536].decode("utf-8","replace"),"stderr":(e.stderr or b"")[:65536].decode("utf-8","replace")}
result.update(schema="observable-graph-single-ssh-transport-v1",wall_seconds=time.monotonic()-start,retry_performed=False,remote_argv=REMOTE_ARGV,Mac_cgroup_CPU_or_memory_claim=False)
print(json.dumps(result,sort_keys=True))
