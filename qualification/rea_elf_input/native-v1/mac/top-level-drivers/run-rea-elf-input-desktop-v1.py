# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Once-only launch of the independent pure ELF input component after window authorization."""
from pathlib import Path
import ast, hashlib, json, os, shlex, signal, subprocess, sys, time, traceback

B = Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
P = B / "qualification/rea-elf-input-native-preparation-v2"
Q = B / "qualification/rea-elf-input-native-run-v1"
D = "/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5"
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
EXPECTED_BUNDLE = "6b3e24ba949ac65bae56b684963cc13a6b7a4430a72e7652045c49beb33e18c9"
EXPECTED_MANIFEST = "1ebeb985ff7eb550d739e7c4babf4e4c4deade9a2b8d1af773ae51484326d94c"
BOOTSTRAP = r'''
from pathlib import Path
import hashlib,io,json,os,stat,subprocess,sys,tarfile,time
root=Path(sys.argv[1]);expected_bundle=sys.argv[2];expected_manifest=sys.argv[3]
os.umask(0o077)
assert root==Path("/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5")
assert not os.path.lexists(root)
raw=sys.stdin.buffer.read()
assert len(raw)==1392640 and hashlib.sha256(raw).hexdigest()==expected_bundle
files={}
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:")as archive:
 for item in archive.getmembers():
  path=Path(item.name)
  assert item.isfile()and item.mode==0o400 and not path.is_absolute()and ".."not in path.parts
  assert item.name not in files
  content=archive.extractfile(item).read();assert len(content)==item.size;files[item.name]=content
assert len(files)==33
manifest_raw=files["input-manifest.json"]
assert hashlib.sha256(manifest_raw).hexdigest()==expected_manifest
manifest=json.loads(manifest_raw)
assert manifest["schema"]=="hepta.runtime.rea-elf-input-prepared-files.v1"
assert set(files)==set(manifest["files"])|{"input-manifest.json"}
for name,pin in manifest["files"].items():
 content=files[name];assert len(content)==pin["bytes"]and hashlib.sha256(content).hexdigest()==pin["sha256"]
root.mkdir(mode=0o700,exist_ok=False)
for name,content in files.items():
 target=root/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
 try:
  with os.fdopen(fd,"wb",closefd=False)as out:out.write(content);out.flush()
  os.fsync(fd)
 finally:os.close(fd)
 assert target.read_bytes()==content
(root/"transport-inputs.tar").write_bytes(raw)
assert hashlib.sha256((root/"transport-inputs.tar").read_bytes()).hexdigest()==expected_bundle
started=time.time()
proc=subprocess.Popen(["/usr/bin/python3","-I","-S","-B",str(root/"run-driver.py"),str(root)])
record={"state":"STARTED","pid":proc.pid,"bootstrap_pid":os.getpid(),"started_unix":started,
        "bundle_sha256":expected_bundle,"files":len(files),"scope":"independent pure ELF input only"}
(root/"launch.json").write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
print(json.dumps(record),flush=True)
code=proc.wait()
(root/"launch-terminal.json").write_text(json.dumps({**record,"state":"TERMINAL","exit":code,"elapsed":time.time()-started},sort_keys=True,indent=2)+"\n")
raise SystemExit(code)
'''
ast.parse(BOOTSTRAP)
os.umask(0o077)
Q.mkdir(mode=0o700, exist_ok=False)
(Q / "driver.py").write_bytes(Path(__file__).read_bytes())
(Q / "remote-bootstrap.py").write_text(BOOTSTRAP)
rows, result = [], {}
started = time.monotonic()
def remote(label, code, arguments=(), stdin=None, timeout=30):
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
            "desktop", shlex.join(["/usr/bin/python3", "-I", "-S", "-B", "-c", code, *arguments])]
    begin = time.monotonic()
    with (stdin.open("rb") if stdin is not None else open(os.devnull, "rb")) as input_stream, \
         (Q / (label + ".stdout")).open("xb") as stdout, (Q / (label + ".stderr")).open("xb") as stderr:
        process = subprocess.Popen(argv, stdin=input_stream, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            rc = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            rc = process.wait(timeout=3)
            rows.append({"label": label, "pid": process.pid, "exit": rc, "timed_out": True,
                         "observer_timeout": timeout, "elapsed": time.monotonic() - begin})
            raise
    row = {"label": label, "pid": process.pid, "exit": rc, "timed_out": False,
           "observer_timeout": timeout, "elapsed": time.monotonic() - begin}
    rows.append(row)
    print(json.dumps(row), flush=True)
    return rc
try:
    prepared = json.loads((P / "terminal.json").read_bytes())
    assert prepared["state"] == "PASS_PREPARATION_ONLY"
    assert prepared["bundle_sha256"] == EXPECTED_BUNDLE
    assert prepared["input_manifest_sha256"] == EXPECTED_MANIFEST
    bundle = (P / "inputs.tar").read_bytes()
    assert len(bundle) == 1392640 and SHA(bundle) == EXPECTED_BUNDLE
    before = 'import json,os,sys;from pathlib import Path;p=Path(sys.argv[1]);exists=os.path.lexists(p);print(json.dumps({"path":str(p),"exists":exists}),flush=True);raise SystemExit(1 if exists else 0)'
    assert remote("new-directory-preflight", before, [D], timeout=30) == 0
    preflight = json.loads((Q / "new-directory-preflight.stdout").read_bytes())
    assert preflight == {"path": D, "exists": False}
    code = remote("pure-input", BOOTSTRAP, [D, EXPECTED_BUNDLE, EXPECTED_MANIFEST], P / "inputs.tar", 600)
    readback_code = 'import sys;from pathlib import Path;sys.stdout.buffer.write((Path(sys.argv[1])/"terminal.json").read_bytes())'
    assert remote("remote-terminal", readback_code, [D], timeout=30) == 0
    terminal_raw = (Q / "remote-terminal.stdout").read_bytes()
    terminal = json.loads(terminal_raw)
    (Q / "remote-terminal.json").write_bytes(terminal_raw)
    assert (P / "inputs.tar").read_bytes() == bundle
    result = {"state": "PASS" if code == 0 and terminal["state"] == "PASS" else "FAIL",
              "commands": rows, "remote": terminal, "elapsed": time.monotonic() - started,
              "bundle_sha256": EXPECTED_BUNDLE, "new_directory_preflight": preflight,
              "scope": "independent pure ELF input only", "paused_btree_v3_included": False}
    if result["state"] != "PASS":
        raise RuntimeError("pure input actual gate failed; no automatic retry")
except BaseException:
    if not result:
        result = {"state": "FAIL", "commands": rows, "elapsed": time.monotonic() - started,
                  "scope": "independent pure ELF input only", "paused_btree_v3_included": False}
    result["traceback"] = traceback.format_exc()
    raise
finally:
    (Q / "terminal.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result), flush=True)
