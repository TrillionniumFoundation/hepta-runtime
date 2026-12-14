from pathlib import Path
import hashlib,json,os,re,stat,sys
commit=sys.argv[1]
if not re.fullmatch("[0-9a-f]{40}",commit):raise ValueError("root-verified publication commit required")
source=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/four_arm_source_v4")
python=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
protocol=source/"PROTOCOL_FROZEN.json"
def bound(path,expected):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():raise ValueError("absolute regular input")
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=expected:raise ValueError("sealed preflight identity")
    return data
p=json.loads(bound(protocol,"9860b06320f868b70e1aa42060e3b48c89c0a81b8de0bb682f1ff0e8d43cfa64"))
bound(python,"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff")
for name,expected in p["source_sha256"].items():bound(source/name,expected)
bound(source/"QUALIFICATION.json",p["qualification_sha256"])
t=p["transport_recovery"]
fraw=bound(Path(t["fence_receipt"]["path"]),t["fence_receipt"]["sha256"])
rraw=bound(Path(t["fence_result"]["path"]),t["fence_result"]["sha256"])
if len(fraw)!=t["fence_receipt"]["bytes"] or len(rraw)!=t["fence_result"]["bytes"]:raise ValueError("fence byte count")
fence,result=json.loads(fraw),json.loads(rraw)
directory=Path(t["fenced_directory"]["path"])
observed=directory.lstat()
if not stat.S_ISDIR(observed.st_mode) or (observed.st_dev,observed.st_ino)!=(t["fenced_directory"]["device"],t["fenced_directory"]["inode"]):
    raise ValueError("original fenced directory identity")
if (result["status"]!="scientific_gate_fenced" or result["exclusive_mkdir_succeeded"] is not True
        or result["failure"] is not None or result["parent_identity_stable"] is not True
        or result["original_request_digest"]!=t["original_request_digest"]
        or result["historical_operator_execution_outcome"]!="unknown"
        or result["source_protocol_sha256"]!=t["predecessor_protocol_sha256"]
        or result["target"]!=str(directory)
        or fence["original_request_digest"]!=t["original_request_digest"]
        or fence["original_protocol_sha256"]!=t["predecessor_protocol_sha256"]
        or fence["directory_created_exclusively_by_fence"] is not True
        or fence["original_launcher_must_fail_at_pre_scientific_mkdir"] is not True
        or (fence["target_metadata"]["device"],fence["target_metadata"]["inode"])!=(observed.st_dev,observed.st_ino)):
    raise ValueError("successful predecessor scientific-gate fence required")
os.execv(str(python),[str(python),"-I","-S","-B",str(source/"host_launcher.py"),
    "--protocol",str(protocol),"--protocol-sha256","9860b06320f868b70e1aa42060e3b48c89c0a81b8de0bb682f1ff0e8d43cfa64",
    "--attempt-key","wsp-q26-b35-four-arm-post-fence-20261214-5177-v1","--publication-commit",commit])
