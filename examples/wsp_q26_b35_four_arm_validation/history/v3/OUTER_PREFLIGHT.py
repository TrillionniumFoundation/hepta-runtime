from pathlib import Path
import hashlib,json,os,re,sys
commit=sys.argv[1]
if not re.fullmatch("[0-9a-f]{40}",commit):raise ValueError("root-verified publication commit required")
source=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/four_arm_source_v3")
python=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
protocol=source/"PROTOCOL_FROZEN.json"
def bound(path,expected):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():raise ValueError("absolute regular input")
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=expected:raise ValueError("sealed preflight identity")
    return data
p=json.loads(bound(protocol,"3a73d25bcdbdeed40ff6ddfc8580817a6465292746b0eada48f5e0f0e4e697df"))
bound(python,"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff")
for name,expected in p["source_sha256"].items():bound(source/name,expected)
bound(source/"QUALIFICATION.json",p["qualification_sha256"])
os.execv(str(python),[str(python),"-I","-S","-B",str(source/"host_launcher.py"),
    "--protocol",str(protocol),"--protocol-sha256","3a73d25bcdbdeed40ff6ddfc8580817a6465292746b0eada48f5e0f0e4e697df",
    "--attempt-key","wsp-q26-b35-four-arm-archive-fix-20261214-5177-v1","--publication-commit",commit])
