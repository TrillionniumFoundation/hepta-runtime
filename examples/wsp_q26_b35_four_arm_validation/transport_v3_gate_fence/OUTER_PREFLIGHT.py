from pathlib import Path
import hashlib,os
source=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/four_arm_v3_science_gate_fence_20261214.py")
python=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
for path,wanted in ((source,"864300f1ce5ba205b8e81adc7288d67495a43991b7f96618edfdf7cf6cacd80d"),(python,"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff")):
 if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=wanted:raise ValueError("frozen fence source or Python identity")
os.execv(str(python),[str(python),"-I","-S","-B",str(source)])
