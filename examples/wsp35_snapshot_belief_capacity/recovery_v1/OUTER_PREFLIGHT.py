"""Verify the separately published recovery artifacts, then enter its gate."""
from pathlib import Path
import hashlib, os, re, sys
commit = sys.argv[1]
if not re.fullmatch("[0-9a-f]{40}", commit):
    raise ValueError("root-verified recovery publication commit required")
python = Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
gate = Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp35_recovery_gate_v1_20261214.py")
protocol = Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp35_recovery_protocol_v1_20261214.json")
for path, expected in (
    (python, "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"),
    (gate, "91cf26010f84827836c1902544ab37306e423a15b822b8683f0ccfa8ec886cc7"),
    (protocol, "50bfdd80df00b7ee8699ac31b2adb716a7dcf5c31fcccfa360c7b35f5b36cc1b"),
):
    if not path.is_absolute() or not path.is_file() or path.is_symlink():
        raise ValueError("regular absolute recovery input")
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("recovery input SHA mismatch: " + path.name)
os.execv(str(python), [
    str(python), "-I", "-S", "-B", str(gate),
    "--recovery-protocol", str(protocol),
    "--recovery-protocol-sha256", "50bfdd80df00b7ee8699ac31b2adb716a7dcf5c31fcccfa360c7b35f5b36cc1b",
    "--publication-commit", commit,
])
