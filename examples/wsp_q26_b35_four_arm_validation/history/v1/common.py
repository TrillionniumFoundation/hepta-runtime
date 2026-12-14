"""Provenance helpers for the separately bound WSP30 snapshot validation."""
from pathlib import Path
import hashlib
import importlib
import importlib.util
import json
import sys


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse(raw):
    def invalid(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(raw, parse_constant=invalid)


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def regular(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("absolute nonsymlink regular file required")
    return path.read_bytes()


def bound(path, expected):
    raw = regular(path)
    if sha(raw) != expected:
        raise ValueError("bound file identity differs: " + Path(path).name)
    return raw


def module(name, path):
    path = Path(path).resolve(strict=True)
    existing = sys.modules.get(name)
    if existing is not None:
        if not getattr(existing, "__file__", None) or Path(existing.__file__).resolve() != path:
            raise ValueError("imported module shadowing: " + name)
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


def prepare_profile_modules(reference_public):
    # Load only previously observed named numerical modules, not model code.
    allowed = {"numpy._core._multiarray_umath", "scipy.linalg._fblas",
               "scipy.linalg._flapack", "scipy.linalg._matfuncs_expm",
               "scipy.special._ufuncs"}
    entries = reference_public["selected_python_native_modules"]
    if set(entries) != allowed:
        raise ValueError("unexpected numerical profile module set")
    for name, record in entries.items():
        if record.get("status") != "not_loaded":
            importlib.import_module(name)


PUBLIC_PROFILE_KEYS = (
    "python", "numpy", "scipy", "python_executable", "machine", "kernel_release",
    "byteorder", "libc_version", "gnu_libc_version", "cpu", "cpu_affinity_count",
    "selected_python_native_modules", "threadpoolctl_status", "threadpools",
    "numpy_show_runtime_status", "numpy_config_status", "scipy_config_status",
    "numpy_dispatch_status",
)
PRIVATE_PROFILE_KEYS = ("numpy_opt_func_info", "numpy_show_config", "scipy_show_config")


def compare_profile(public, private, expected_public, expected_private):
    """Bind declared profile keys and every previously loaded numerical binary.

    Additional imported libraries are reported. They cannot replace or collide
    with a required basename/hash. This bounded fingerprint is not a proof of
    every floating operation or process setting; actual H/forward gates remain.
    Values are compared in their persisted JSON representation: libc_version,
    for example, is a live tuple and a deserialized list with identical JSON.
    """
    checks = {"public/" + k: canonical(public[k]) == canonical(expected_public[k])
              for k in PUBLIC_PROFILE_KEYS}
    checks.update({"private/" + k: canonical(private[k]) == canonical(expected_private[k])
                   for k in PRIVATE_PROFILE_KEYS})
    old, new = expected_public["loaded_libraries"], public["loaded_libraries"]
    checks["loaded_libraries/status"] = old["status"] == new["status"] == "available"
    previous = {canonical(x) for x in old["files"]}
    observed = {canonical(x) for x in new["files"]}
    checks["loaded_libraries/all_previous_exact_identities_present"] = previous <= observed
    required_names = {x["name"] for x in old["files"]}
    extras = sorted(observed - previous)
    checks["loaded_libraries/no_required_basename_collision"] = not any(
        parse(x)["name"] in required_names for x in extras)
    return dict(all_declared_profile_gates_pass=all(checks.values()), checks=checks,
                missing_previous_identities=[parse(x) for x in sorted(previous - observed)],
                additional_library_identities=[parse(x) for x in extras],
                selected_public_sha256=sha(canonical({k: public[k] for k in PUBLIC_PROFILE_KEYS}).encode()),
                selected_private_sha256=sha(canonical({k: private[k] for k in PRIVATE_PROFILE_KEYS}).encode()),
                fingerprint_is_not_a_bitwise_forward_proof=True,
                additional_libraries_are_not_substitutes=True)
