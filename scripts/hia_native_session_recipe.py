"""Run the original Session recipe without mixing current packer imports."""
from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = "tests/hia_native/historical_public58/session_recipe_source"
SOURCE_BYTES = 7537
SOURCE_SHA256 = "8a7a4e3b620069ae2ba4183daff7e5d15ddbb4bd86845d91dfcec7fbda98e881"
COMMIT = "c04b0d36caeb7f20ca5aefd998cc090aa4d4e624"
TREE = "838d71ea688f2cdcbb3dc6d8524e4f7fb89738a1"
SOURCE_COUNT = 22
TESTS = frozenset(("test_session_workdir.py", "test_session_evidence.py"))
ORIGINAL_TEST = "session-workdir-rust-compare"
MODULES = {"build": "hia_native_session_build", "qualification": "hia_native_session_qualification"}
CALLS = {
    "build": frozenset(("build_session",)),
    "qualification": frozenset(("test_commands", "build_evidence", "original_command")),
}


def receipt() -> dict:
    """Verify every retained byte against the original Git source inventory."""
    folder = ROOT / RELATIVE
    if folder.is_symlink() or folder.resolve(strict=True) != folder:
        raise ValueError("original Session recipe root is not a physical directory")
    inventory = folder / "SOURCE.json"
    if inventory.is_symlink() or not stat.S_ISREG(inventory.stat().st_mode):
        raise ValueError("original Session inventory is not a regular file")
    raw = inventory.read_bytes()
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("original Session inventory bytes changed")
    document = json.loads(raw)
    files = document["files"]
    if (document.get("schema") != "hepta.runtime.original-session-source.v1"
            or document.get("original_commit") != COMMIT
            or document.get("original_tree") != TREE or len(files) != SOURCE_COUNT):
        raise ValueError("original Session source identity changed")
    observed = set()
    for path in folder.rglob("*"):
        if path.is_symlink() or path.resolve(strict=True) != path:
            raise ValueError("original Session recipe contains a redirected path")
        if path.is_file():
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError("original Session recipe contains a nonregular file")
            observed.add(path.relative_to(folder).as_posix())
        elif not path.is_dir():
            raise ValueError("original Session recipe contains a special file")
    if observed != {"SOURCE.json", *files}:
        raise ValueError("original Session recipe file inventory changed")
    total = 0
    for name, expected in files.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
            raise ValueError("original Session source name is not relative")
        data = (folder / name).read_bytes()
        actual = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                  "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}
        if actual != expected:
            raise ValueError("original Session source bytes changed: " + name)
        total += len(data)
    return {"schema": "hepta.runtime.original-session-recipe-custody.v1",
            "source_root": RELATIVE, "original_commit": COMMIT, "original_tree": TREE,
            "inventory_bytes": SOURCE_BYTES, "inventory_sha256": SOURCE_SHA256,
            "files": files, "source_bytes": total, "physical_file_count": len(observed),
            "all_source_and_git_blob_bytes_verified": True,
            "current_runtime_packer_replaced": False}


def root() -> Path:
    receipt()
    return ROOT / RELATIVE


def environment(inherited: dict | None) -> dict:
    result = dict(os.environ if inherited is None else inherited)
    source = str(root())
    result.update(HIA_REFERENCE_RUNTIME=source, HIA_RUNTIME_REPO=source)
    return result


def _encode(value):
    if isinstance(value, Path):
        return {"$session_path": str(value)}
    if isinstance(value, bytes):
        return {"$session_bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, tuple):
        return {"$session_tuple": [_encode(item) for item in value]}
    if isinstance(value, list):
        return [_encode(item) for item in value]
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise TypeError("unsupported original Session recipe value: " + type(value).__name__)


def _decode(value):
    if isinstance(value, dict):
        if set(value) == {"$session_path"}:
            return Path(value["$session_path"])
        if set(value) == {"$session_bytes"}:
            return base64.b64decode(value["$session_bytes"], validate=True)
        if set(value) == {"$session_tuple"}:
            return tuple(_decode(item) for item in value["$session_tuple"])
        return {key: _decode(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


def _request(request: dict):
    before = receipt()
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child"]
    process = subprocess.Popen(command, cwd=root(), env=environment(None), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    # Keep the original build's per-process deadlines; add no aggregate build deadline.
    timeout = None if request.get("module") == "build" else 180
    try:
        stdout, stderr = process.communicate(json.dumps(_encode(request), sort_keys=True).encode(), timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
        raise RuntimeError("original Session recipe helper timed out; child group reaped: "
                           + request["name"] + "\n" + stderr.decode("utf-8", "replace"))
    if process.returncode != 0 or stderr:
        raise RuntimeError("original Session recipe helper failed: " + request["name"]
                           + "\n" + stderr.decode("utf-8", "replace"))
    result = json.loads(stdout)
    if result.get("custody") != before or receipt() != before:
        raise ValueError("original Session recipe changed during execution")
    return _decode(result["result"])


def _source(source_root: Path) -> Path:
    if source_root.resolve(strict=True) != ROOT:
        raise ValueError("Session routing selected another current source root")
    return root()


def build_session(hepta: Path, build_root: Path, *, source_root: Path = ROOT,
                  reference_root: Path = ROOT) -> Path:
    selected = _source(source_root)
    _source(reference_root)
    return _request(dict(operation="call", module="build", name="build_session",
                         args=(hepta, build_root), kwargs=dict(source_root=selected, reference_root=selected)))


def test_commands(source_root: Path, output: Path, report: dict):
    selected = _source(source_root)
    return _request(dict(operation="call", module="qualification", name="test_commands",
                         args=(selected, output, report), kwargs={}))


def _evidence_request(name, source_root, output, report, completed, *, rustc=None):
    selected = _source(source_root)
    if report.get("session_recipe_source") != receipt():
        raise ValueError("registered Session recipe source differs")
    names = sorted(TESTS) if name == "qualification_evidence" else (ORIGINAL_TEST,)
    completions = {test: completed(output, report, test) for test in names}
    return _request(dict(operation="completed", module="qualification", name=name,
                         source_root=selected, output=output, report=report,
                         completions=completions, rustc=rustc))


def qualification_evidence(source_root, output, report, completed):
    return _evidence_request("qualification_evidence", source_root, output, report, completed)


def retained_original(source_root, output, report, rustc, completed):
    return _evidence_request("retained_original", source_root, output, report, completed, rustc=rustc)


def compare_original(source_root, output, report, rustc, completed, record_check, env):
    before = qualification_evidence(source_root, output, report, completed)
    if before != report["session_evidence"]:
        raise ValueError("native Session evidence changed before reference")
    command = _request(dict(operation="call", module="qualification", name="original_command",
                            args=(_source(source_root), output, rustc), kwargs={}))
    record_check(output, report, name=ORIGINAL_TEST, command=command,
                 env=environment(env), timeout=180)
    result = retained_original(source_root, output, report, rustc, completed)
    if qualification_evidence(source_root, output, report, completed) != before:
        raise ValueError("native Session evidence changed during reference")
    return result


def _child() -> None:
    sys.dont_write_bytecode = True
    before = receipt()
    request = _decode(json.loads(sys.stdin.buffer.read()))
    module_name, name = request["module"], request["name"]
    if module_name not in MODULES:
        raise ValueError("undeclared original Session module")
    source_root = root()
    sys.path.insert(0, str(source_root / "scripts"))
    module = importlib.import_module(MODULES[module_name])
    if Path(module.__file__).resolve(strict=True) != source_root / "scripts" / (MODULES[module_name] + ".py"):
        raise ValueError("original Session import resolved outside its fixed source")
    if request["operation"] == "call" and name in CALLS.get(module_name, ()):
        result = getattr(module, name)(*request["args"], **request["kwargs"])
    elif (request["operation"] == "completed" and module_name == "qualification"
          and name in ("qualification_evidence", "retained_original")
          and request["source_root"] == source_root):
        def completed(output, report, test):
            if output != request["output"] or report != request["report"]:
                raise ValueError("original Session reader requested another completed process")
            return request["completions"][test]
        if name == "qualification_evidence":
            result = module.qualification_evidence(source_root, request["output"], request["report"], completed)
        else:
            result = module.retained_original(source_root, request["output"], request["report"],
                                               request["rustc"], completed)
    else:
        raise ValueError("undeclared original Session recipe request")
    if receipt() != before:
        raise ValueError("original Session source changed in the child interpreter")
    sys.stdout.write(json.dumps({"custody": before, "result": _encode(result)}, sort_keys=True) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--child"]:
        raise SystemExit("this module exposes only the source-bound internal recipe transport")
    _child()

