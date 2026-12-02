"""Run the original batch recipe from its complete, separately pinned source.

The current packer belongs to the current scope/history graph. Batch's original
image contract belongs to an earlier complete recipe. Independent child Python
interpreters keep both import graphs intact, including the old embedded-image
reader, without changing process-global modules used by concurrent recipes.
"""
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
RELATIVE = "tests/hia_native/historical_public58/batch_recipe_source"
SOURCE_BYTES = 11792
SOURCE_SHA256 = "ff3d19eeeaee4459d3fa9ed3769a5d9469069a108b82e554f711ee2246df7ff6"
COMMIT = "f31b7645eaf9b0b41979851d46a16e1e450e1a4b"
TREE = "e173454930ea6b2c5052e499b1b6c318c7605092"
TESTS = frozenset(("test_batch_plan.py", "test_batch_plan_evidence.py",
                  "test_batch_apply.py", "test_batch_apply_contract.py",
                  "test_batch_apply_artifacts.py", "test_batch_apply_evidence.py"))
MODULES = {
    "plan_build": "hia_native_batch_plan_build",
    "plan": "hia_native_batch_plan_qualification",
    "apply_build": "hia_native_batch_apply_build",
    "apply": "hia_native_batch_apply_qualification",
}
CALLS = {
    "plan_build": frozenset(("build_batch_plan", "inspect_bundle")),
    "plan": frozenset(("batch_plan_evidence", "inspect_native", "source_composition")),
    "apply_build": frozenset(("build_batch_apply", "inspect_bundle")),
    "apply": frozenset(("evidence", "json_file", "canonical", "sha", "require",
                        "prepare_original_reference", "original_comparison_evidence")),
}
VALUES = {"plan": frozenset(("FOLDER", "ORIGINALS", "REFERENCE_ROWS")),
          "plan_build": frozenset(("PACKER", "COMPILER")),
          "apply_build": frozenset(("PACKER", "COMPILER"))}


def receipt() -> dict:
    """Read all 52 physical originals; the inventory is itself a fixed input."""
    folder = ROOT / RELATIVE
    if folder.is_symlink() or folder.resolve(strict=True) != folder:
        raise ValueError("original batch recipe root is not a physical directory")
    source = folder / "SOURCE.json"
    if source.is_symlink() or not stat.S_ISREG(source.stat().st_mode):
        raise ValueError("original batch recipe source inventory is not a regular file")
    raw = source.read_bytes()
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("original batch recipe inventory bytes changed")
    document = json.loads(raw)
    files = document["files"]
    if (document.get("schema") != "hepta.runtime.original-batch-source.v1"
            or document.get("original_commit") != COMMIT
            or document.get("original_tree") != TREE or len(files) != 52):
        raise ValueError("original batch recipe source identity changed")
    observed = set()
    for path in folder.rglob("*"):
        if path.is_symlink() or path.resolve(strict=True) != path:
            raise ValueError("original batch recipe contains a redirected path")
        if path.is_file():
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError("original batch recipe contains a nonregular file")
            observed.add(path.relative_to(folder).as_posix())
        elif not path.is_dir():
            raise ValueError("original batch recipe contains a special file")
    if observed != {"SOURCE.json", *files}:
        raise ValueError("original batch recipe physical file inventory changed")
    total = 0
    for name, expected in files.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
            raise ValueError("original batch recipe source name is not relative")
        data = (folder / name).read_bytes()
        actual = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                  "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}
        if actual != expected:
            raise ValueError("original batch recipe source bytes changed: " + name)
        total += len(data)
    return {"schema": "hepta.runtime.original-batch-recipe-custody.v1",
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
        return {"$recipe_path": str(value)}
    if isinstance(value, bytes):
        return {"$recipe_bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, tuple):
        return {"$recipe_tuple": [_encode(item) for item in value]}
    if isinstance(value, list):
        return [_encode(item) for item in value]
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise TypeError("unsupported original batch recipe value: " + type(value).__name__)


def _decode(value):
    if isinstance(value, dict):
        if set(value) == {"$recipe_path"}:
            return Path(value["$recipe_path"])
        if set(value) == {"$recipe_bytes"}:
            return base64.b64decode(value["$recipe_bytes"], validate=True)
        if set(value) == {"$recipe_tuple"}:
            return tuple(_decode(item) for item in value["$recipe_tuple"])
        return {key: _decode(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


def _request(request: dict):
    before = receipt()
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child"]
    process = subprocess.Popen(command, cwd=root(), env=environment(None), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = process.communicate(json.dumps(_encode(request), sort_keys=True).encode(), timeout=180)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
        raise RuntimeError("original batch recipe helper timed out; child group reaped: "
                           + request["module"] + "." + request["name"] + "\n"
                           + stderr.decode("utf-8", "replace"))
    if process.returncode != 0 or stderr:
        raise RuntimeError("original batch recipe helper failed: " + request["module"] + "."
                           + request["name"] + "\n" + stderr.decode("utf-8", "replace"))
    result = json.loads(stdout)
    if result.get("custody") != before or receipt() != before:
        raise ValueError("original batch recipe changed during execution")
    return _decode(result["result"])


def value(module: str, name: str):
    if name not in VALUES.get(module, ()):
        raise ValueError("undeclared original batch constant")
    return _request(dict(operation="value", module=module, name=name))


def call(module: str, name: str, *args, **kwargs):
    if name not in CALLS.get(module, ()):
        raise ValueError("undeclared original batch recipe function")
    return _request(dict(operation="call", module=module, name=name, args=args, kwargs=kwargs))


def plan_evidence(source_root: Path, output: Path, report: dict, completed, *, hepta: Path) -> dict:
    if source_root != root():
        raise ValueError("batch plan evidence selected another source root")
    completions = {name: completed(output, report, name)
                   for name in ("test_batch_plan.py", "test_batch_plan_evidence.py")}
    return _request(dict(operation="plan_evidence", module="plan", name="batch_plan_evidence",
                         source_root=source_root, output=output, report=report,
                         completions=completions, hepta=hepta))


class ApplyQualification:
    """The original apply reader API, executed in its own fixed import graph."""
    def __getattr__(self, name):
        if name not in CALLS["apply"]:
            raise AttributeError(name)
        def invoke(*args, **kwargs):
            return call("apply", name, *args, **kwargs)
        return invoke


apply_qualification = ApplyQualification()


def _child() -> None:
    sys.dont_write_bytecode = True
    before = receipt()
    request = _decode(json.loads(sys.stdin.buffer.read()))
    module_name, name = request["module"], request["name"]
    if module_name not in MODULES:
        raise ValueError("undeclared original batch module")
    source_root = root()
    sys.path.insert(0, str(source_root / "scripts"))
    module = importlib.import_module(MODULES[module_name])
    if Path(module.__file__).resolve(strict=True) != source_root / "scripts" / (MODULES[module_name] + ".py"):
        raise ValueError("original batch module import resolved outside its fixed source")
    if request["operation"] == "value" and name in VALUES.get(module_name, ()):
        result = getattr(module, name)
    elif request["operation"] == "call" and name in CALLS[module_name]:
        result = getattr(module, name)(*request["args"], **request["kwargs"])
    elif (request["operation"] == "plan_evidence" and module_name == "plan"
          and name == "batch_plan_evidence" and request["source_root"] == source_root):
        def completed(output, report, test):
            if output != request["output"] or report != request["report"]:
                raise ValueError("original batch reader requested another completed process")
            return request["completions"][test]
        result = module.batch_plan_evidence(source_root, request["output"], request["report"],
                                            completed, hepta=request["hepta"])
    else:
        raise ValueError("undeclared original batch recipe request")
    if receipt() != before:
        raise ValueError("original batch source changed in the child interpreter")
    sys.stdout.write(json.dumps({"custody": before, "result": _encode(result)}, sort_keys=True) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--child"]:
        raise SystemExit("this module exposes only the source-bound internal recipe transport")
    _child()
