"""Execute c736 Batch qualifications in their complete original source domain.

The active public271 graph, existing public58 recipe, and this public71 source
domain have distinct manifests and receipts. Original test bodies, SDK readers,
source pins, and every per-process qualification deadline remain unchanged.
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import math
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_batch_public_source as source

ROOT = Path(__file__).resolve().parents[1]
FOLDER = "batch-retained-c736"
LOCAL = ("test_batch_call_native.py", "test_batch_call_packing.py",
         "test_batch_call_async.py")
PUBLIC = ("test_batch_public.py", "test_batch_public_evidence.py")
TESTS = LOCAL + PUBLIC
OPERATIONS = frozenset(("build", "native_test", "native_evidence", "retirement",
                        "original", "retained_original", "metadata_test"))
METADATA_TESTS = frozenset((
    "test_public_filesystem_registration_keeps_real_pair_and_original_stages",
    "test_public_source_manifest_complete_batch_import_contract"))
OWN_SOURCES = ("scripts/hia_native_batch_source_recipe.py",
               "scripts/hia_native_batch_public_source.py",
               source.RELATIVE + "/SOURCE.json",
               source.RELATIVE + "/source.tar.gz",
               "native/batch_local_call.hepta")


def require(value, message):
    if not value:
        raise ValueError("retained Batch source domain: " + message)


def write_new(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = source.canonical(value)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
    finally:
        os.close(descriptor)


def read_object(path):
    return source.decode(source.regular_bytes(path))


def current_identity(report):
    import qualify_hia_runtime_native as current
    require(Path(current.__file__).resolve() == ROOT / "scripts/qualify_hia_runtime_native.py",
            "current qualifier import escaped its source root")
    observed = current.sources()
    require(observed == report["source_sha256"], "complete current source closure changed")
    require(set(OWN_SOURCES) <= observed.keys(), "source domain inputs absent from current closure")
    modes = {}
    for name in observed:
        source.relative_name(name)
        path = ROOT / name
        require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
                "current source path redirected: " + name)
        modes[name] = format(stat.S_IMODE(path.lstat().st_mode), "04o")
    return {"source_sha256": observed, "source_modes": modes}


def paths(output):
    output = source.physical_directory(output)
    base = output / FOLDER
    return base, base / source.VIEW, base / "run"


def establish(output, report, *, create=False):
    base, view, run = paths(output)
    identity = current_identity(report)
    if create and not os.path.lexists(base):
        base.mkdir(mode=0o700)
        source.materialize(base)
        run.mkdir(mode=0o700)
        alias = source.regular_bytes(ROOT / "native/batch_local_call.hepta", mode=0o644)
        original = source.regular_bytes(view / "native/batch_call.hepta", mode=0o644)
        require(alias == original, "current local Batch source differs from its complete original")
        write_new(base / "BINDING.json", {
            "schema": "hepta.runtime.retained-batch-source-binding.v1",
            "current_source_root": str(ROOT), "execution_output_root": str(Path(output).absolute()),
            "original_source": source.receipt(), **identity,
            "local_source": {"current": "native/batch_local_call.hepta",
                             "original": "native/batch_call.hepta",
                             "bytes": len(alias), "sha256": source.digest(alias), "mode": "100644"},
            "current_public271_qualified": False, "original_public58_replaced": False,
            "whole_runtime_replaced": False})
    source.physical_directory(base)
    source.physical_directory(run)
    custody = source.verify_materialized(view)
    binding = read_object(base / "BINDING.json")
    require(binding.get("schema") == "hepta.runtime.retained-batch-source-binding.v1" and
            binding["original_source"] == custody and
            {key: binding[key] for key in identity} == identity and
            binding["current_public271_qualified"] is False and
            binding["original_public58_replaced"] is False and
            binding["whole_runtime_replaced"] is False, "complete current/original source binding changed")
    require(binding["local_source"].get("current") == "native/batch_local_call.hepta" and
            binding["local_source"].get("original") == "native/batch_call.hepta",
            "local Batch source names changed")
    alias = source.regular_bytes(ROOT / binding["local_source"]["current"], mode=0o644)
    original = source.regular_bytes(view / binding["local_source"]["original"], mode=0o644)
    require(alias == original and binding["local_source"] == {
        "current": "native/batch_local_call.hepta", "original": "native/batch_call.hepta",
        "bytes": len(alias), "sha256": source.digest(alias), "mode": "100644"},
        "local Batch source alias changed")
    return base, view, run, binding


def _request(output, report, operation, domain, **arguments):
    require(operation in OPERATIONS and domain in ("local", "public"), "undeclared recipe operation")
    base, view, run, binding = establish(output, report, create=operation == "build")
    request = {"operation": operation, "domain": domain, "output": str(Path(output).absolute()),
               "current_source": current_identity(report), "arguments": arguments}
    # An original qualification executes up to three original 180-second
    # processes plus its independent retained reader. Their limits stay 180.
    deadline = 4 * 180 if operation == "original" else 180
    env = {key: value for key, value in os.environ.items() if not key.startswith("HIA_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child"]
    process = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = process.communicate(source.canonical(request), timeout=deadline)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise RuntimeError("retained Batch helper exceeded its process container; group killed and reaped")
    require(process.returncode == 0 and stderr == b"",
            "original " + domain + " " + operation + " failed: " + stderr.decode("utf-8", "replace"))
    returned = source.decode(stdout)
    require(returned["binding"] == binding and returned["source_custody"] == source.verify_materialized(view),
            "complete source changed during recipe execution")
    require(establish(output, report)[3] == binding, "current source changed during recipe execution")
    return returned["value"]


def build_call(hepta, output, *, source_root, source_sha256):
    require(Path(source_root).resolve() == ROOT, "local build selected another current source")
    report = {"source_sha256": source_sha256}
    value = _request(output, report, "build", "local", hepta=str(Path(hepta).resolve()))
    path = Path(output) / value["manifest"]
    require(source.digest(source.regular_bytes(path)) == value["sha256"], "built local manifest changed")
    return path


def build_public(hepta, output, report):
    return _request(output, report, "build", "public", hepta=str(Path(hepta).resolve()))


def environment(root, output, report):
    require(Path(root).resolve() == ROOT, "native environment selected another current source")
    establish(output, report)
    return {"HIA_BATCH_SOURCE_OUTPUT": str(Path(output).absolute())}


def test_commands(root, output, report):
    require(Path(root).resolve() == ROOT, "native commands selected another current source")
    establish(output, report)
    return {name: [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                   "--native-test", name, "--output", str(Path(output).absolute())]
            for name in TESTS}


def wrapper_checks(output, report, domain, completed=None):
    _, _, _, binding = establish(output, report)
    identity = {key: binding[key] for key in ("source_sha256", "source_modes")}
    input_sha = source.digest(source.canonical(identity))
    result = {}
    for name in LOCAL if domain == "local" else PUBLIC:
        rows = [row for row in report["checks"] if row["name"] == name]
        require(len(rows) == 1, "missing or duplicated actual current wrapper")
        row = rows[0]
        summary = row.get("summary")
        require(type(summary) is dict and set(summary) == {
            "schema", "status", "domain", "test", "python_executable", "execution_source_root",
            "execution_output_root", "original_source", "current_input_sha256",
            "original_summary", "errors", "failures", "skipped"},
            "source-bound wrapper summary fields differ")
        require(summary["schema"] == "hepta.runtime.retained-batch-native-wrapper.v1" and
                summary["status"] == "PASS" and summary["domain"] == domain and summary["test"] == name and
                summary["original_source"] == binding["original_source"] and
                summary["current_input_sha256"] == input_sha and
                all(summary[key] == 0 for key in ("errors", "failures", "skipped")),
                "source-bound wrapper identity or outcome differs")
        roots = [summary["execution_source_root"], summary["execution_output_root"],
                 summary["python_executable"]]
        require(all(type(name) is str and Path(name).is_absolute() and
                    Path(name).as_posix() == name and ".." not in Path(name).parts for name in roots),
                "wrapper execution origins are not exact absolute paths")
        expected = [summary["python_executable"], "-I", "-B",
                    str(Path(roots[0]) / "scripts/hia_native_batch_source_recipe.py"),
                    "--native-test", name, "--output", roots[1]]
        require(row["command"] == expected and row["cwd"] == roots[0] and
                type(row["pid"]) is int and row["pid"] > 0 and
                row["phase"] == "native_components" and row["exit_code"] == 0 and
                type(row["exit_code"]) is int and row["timed_out"] is False and
                row["timeout_seconds"] == 180 and not row.get("start_error") and
                type(row["elapsed_seconds"]) in (int, float) and
                math.isfinite(row["elapsed_seconds"]) and 0 < row["elapsed_seconds"] <= 180,
                "actual current wrapper gate differs")
        parent = Path(output) / report.get("check_artifact_directories", {}).get(name, ".")
        require(parent.resolve(strict=True).is_relative_to(Path(output).resolve()), "wrapper stream escaped output")
        for stream in ("stdout", "stderr"):
            path = parent / (name + "." + stream)
            raw = source.regular_bytes(path)
            require(len(raw) == row[stream + "_bytes"] and source.digest(raw) == row[stream + "_sha256"],
                    "complete actual wrapper stream changed")
            require(source.decode(raw) == summary if stream == "stdout" else raw == b"",
                    "actual wrapper summary differs")
            result[path.relative_to(output).as_posix()] = source.digest(raw)
        original = summary["original_summary"]
        require(original.get("status") == "PASS" and
                all(original.get(key) == 0 for key in ("errors", "failures", "skipped")),
                "original method did not complete")
        if completed is not None:
            require(list(completed(output, report, name)) == [row, summary],
                    "current completed-process reader differs")
    return result

def wrap(output, report, domain, value, *, completed=None, original=False):
    base, view, run, binding = establish(output, report)
    artifacts = {str((run / source.relative_name(name)).relative_to(output)): digest
                 for name, digest in value["artifact_sha256"].items()}
    receipt_paths = [base / (domain + "-build-report.json")]
    receipt_paths.extend(base / "native-check-reports" / (name + ".json")
                         for name in (LOCAL if domain == "local" else PUBLIC))
    if original:
        receipt_paths.append(base / (domain + "-original-report.json"))
        receipt_paths.extend(sorted((base / (domain + "-original-check-reports")).glob("*.json")))
    for path in receipt_paths:
        artifacts[path.relative_to(output).as_posix()] = source.digest(source.regular_bytes(path))
    artifacts.update(wrapper_checks(output, report, domain, completed))
    files = read_object(ROOT / source.RELATIVE / "SOURCE.json")["files"]
    artifacts.update({(view / name).relative_to(output).as_posix(): row["sha256"]
                      for name, row in files.items()})
    artifacts[(base / "BINDING.json").relative_to(output).as_posix()] = source.digest(
        source.regular_bytes(base / "BINDING.json"))
    return {"schema": "hepta.runtime.retained-batch-" + domain + ("-original.v1" if original else "-native.v1"),
            "status": "PASS", "original_source": binding["original_source"],
            "retained_evidence": value, "source_sha256": report["source_sha256"],
            "artifact_sha256": dict(sorted(artifacts.items())),
            "fresh_original_comparison_complete": original,
            "current_public271_qualified": False, "original_public58_replaced": False,
            "whole_runtime_replaced": False, "production_activated": False}


def native_evidence(root, output, report, completed=None, *, domain):
    require(Path(root).resolve() == ROOT, "native reader selected another current source")
    value = _request(output, report, "native_evidence", domain)
    return wrap(output, report, domain, value, completed=completed)


def fixture_retirement(root, output, report, completed=None, *, create=False, native=None):
    admitted = native_evidence(root, output, report, completed, domain="local")
    if native is not None:
        require(native == admitted, "current local native evidence changed before retirement")
    value = _request(output, report, "retirement", "local", create=create)
    return wrap(output, report, "local", value, completed=completed)


def execute_original(root, output, report, rustc, *, domain, record_check=None,
                     completed=None, qualification_env=None):
    require(Path(root).resolve() == ROOT, "original execution selected another current source")
    admitted = native_evidence(root, output, report, completed, domain=domain)
    require(admitted == report["batch_" + ("call" if domain == "local" else "public") + "_evidence"],
            "current source-bound native evidence changed before original")
    value = _request(output, report, "original", domain, rustc=str(Path(rustc).absolute()),
                     rust_compiler=report["rust_compiler"])
    return wrap(output, report, domain, value, completed=completed, original=True)


def retained_original(root, output, report, completed=None, *, domain):
    require(Path(root).resolve() == ROOT, "original reader selected another current source")
    value = _request(output, report, "retained_original", domain)
    return wrap(output, report, domain, value, completed=completed, original=True)



def local_native_evidence(root, output, report, completed=None):
    return native_evidence(root, output, report, completed, domain="local")


def public_native_evidence(root, output, report, completed=None):
    return native_evidence(root, output, report, completed, domain="public")


def local_retained_original(root, output, report, completed=None):
    return retained_original(root, output, report, completed, domain="local")


def public_retained_original(root, output, report, completed=None):
    return retained_original(root, output, report, completed, domain="public")


def metadata_test(output, report, name):
    require(name in METADATA_TESTS, "undeclared retained metadata method")
    establish(output, report, create=True)
    return _request(output, report, "metadata_test", "public", test=name)


def _child():
    sys.dont_write_bytecode = True
    request = source.decode(sys.stdin.buffer.read())
    require(set(request) == {"operation", "domain", "output", "current_source", "arguments"},
            "child request fields differ")
    operation, domain = request["operation"], request["domain"]
    require(operation in OPERATIONS and domain in ("local", "public"), "undeclared child operation")
    expected_arguments = {"build": {"hepta"}, "native_test": {"test"},
                          "native_evidence": set(), "retirement": {"create"},
                          "original": {"rustc", "rust_compiler"}, "retained_original": set(),
                          "metadata_test": {"test"}}
    arguments = request["arguments"]
    require(set(arguments) == expected_arguments[operation], "child operation inputs differ")
    current_report = {"source_sha256": request["current_source"]["source_sha256"]}
    require(current_identity(current_report) == request["current_source"], "current child source input changed")
    base, view, run, binding = establish(request["output"], current_report)
    for name in tuple(sys.modules):
        module = sys.modules[name]
        filename = getattr(module, "__file__", None)
        if filename and Path(filename).is_relative_to(ROOT) and name not in (
                __name__, "hia_native_batch_public_source"):
            del sys.modules[name]
    sys.path = [str(view / "scripts")] + [
        p for p in sys.path if not Path(p).is_relative_to(ROOT)]
    q = importlib.import_module("qualify_hia_runtime_native")
    require(Path(q.__file__).resolve() == view / "scripts/qualify_hia_runtime_native.py",
            "original qualifier import escaped complete source")
    pipeline = importlib.import_module(
        "hia_native_batch_" + ("call" if domain == "local" else "public") + "_pipeline")
    before = source.verify_materialized(view)
    original_files = read_object(ROOT / source.RELATIVE / "SOURCE.json")["files"]
    expected_sources = {name: row["sha256"] for name, row in original_files.items()}
    require(q.sources() == expected_sources, "original qualifier complete source inventory differs")
    build_report_path = base / (domain + "-build-report.json")
    native_names = LOCAL if domain == "local" else PUBLIC
    original_report_path = base / (domain + "-original-report.json")

    def load_native_report(*, complete=False):
        report = read_object(build_report_path)
        require(report["source_sha256"] == expected_sources, "retained build source inventory changed")
        checks = []
        for name in native_names:
            path = base / "native-check-reports" / (name + ".json")
            if not path.exists():
                require(not complete, "an original native process has no complete receipt")
                continue
            piece = read_object(path)
            require(piece["source_sha256"] == expected_sources and
                    piece["modules"] == report["modules"] and len(piece["checks"]) == 1 and
                    piece["checks"][0]["name"] == name and piece["phase"] == "native_components",
                    "native process receipt selected another original source or graph")
            checks.extend(piece["checks"])
        report["checks"] = checks
        return report

    if operation == "metadata_test":
        name = arguments["test"]
        require(name in METADATA_TESTS, "undeclared original metadata method")
        import unittest
        import io
        path = view / "tests/hia_native/test_qualification_reporting.py"
        spec = importlib.util.spec_from_file_location("retained_public71_reporting_test", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        classes = [item for item in vars(module).values() if isinstance(item, type) and
                   issubclass(item, unittest.TestCase) and hasattr(item, name)]
        require(len(classes) == 1, "original metadata method owner changed")
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
            unittest.TestSuite((classes[0](name),)))
        require(result.testsRun == 1 and result.wasSuccessful() and not result.skipped,
                "original public71 metadata method failed: " + stream.getvalue())
        value = {"status": "PASS", "tests": 1, "errors": 0, "failures": 0, "skipped": 0}
    elif operation == "build":
        require(not build_report_path.exists(), "original domain build already attempted")
        hepta = Path(arguments["hepta"])
        report = q.initial_report(hepta)
        report.update(phase="native_components", source_sha256=expected_sources, modules={},
                      scope="unchanged c736 " + domain + " Batch domain only",
                      checkout_head=source.COMMIT)
        if domain == "local":
            manifest = pipeline.build(hepta, run, source_root=view, source_sha256=expected_sources)
            spec = next(item for item in q.MODULES if item["key"] == "batch_call")
            report["modules"]["batch_call"] = {"manifest": str(manifest.relative_to(run)),
                "sha256": q.sha(manifest), "source": spec["source"], "builder": spec["builder"]}
            value = {"manifest": str(manifest.relative_to(Path(request["output"]))), "sha256": q.sha(manifest)}
        else:
            builder = importlib.import_module("hia_native_runtime_mcp_build")
            import shutil
            bootstrap = Path(request["output"]) / "build/bootstrap"
            for key, private in (("runtime_mcp", False), ("filesystem_public", True)):
                nested = run / "build" / ("filesystem-public-bundle" if private else "runtime_mcp-bundle")
                shutil.copytree(bootstrap, nested / "bootstrap")
                if private:
                    public = read_object(run / report["modules"]["runtime_mcp"]["manifest"])
                    members = {row["name"]: Path(row["manifest"]) for row in public["members"]}
                    manifest = builder.build_runtime_mcp(hepta, nested, source_root=view,
                                                        manifests=members, private_fixture=True)
                else:
                    manifest = builder.build_runtime_mcp(hepta, nested, source_root=view)
                spec = next(item for item in q.MODULES if item["key"] == key)
                report["modules"][key] = {"manifest": str(manifest.relative_to(run)),
                    "sha256": q.sha(manifest), "source": spec["source"], "builder": spec["builder"]}
            value = report["modules"]
        write_new(build_report_path, report)
    elif operation == "native_test":
        name = arguments["test"]
        require(name in native_names, "test selected another domain")
        report = read_object(build_report_path)
        require(report["checks"] == [] and report["source_sha256"] == expected_sources,
                "prepared original report has been altered")
        check_path = base / "native-check-reports" / (name + ".json")
        require(not check_path.exists(), "original native test already attempted")
        if domain == "local":
            command = [sys.executable, "-I", "-B", str(view / "tests/hia_native" / name)]
            env = q.qualification_env()
            env.update(pipeline.environment(view, run, report))
        else:
            import shutil
            strace = shutil.which("strace")
            require(strace is not None, "original public syscall observer unavailable")
            command = pipeline.test_commands(view, run, report, strace=str(Path(strace).resolve()))[name]
            env = q.qualification_env()
        check_path.parent.mkdir(parents=True, exist_ok=True)
        q.record_check(run, report, name=name, command=command, timeout=180, env=env,
                       report_path=check_path, record_identity=True)
        value = report["checks"][-1]["summary"]
    elif operation == "native_evidence":
        report = load_native_report(complete=True)
        value = pipeline.native_evidence(view, run, report, q.completed_test_summary)
    elif operation == "retirement":
        require(domain == "local", "retirement selected another domain")
        report = load_native_report(complete=True)
        native = pipeline.native_evidence(view, run, report, q.completed_test_summary)
        value = pipeline.fixture_retirement(view, run, report, q.completed_test_summary,
                                            create=arguments["create"], native=native)
    elif operation == "original":
        require(not original_report_path.exists(), "original recipe already attempted")
        report = load_native_report(complete=True)
        native = pipeline.native_evidence(view, run, report, q.completed_test_summary)
        report["batch_" + ("call" if domain == "local" else "public") + "_evidence"] = native
        if domain == "local":
            report["batch_call_fixture_retirement"] = pipeline.fixture_retirement(
                view, run, report, q.completed_test_summary, native=native)
        report["phase"] = "original_rust_comparison"
        report["rust_compiler"] = arguments["rust_compiler"]
        rustc = Path(arguments["rustc"])
        require(report["rust_compiler"]["invocation_path"] == str(rustc) and
                report["rust_compiler"]["invocation_executable_sha256"] == q.sha(rustc),
                "selected actual Rust executable differs")
        check_folder = base / (domain + "-original-check-reports")
        check_folder.mkdir(mode=0o700)
        def record_check(*args, **kwargs):
            name = kwargs["name"]
            require("/" not in name and name not in (".", ".."), "original check name escaped output")
            path = check_folder / (name + ".json")
            require(not path.exists(), "original process already attempted")
            kwargs["report_path"] = path
            return q.record_check(*args, **kwargs)
        try:
            value = pipeline.execute_original(view, run, report, rustc,
                record_check=record_check, completed=q.completed_test_summary,
                qualification_env=q.qualification_env)
            report["original_rust_comparisons"] = {domain: value}
        finally:
            write_new(original_report_path, report)
    elif operation == "retained_original":
        report = read_object(original_report_path)
        require(report["source_sha256"] == expected_sources, "retained original source changed")
        value = pipeline.retained_original(view, run, report, q.completed_test_summary)
        require(value == report["original_rust_comparisons"][domain],
                "complete retained original qualification changed")
    else:
        raise ValueError("unimplemented original Batch operation")
    require(q.sources() == expected_sources and source.verify_materialized(view) == before,
            "complete original source changed during execution")
    sys.stdout.write(source.canonical({"binding": binding, "source_custody": before, "value": value}).decode())


def main():
    if sys.argv[1:] == ["--child"]:
        _child()
        return
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--native-test", choices=TESTS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    base, _, _ = paths(args.output)
    binding = read_object(base / "BINDING.json")
    domain = "local" if args.native_test in LOCAL else "public"
    value = _request(args.output, {"source_sha256": binding["source_sha256"]},
                     "native_test", domain, test=args.native_test)
    require(value.get("status") == "PASS" and
            all(value.get(key) == 0 for key in ("errors", "failures", "skipped")),
            "original native method did not complete")
    identity = {key: binding[key] for key in ("source_sha256", "source_modes")}
    envelope = {
        "schema": "hepta.runtime.retained-batch-native-wrapper.v1", "status": "PASS",
        "domain": domain, "test": args.native_test, "python_executable": sys.executable,
        "execution_source_root": str(ROOT), "execution_output_root": str(args.output.absolute()),
        "original_source": binding["original_source"],
        "current_input_sha256": source.digest(source.canonical(identity)),
        "original_summary": value, "errors": 0, "failures": 0, "skipped": 0}
    print(json.dumps(envelope, sort_keys=True))


if __name__ == "__main__":
    main()
