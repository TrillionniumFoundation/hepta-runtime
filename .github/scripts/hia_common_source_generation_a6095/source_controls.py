"""Nine original PIE Source methods under the prior no-product-effect boundary.

The real tests and product modules come from the complete prepared source.
These real tests parse complete files and explicitly mock original object
reports. They do not invoke the separate SMT class or create a machine proof.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import unittest

SOURCE_IDS = (
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_complete_fixed_object_pie_and_direct_call_bindings',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_explicit_profile_rejects_et_exec_wrong_target_and_mutable_bytes',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_whole_function_symbol_bytes_alias_and_call_encodings_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_load_mapping_page_alias_and_unsupported_segment_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_pt_dynamic_tables_formats_flags_and_bookkeeping_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_relocation_complete_write_extent_type_and_count_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_one_shared_budget_and_original_five_query_plumbing',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_missing_changed_unknown_and_refuted_object_reports_never_approve',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_late_source_drift_and_diagnostic_publication_fail_closed',
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_stable(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o022
                or not 0 <= before.st_size <= limit):
            raise ValueError("fixed input must remain bounded/regular/single-link/non-writable")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    if (len(raw) != before.st_size
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(after, k) for k in fields)
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(path.stat(follow_symlinks=False), k) for k in fields)):
        raise ValueError("fixed input changed during complete read")
    return raw, before


def save(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    with path.open("xb") as stream:
        path.chmod(0o600)
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode or len(sys.argv) != 4 + len(SOURCE_IDS):
        raise ValueError("one isolated, bytecode-free exact Source9 invocation is required")
    source, map_path, evidence = (Path(value) for value in sys.argv[1:4])
    if tuple(sys.argv[4:]) != SOURCE_IDS:
        raise ValueError("the exact original nine Source IDs are required")
    for path in (source, map_path, evidence):
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("canonical fixed Source inputs are required")
    if source in evidence.parents or evidence in source.parents or map_path.parent != evidence:
        raise ValueError("Source evidence must be separate from the complete source export")
    report = {"schema": "hepta.audit.arm64-pie-source9-child.v1", "status": "HOLD",
              "source_ids": list(SOURCE_IDS), "loaded_ids": [], "blocked_effects": [],
              "native_execution": False, "vm_execution": False, "solver_execution": False,
              "cold_execution": False, "target_execution": False,
              "source_scope": "Nine complete PIE Source methods on the actual generated source with original report mocks; no SMT class or solver invocation",
              "bootstrap": {"ctypes_none": 0}}
    error = None
    profile_installed = False
    rows = None
    map_raw = None

    def deny(reason):
        report["blocked_effects"].append(reason)
        raise RuntimeError("SOURCE_ONLY_EFFECT_REFUSED: " + reason)

    def audit(event, args):
        if event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty"}:
            deny(event)
        if event.startswith("socket.") and event not in {"socket.__new__"}:
            deny(event)
        if event == "ctypes.dlopen":
            if args and args[0] is None and report["bootstrap"]["ctypes_none"] == 0:
                report["bootstrap"]["ctypes_none"] += 1
            else:
                deny(event)
        if event == "mmap.__new__":
            deny(event)

    def no_product_calls(frame, event, arg):
        if event != "call":
            return
        module = frame.f_globals.get("__name__", "")
        name = frame.f_code.co_name
        instance = frame.f_locals.get("self")
        if module.startswith("hepta.") and name == "__init__" and instance is not None:
            cls = type(instance).__name__
            if cls.startswith("Native") or cls in {"_Machine", "Executor", "_Theory"}:
                deny(module + "." + cls + "." + name)
        if module == "tools.qualify_hia_selfhost" and name in {"build_seed", "compile_stage", "qualify"}:
            deny(module + "." + name)
        if module == "tools.hia_scalar_record_pipeline_child" and name == "main":
            deny(module + "." + name)
        if module.startswith(("z3", "lean")):
            deny(module + "." + name)

    def loaded_sources():
        observed = {}
        for name, module in list(sys.modules.items()):
            if not name.startswith(("hepta.", "tools.", "tests.")) and name not in {"hepta", "tools", "tests"}:
                continue
            filename = getattr(module, "__file__", None)
            if filename is None:
                continue
            path = Path(filename).resolve(strict=True)
            if not path.is_relative_to(source):
                raise ValueError("loaded product module escaped the complete source: " + name)
            relative = path.relative_to(source).as_posix()
            if relative not in rows:
                raise ValueError("loaded product origin is absent from the fixed map: " + name)
            raw, metadata = read_stable(path, 16 << 20)
            actual = {"path": relative, "mode": "100755" if metadata.st_mode & 0o111 else "100644", **pin(raw)}
            if actual != rows[relative]:
                raise ValueError("loaded source bytes differ from the actual generated map: " + name)
            observed[name] = actual
        return observed

    try:
        map_raw, _ = read_stable(map_path, 2 << 20)
        snapshot = json.loads(map_raw)
        if (set(snapshot) != {"schema", "files", "file_count", "total_bytes"}
                or type(snapshot["files"]) is not list
                or type(snapshot["file_count"]) is not int
                or snapshot["file_count"] != len(snapshot["files"])):
            raise ValueError("closed complete generated source snapshot required")
        rows = {row["path"]: row for row in snapshot["files"]}
        if (len(rows) != snapshot["file_count"]
                or any(set(row) != {"path", "mode", "bytes", "sha256", "git_blob"} for row in rows.values())
                or sum(row["bytes"] for row in rows.values()) != snapshot["total_bytes"]):
            raise ValueError("generated source snapshot membership or totals differ")
        report["generated_map"] = pin(map_raw)
        sys.path.insert(0, str(source))
        sys.addaudithook(audit)
        sys.setprofile(no_product_calls)
        profile_installed = True
        from tools.run_hia_unittest_gate import run_suite
        suite = unittest.defaultTestLoader.loadTestsFromNames(SOURCE_IDS)

        def flatten(value):
            for item in value:
                if isinstance(item, unittest.TestSuite):
                    yield from flatten(item)
                else:
                    yield item.id()

        complete_class = unittest.defaultTestLoader.loadTestsFromName(
            "tests.test_hia_arm64_pie_validation.Arm64PieSourceTests")
        complete_ids = list(flatten(complete_class))
        report["complete_class_ids"] = complete_ids
        if sorted(complete_ids) != sorted(SOURCE_IDS) or len(complete_ids) != 9:
            raise ValueError("the complete nine-method Source class differs")
        loaded = list(flatten(suite))
        report["loaded_ids"] = loaded
        if loaded != list(SOURCE_IDS) or len(set(loaded)) != 9:
            raise ValueError("exact Source9 loader differs")
        before = loaded_sources()
        report["loaded_before"] = save(evidence / "source9-loaded-before.json", before)
        success = run_suite(suite)
        report["gate_success"] = success
        after = loaded_sources()
        report["loaded_after"] = save(evidence / "source9-loaded-after.json", after)
        if any(name not in after or after[name] != row for name, row in before.items()):
            raise ValueError("previously loaded product identity changed across Source9")
        if read_stable(map_path, 2 << 20)[0] != map_raw:
            raise ValueError("generated source snapshot changed during Source9")
        if not success or report["blocked_effects"]:
            raise RuntimeError("the pure Source9 gate did not pass")
        report["status"] = "SOURCE_ONLY_PASS"
    except BaseException as caught:
        error = caught
        report["failure"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        if profile_installed:
            sys.setprofile(None)
        save(evidence / "source9-child-result.json", report)
    if error is not None:
        raise error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
