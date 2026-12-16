# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only source recovery from one already verified complete local ZIP."""
import hashlib
import sys
from pathlib import Path
_RAW_COMMON = Path(__file__).resolve().with_name("control_common.py").read_bytes()
if len(_RAW_COMMON) != 15829 or hashlib.sha256(_RAW_COMMON).hexdigest() != "7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab":
    raise RuntimeError("EXACT_REUSED_COMMON")
exec(compile(_RAW_COMMON, str(Path(__file__).with_name("control_common.py")), "exec"), globals())
import shutil
import zipfile

def stopped(number, _frame):
    raise TimeoutError("CLEAN_STAGE_SIGNAL:" + str(number))

def sealed_controls(here):
    _, raw = identity(here / "CONTROL_SEAL.json", 65536, data=True)
    value = parse(raw)
    need(value["schema"] == "wsp-f64-mcp-controls.v1" and
         set(value["files"]) == {"control_common.py", "stage_source.py", "qualify_clean.py", "CONFIG.json"},
         "EXACT_CONTROL_MEMBERS")
    for name, wanted in value["files"].items():
        identity(here / name, 262144, wanted)
    return pin(raw)

def normalized(name):
    need(type(name) is str and len(name.encode()) <= 1024 and
         not name.startswith("/") and "\\" not in name and "\x00" not in name and
         all(part not in ("", ".", "..") for part in name.split("/")), "EXACT_ARCHIVE_RELATIVE_PATH")
    return Path(name)

def new_member(destination, raw, executable):
    need(type(raw) is bytes and len(raw) <= 67108864, "SOURCE_MEMBER_CAP")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    need(destination.parent.resolve() == destination.parent, "REAL_NEW_PARENT")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o700 if executable else 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(descriptor, view)
            need(count > 0, "MEMBER_WRITE")
            view = view[count:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    syncdir(destination.parent)
    identity(destination, 67108864, pin(raw))

def metadata_binding(cfg):
    old = cfg["previous_qualification"]
    result = bounded_json(old["result"], 1048576)
    complete = bounded_json(old["complete"], 1048576)
    need(complete["RESULTS"] == old["result"] and
         complete["status"] == result["status"] == "PASS_SAME27_BUILD_FMT_STRICT_CLIPPY" and
         result["failure"] is None and result["tests_executed"] == result["tests_passed"] == 27 and
         all(result[key] == 0 for key in ("fmt_exit", "clippy_exit", "build_test_exit", "operator_build_exit")) and
         result["all_descendants_reaped"] is True and
         result["new_source_snapshot"] == old["source_snapshot"] == cfg["qualified_base_snapshot"],
         "ORIGINAL_QUALIFIED27_BASE")
    terminal = old["terminal"]
    need(terminal["host"] == "ai395" and terminal["state"] == "succeeded" and
         type(terminal["exit_code"]) is int and terminal["exit_code"] == 0 and
         all(terminal[key] is True for key in ("terminal_publication_confirmed", "output_complete", "output_durable")),
         "ROOT_ORIGINAL_QUALIFICATION_TERMINAL")
    return old["result"]


def main():
    here = Path(__file__).resolve().parent
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "CONFIG_DIGEST")
    cfg = bounded_json({"path": str(here / "CONFIG.json"), "sha256": sys.argv[1]}, 262144)
    need(cfg["schema"] == "wsp-f64-mcp-boundary-build-config.v1" and cfg["status"] == "BOUND_NOT_RUN", "CONFIG_SCHEMA")
    root = Path(cfg["task_root"])
    need(here == root / "controls" and root.resolve(strict=True) == root, "ISOLATED_STAGE_LOCATION")
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3] == (3, 14, 4) and
         os.geteuid() == 1000, "FIXED_AI395_RUNTIME")
    limits = cfg["stage_limits"]
    for number in (signal.SIGALRM, signal.SIGXCPU, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stopped)
    started = time.monotonic()
    whole_deadline = started + limits["wall"] + limits["reap"] + limits["final_audit"] + limits["receipt"]
    signal.alarm(limits["wall"])
    result = {"schema": "wsp-f64-mcp-source-stage.v1", "status": "FAILED_OR_PARTIAL",
        "failure": None, "source_files_created": 0, "source_bytes_created": 0,
        "source_before": cfg["source_before"], "new_source": None,
        "old_source_or_target_writes": 0, "cache_reads_or_writes": 0,
        "compiler_executions": 0, "tests": 0, "native": 0, "models": 0, "DP": 0, "network": 0,
        "subprocesses": 0, "archive_complete_member_readback": False, "archive_unchanged": False,
        "new_boundary_tests": 0, "old27_rerun": 0, "formatter_runs": [], "all_formatter_children_reaped": False}
    archive_before = None
    success = False
    expected = None
    workspace = root / "workspace"
    formatter = None
    try:
        initialize_owner(cfg["cpu"], limits["CPU_soft"], limits["CPU_hard"], limits["AS"], limits["AS"])
        resource.setrlimit(resource.RLIMIT_FSIZE, (536870912, 536870912))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        need(cfg["cpu"] in os.sched_getaffinity(0), "CPU0_REQUIRED")
        os.sched_setaffinity(0, {cfg["cpu"]})
        identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
        result["controls_seal"] = sealed_controls(here)
        result["metadata"] = metadata_binding(cfg)
        result["current_admission"] = {"free_memory": memory_available(),
                                      "free_disk": shutil.disk_usage(root).free}
        need(result["current_admission"]["free_memory"] >= limits["free_memory_min"] and
             result["current_admission"]["free_disk"] >= limits["free_disk_min"], "ORIGINAL_RESOURCE_GATES")
        for role in cfg["tools"].values():
            identity(role["path"], 536870912, role)
        export = bounded_json(cfg["export_result"], 65536)
        export_complete = bounded_json(cfg["export_complete"], 65536)
        need(export["status"] == "EXACT_SOURCE_ARCHIVED_NO_BUILD" and
             export["archive"] == cfg["source_archive"] and export["archive_members"] == 11042 and
             export["source_unchanged"] is True and export["full_member_readback"] is True and
             export_complete["RESULTS"] == cfg["export_result"], "ORIGINAL_EXPORT_CHAIN")
        archive_path = Path(cfg["source_archive"]["path"])
        archive_before = signature(os.lstat(archive_path))
        identity(archive_path, limits["archive_max"], cfg["source_archive"])
        need(signature(os.lstat(archive_path)) == archive_before, "ARCHIVE_CHANGED_BEFORE_OPEN")
        need(not workspace.exists() and not workspace.is_symlink(), "CREATE_ONLY_NEW_WORKSPACE")
        descriptor = os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            need(signature(os.fstat(stream.fileno())) == archive_before, "ARCHIVE_DESCRIPTOR_IDENTITY")
            with zipfile.ZipFile(stream, "r") as archive:
                infos = archive.infolist()
                need(len(infos) == cfg["archive_members"] == 11042, "EXACT_ARCHIVE_MEMBER_COUNT")
                names = [item.filename for item in infos]
                need(len(set(names)) == len(names), "UNIQUE_ZIP_MEMBERS")
                for item in infos:
                    normalized(item.filename)
                    kind = stat.S_IFMT(item.external_attr >> 16)
                    need(not item.is_dir() and kind in (0, stat.S_IFREG) and
                         item.file_size <= 67108864 and not (item.flag_bits & 1) and
                         item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                         "ONLY_ORDINARY_BOUNDED_SOURCE_MEMBERS")
                snapshot = archive.read(cfg["archive_snapshot"]["member"])
                need(pin(snapshot) == {key: cfg["archive_snapshot"][key] for key in ("bytes", "sha256")},
                     "ORIGINAL_SNAPSHOT_WHOLE_PIN")
                old = source_table(parse(snapshot))
                need(len(old) == cfg["source_before"]["files"] and
                     sum(row["bytes"] for row in old.values()) == cfg["source_before"]["bytes"],
                     "EXACT_ORIGINAL_SOURCE_COUNTS")
                need(names == ["workspace/" + name for name in sorted(old)] + ["SOURCE_SNAPSHOT.original.json"],
                     "EXACT_FULL_ZIP_NAMESPACE_AND_ORDER")
                changes = {row["path"]: row for row in cfg["qualified_base_changes"]}
                need(set(changes) == {"src/mcp/wsp_domain_owner/staging.rs",
                                     "src/mcp/wsp_domain_owner/staging_tests.rs"}, "ONLY_TWO_REVIEWED_LINT_EDITS")
                expected = dict(old)
                for name, change in changes.items():
                    need({key: old[name][key] for key in ("bytes", "sha256")} == change["before"] and
                         pin(change["content"].encode()) == change["after"], "EXACT_TWO_EDIT_IDENTITIES")
                    expected[name] = {"path": name, **change["after"]}
                final_snapshot = expected_snapshot(expected)
                need(pin(final_snapshot) == cfg["qualified_base_snapshot"], "EXACT_QUALIFIED27_BASE_SNAPSHOT")
                overlay = {row["path"]: row for row in cfg["overlay"]}
                need(len(overlay) == 7, "SEVEN_MCP_SOURCE_ROLES")
                for name, change in overlay.items():
                    normalized(name)
                    need(pin(change["content"].encode()) == change["after"], "WHOLE_MCP_OVERLAY")
                    if change["before"] is None:
                        need(name not in expected, "ONLY_NEW_MODULE_PATH")
                    else:
                        need({key: expected[name][key] for key in ("bytes", "sha256")} == change["before"], "EXACT_ADDITIVE_OLD_SOURCE")
                    expected[name] = {"path": name, **change["after"]}
                final_snapshot = expected_snapshot(expected)
                workspace.mkdir(mode=0o700)
                syncdir(root)
                for name, row in sorted(old.items()):
                    need(time.monotonic() < started + limits["wall"], "SOURCE_STAGE_DEADLINE")
                    item = archive.getinfo("workspace/" + name)
                    need(item.file_size == row["bytes"], "ARCHIVE_MEMBER_DECLARED_SIZE")
                    raw = archive.read(item)
                    need(pin(raw) == {key: row[key] for key in ("bytes", "sha256")}, "ARCHIVE_MEMBER_CRC_AND_SHA")
                    new_raw = changes[name]["content"].encode() if name in changes else raw
                    if name in overlay:
                        need(pin(new_raw) == overlay[name]["before"], "ORIGINAL_FORMATTED_BASE")
                        new_raw = overlay[name]["content"].encode()
                    new_member(workspace / normalized(name), new_raw, bool((item.external_attr >> 16) & 0o111))
                    result["source_files_created"] += 1
                    result["source_bytes_created"] += len(new_raw)
                for name, change in sorted(overlay.items()):
                    if change["before"] is None:
                        new_raw = change["content"].encode()
                        new_member(workspace / normalized(name), new_raw, False)
                        result["source_files_created"] += 1
                        result["source_bytes_created"] += len(new_raw)
                need(signature(os.fstat(stream.fileno())) == archive_before, "ARCHIVE_FD_UNCHANGED")
            need(signature(os.fstat(stream.fileno())) == archive_before, "ARCHIVE_FD_FINAL")
        need(signature(os.lstat(archive_path)) == archive_before, "ARCHIVE_NAME_UNCHANGED")
        result["archive_complete_member_readback"] = True
        result["new_source"] = inventory(workspace, expected)
        need(result["new_source"] == cfg["preformat_source"], "FULL_PREFORMAT_SOURCE_COUNTS")
        preformat = save(root, "PREFORMAT_SNAPSHOT.json", final_snapshot)
        format_root = root / "format_attempt_v1"
        format_root.mkdir(mode=0o700)
        tmp = format_root / "tmp"
        tmp.mkdir(mode=0o700)
        env = source_environment(cfg, tmp, format_root / "unused_target")
        formatter = Runner(format_root, cfg["cpu"], started + limits["wall"], env)
        row = formatter.run("FORMAT_NEW_MCP", [cfg["tools"]["cargo"]["path"], "fmt", "--all"],
                            workspace, 60, 30, 2147483648, True)
        need(row["returncode"] == 0, "FORMAT_ONLY_SUCCESS")
        result["subprocesses"] = 1
        result["formatter_runs"] = formatter.rows
        result["all_formatter_children_reaped"] = formatter.finish()
        need(result["all_formatter_children_reaped"], "FORMATTING_REAPED")
        import difflib
        derivation = []
        for name, change in sorted(overlay.items()):
            after, after_raw = identity(workspace / name, 262144, data=True)
            before_raw = change["content"].encode()
            if after != change["after"]:
                derivation.append({"path": name, "before": change["after"], "after": after,
                    "diff": "".join(difflib.unified_diff(before_raw.decode().splitlines(True),
                        after_raw.decode().splitlines(True), fromfile="before/" + name, tofile="after/" + name)),
                    "after_content": after_raw.decode()})
            expected[name] = {"path": name, **after}
        result["format_derivation"] = save(root, "FORMAT_DERIVATION.json", canonical({
            "schema": "wsp-f64-mcp-format-derivation.v1", "status": "ROOT_REVIEW_REQUIRED",
            "preformat_snapshot": preformat, "formatter": cfg["tools"]["rustfmt"],
            "changes": derivation, "all_other_source_bytes_unchanged": True}))
        result["new_source"] = inventory(workspace, expected)
        final_snapshot = expected_snapshot(expected)
        result["final_snapshot"] = pin(final_snapshot)
        save(root, "SOURCE_SNAPSHOT.json", final_snapshot)
        request = {"host": "ai395", "executable": cfg["python"]["path"],
            "args": ["-I", "-B", "-u", str(here / "qualify_clean.py"), sys.argv[1], "__ROOT_POSTFORMAT_REVIEW_SHA256__"],
            "cwd": str(root), "timeout_seconds": cfg["qualification_limits"]["H"],
            "cpu_quota_percent": cfg["qualification_limits"]["cpu_quota_percent"],
            "memory_max_bytes": cfg["qualification_limits"]["memory_max_bytes"],
            "idempotency_key": cfg["qualification_key"]}
        result["qualification_request"] = save(root, "UNEXECUTED_QUALIFICATION_REQUEST.template.json", canonical(request))
        success = True
    except BaseException as error:
        result["failure"] = {"type": type(error).__name__, "message": str(error)[:3000]}
    finally:
        signal.alarm(0)
        if formatter is not None:
            try:
                signal.alarm(limits["reap"])
                result["all_formatter_children_reaped"] = formatter.finish()
                result["formatter_runs"] = formatter.rows
                success = success and result["all_formatter_children_reaped"]
            except BaseException as error:
                result["formatter_reap_failure"] = {"type": type(error).__name__, "message": str(error)[:2000]}
                success = False
            finally:
                signal.alarm(0)
        try:
            remaining = int(whole_deadline - time.monotonic()) - limits["receipt"]
            need(remaining > 0, "STAGE_FINAL_AUDIT_WINDOW")
            signal.alarm(min(limits["final_audit"], remaining))
            if archive_before is not None:
                need(signature(os.lstat(cfg["source_archive"]["path"])) == archive_before, "ORIGINAL_ARCHIVE_FINAL_METADATA")
                identity(cfg["source_archive"]["path"], limits["archive_max"], cfg["source_archive"])
                result["archive_unchanged"] = True
            result["controls_final"] = sealed_controls(here)
            for role in cfg["tools"].values():
                identity(role["path"], 536870912, role)
        except BaseException as error:
            result["final_audit_failure"] = {"type": type(error).__name__, "message": str(error)[:2000]}
            success = False
        finally:
            signal.alarm(0)
        signal.alarm(max(1, min(limits["receipt"], int(whole_deadline - time.monotonic()))))
        success = success and result["failure"] is None and result["archive_unchanged"]
        result.update(status="FORMATTED_ROOT_REVIEW_REQUIRED" if success else "FAILED_OR_PARTIAL",
            wall_seconds=time.monotonic() - started, limits=limits, source_archive=cfg["source_archive"],
            old_binaries_or_cache_claimed_present=False, exact_two_edit_supersession=cfg["source_only_supersession"])
        rr = save(root, "STAGE_RESULT.json", canonical(result))
        cc = save(root, "STAGE_COMPLETE.json", canonical({"schema": "wsp-f64-mcp-source-complete.v1",
            "status": result["status"], "STAGE_RESULT": rr, "final_snapshot": result.get("final_snapshot"),
            "archive_unchanged": result["archive_unchanged"], "Rust": 0, "native": 0, "model": 0}))
        print(canonical({"status": result["status"], "STAGE_RESULT": rr, "STAGE_COMPLETE": cc}).decode(), end="")
        signal.alarm(0)
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
