# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create a new source copy, apply sealed lint changes, format only, and stop."""
import hashlib
import sys
_COMMON_RAW = CARRIER["controls"]["control_common.py"]["content"].encode("utf-8")
if len(_COMMON_RAW) != 15829 or hashlib.sha256(_COMMON_RAW).hexdigest() != "7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab":
    raise RuntimeError("SEALED_COMMON")
exec(compile(_COMMON_RAW, "control_common.py", "exec"), globals())
import difflib
import shutil

def main():
    need(set(CARRIER) == {"schema", "controls", "overlay"} and
         CARRIER["schema"] == "wsp-f64-lint-amended-source-carrier.v1", "CARRIER_SCHEMA")
    required = {"CONFIG.json", "control_common.py", "qualify_owner.py",
                "CHANGES.json", "EXPECTED_TESTS.json", "REVIEW.original.json"}
    need(set(CARRIER["controls"]) == required, "CONTROL_MEMBER_SET")
    for group in ("controls", "overlay"):
        for name, row in CARRIER[group].items():
            safe_relative(name)
            need(set(row) == {"bytes", "sha256", "content"}, "SOURCE_ROW_SCHEMA")
            need(pin(row["content"].encode("utf-8")) ==
                 {k: row[k] for k in ("bytes", "sha256")}, "SOURCE_RAW_PIN")
    config_raw = CARRIER["controls"]["CONFIG.json"]["content"].encode("utf-8")
    need(pin(config_raw) == {"bytes": 11487, "sha256": "624a70c05a4b9cf4faaa48181193992b59d28c4b9f2804f6c7dfacfa5b639138"}, "CONFIG_PIN")
    cfg = parse(config_raw)
    limits = cfg["stage_limits"]
    started = time.monotonic()
    initialize_owner(cfg["cpu"], limits["cpu_soft"], limits["cpu_hard"],
                     limits["as_soft"], limits["as_hard"])
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("STAGE_WALL")))
    signal.alarm(limits["wall"])
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    need(sys.version_info[:3] == (3, 14, 4) and sys.dont_write_bytecode and
         os.geteuid() == 1000, "OBSERVED_LINUX_PYTHON_UID")
    root = Path(cfg["task_root"])
    old = Path(cfg["old_workspace"])
    need(root.parent.resolve() == root.parent and old.resolve() == old and
         not root.exists() and not root.is_symlink(), "CREATE_ONLY_NEW_SOURCE_ROOT")
    need(memory_available() >= cfg["admission"]["free_memory_min"] and
         shutil.disk_usage(root.parent).free >= cfg["admission"]["free_disk_min"],
         "STAGE_RESOURCE_ADMISSION")
    prior_pins = []
    for role in protected_originals(cfg):
        prior_pins.append({"path": role["path"], **identity(role["path"], 536870912, role)})
    old_stage = bounded_json(cfg["old_stage"])
    need(old_stage["status"] == "SOURCE_INSTALLED_NOT_COMPILED" and
         old_stage["all_descendants_reaped"] is True and
         old_stage["workspace"] == str(old) and
         old_stage["source_snapshot"] == cfg["old_snapshot"], "EXACT_ORIGINAL_STAGE")
    need(old_stage["toolchain"] == cfg["tools"], "ACTUAL_FULL_SIX_TOOLCHAIN_PINS")
    for role in cfg["tools"].values():
        identity(role["path"], 536870912, role)
    previous = bounded_json(cfg["previous_new25_result"])
    need(previous["tests_executed"] == previous["tests_passed"] == 25 and
         previous["tests_failed"] == 0 and previous["all_descendants_reaped"] is True and
         previous["native_calls"] == previous["model_calls"] == 0 and
         previous["source_snapshot"] == cfg["old_snapshot"], "ACTUAL_PRIOR_NEW25_SCOPE")
    failed = bounded_json(cfg["matched_clippy_result"])
    need(failed["status"] == "FAILED_OR_PARTIAL" and failed["clippy_exit"] == 101 and
         failed["tests_executed"] == 0 and failed["native_calls"] == failed["model_calls"] == 0 and
         failed["all_descendants_reaped"] is True and failed["source_modified"] is False,
         "PRESERVED_MATCHED_DRIVER_LINT_FAILURE")
    old_snapshot = bounded_json(cfg["old_snapshot"], 4194304)
    old_table = source_table(old_snapshot)
    need(len(old_table) == cfg["old_source"]["files"], "OLD_SOURCE_COUNT")
    old_before = inventory(old, old_table)
    need(old_before == cfg["old_source"], "ALL_OLD_SOURCE_PINS")
    changes = parse(CARRIER["controls"]["CHANGES.json"]["content"])
    need(set(changes) == set(CARRIER["overlay"]) == set(cfg["format_scope"]) and
         len(changes) == 10, "EXACT_NINE_EDITS_AND_ONE_NEW_FILE")
    amended = dict(old_table)
    for name, change in changes.items():
        need(set(change) == {"before", "after"}, "CHANGE_SCHEMA")
        old_pin = None if name not in old_table else {
            k: old_table[name][k] for k in ("bytes", "sha256")}
        need(old_pin == change["before"], "OLD_CHANGE_PIN")
        need(pin(CARRIER["overlay"][name]["content"].encode("utf-8")) == change["after"],
             "NEW_CHANGE_PIN")
        amended[name] = {"path": name, **change["after"]}
    preformat = expected_snapshot(amended)
    need(pin(preformat) == cfg["preformat_source"]["snapshot"] and
         len(amended) == cfg["preformat_source"]["files"] and
         sum(row["bytes"] for row in amended.values()) == cfg["preformat_source"]["bytes"],
         "EXACT_PREFORMAT_WHOLE_SNAPSHOT")
    selected = parse(CARRIER["controls"]["EXPECTED_TESTS.json"]["content"])
    need(selected["tests"] == cfg["test27"] and selected["count"] == 27 and
         len(set(cfg["test27"])) == 27 and set(cfg["test25"]) < set(cfg["test27"]),
         "EXACT_OLD25_PLUS_TWO")
    os.umask(0o077)
    root.mkdir(mode=0o700); syncdir(root.parent)
    workspace = root / "workspace"
    result = {"schema": "wsp-f64-lint-amended-source-stage.v1",
              "status": "FAILED_OR_PARTIAL", "task_root": str(root),
              "workspace": str(workspace), "Rust_builds": 0, "Rust_tests": 0,
              "native_calls": 0, "model_calls": 0, "network": 0, "refs": 0}
    runner = None
    code = 1
    try:
        result["carrier"] = save(root, "STAGE_CARRIER.original.json", CARRIER_RAW)
        result["stage_source"] = save(root, "STAGE_SOURCE.original.py", STAGE_RAW)
        controls = []
        for name, row in sorted(CARRIER["controls"].items()):
            controls.append(save(root, "controls/" + name, row["content"].encode("utf-8")))
        result["control_files"] = controls
        copies = []
        for field in ("old_snapshot", "old_stage", "previous_new25_result",
                      "matched_clippy_result", "matched_clippy_stderr", "tool_metadata"):
            role = cfg[field]
            _, value = identity(role["path"], 4194304, role, True)
            copies.append(save(root, "originals/" + field, value))
        result["retained_original_copies"] = copies
        result["old_protected_before"] = prior_pins
        result["preformat_snapshot"] = save(root, "PREFORMAT_SOURCE_SNAPSHOT.json", preformat)
        workspace.mkdir(mode=0o700)
        for name, row in sorted(amended.items()):
            if name in CARRIER["overlay"]:
                destination = save(workspace, name, CARRIER["overlay"][name]["content"].encode("utf-8"))
                need({k: destination[k] for k in ("bytes", "sha256")} == changes[name]["after"],
                     "COPIED_AMENDMENT_PIN")
            else:
                copy_exact(old / safe_relative(name), workspace / safe_relative(name), row)
        need(inventory(workspace, amended) ==
             {k: cfg["preformat_source"][k] for k in ("files", "bytes")},
             "ALL_PREFORMAT_SOURCE_PINS")
        tmp = root / "stage_tmp"
        tmp.mkdir(mode=0o700)
        result["temporary_probe"] = save(tmp, "ADMISSION.probe",
                                         bytes(cfg["admission"]["probe_bytes"]))
        result["quota_headroom"] = "NOT_PROVEN_BY_BOUNDED_WRITE_PROBE"
        prefmt = {name: identity(workspace / name, 1048576, amended[name], True)[1]
                  for name in cfg["format_scope"]}
        format_out = root / "format_attempt_v1"
        format_out.mkdir(mode=0o700)
        env = source_environment(cfg, tmp, root / "unused_stage_target")
        runner = Runner(format_out, cfg["cpu"], started + limits["wall"], env)
        runner.run("FORMAT_ONLY", [cfg["tools"]["cargo"]["path"], "fmt", "--all"],
                   workspace, 60, 30, 2147483648, True)
        formatted = dict(amended)
        derivation = []
        for name in cfg["format_scope"]:
            actual_pin, after = identity(workspace / name, 1048576, data=True)
            formatted[name] = {"path": name, **actual_pin}
            if after != prefmt[name]:
                before_text = prefmt[name].decode("utf-8")
                after_text = after.decode("utf-8")
                derivation.append({
                    "path": name, "before": pin(prefmt[name]), "after": actual_pin,
                    "before_content": before_text, "after_content": after_text,
                    "diff": "".join(difflib.unified_diff(
                        before_text.splitlines(keepends=True), after_text.splitlines(keepends=True),
                        fromfile="preformat/" + name, tofile="formatted/" + name))})
        final = inventory(workspace, formatted)
        need(final["files"] == cfg["preformat_source"]["files"], "FORMATTED_MEMBER_COUNT")
        result["format_derivation"] = save(root, "FORMAT_DERIVATION.json", canonical({
            "schema": "wsp-f64-lint-format-derivation.v1", "changed": derivation,
            "changed_files": len(derivation), "only_ten_reviewed_files_may_change": True,
            "outside_changes_accepted": False, "semantic_equivalence_claimed": False,
            "root_full_diff_review_required_before_qualification": True}))
        result["source_snapshot"] = save(root, "SOURCE_SNAPSHOT.json",
                                         expected_snapshot(formatted))
        result.update(status="SOURCE_FORMATTED_ROOT_REVIEW_REQUIRED_NOT_COMPILED",
                      source=final, source_before_format=cfg["preformat_source"],
                      source_review=cfg["source_review"], old_source_before=old_before,
                      toolchain=cfg["tools"], tests_selected=cfg["test27"],
                      old25_source_tests_unchanged=True, new_controls=2,
                      runtime_entry_design_remains_unintegrated=True,
                      support_semantics="Exact changed support equals frozen plan support; no superset allowance",
                      all_builds_and_native_NOT_RUN=True)
        code = 0
    except BaseException as exc:
        result["failure"] = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL); signal.alarm(limits["cleanup"])
        clean = runner.finish() if runner is not None else True
        result["runs"] = runner.rows if runner is not None else []
        result["adopted_children"] = runner.adopted if runner is not None else []
        result["finish_errors"] = getattr(runner, "finish_errors", [])
        result["all_descendants_reaped"] = clean
        try:
            result["old_source_after"] = inventory(old, old_table)
            result["old_protected_after"] = [
                {"path": role["path"], **identity(role["path"], 536870912, role)}
                for role in protected_originals(cfg)]
            need(result["old_source_after"] == old_before and
                 result["old_protected_after"] == prior_pins, "OLD_SOURCE_AND_ARTIFACTS_UNCHANGED")
        except BaseException as exc:
            result["final_identity_failure"] = {"type": type(exc).__name__,
                                                 "message": str(exc)[:2000]}
            code = 1
        if not clean:
            code = 1
        if code:
            result["status"] = "FAILED_OR_PARTIAL"
        result["wall_seconds"] = time.monotonic() - started
        result_pin = save(root, "STAGE_RESULT.json", canonical(result))
        request_pin = None
        if code == 0:
            owner = CARRIER["controls"]["qualify_owner.py"]
            bootstrap = ('import hashlib,sys;p=sys.argv.pop(1);r=open(p,"rb").read();'
                'assert len(r)==%d and hashlib.sha256(r).hexdigest()=="%s";'
                'sys.argv[0]=p;exec(compile(r,p,"exec"),{"__name__":"__main__","__file__":p})'
                % (owner["bytes"], owner["sha256"]))
            request = {"host": cfg["host"], "executable": cfg["python"]["path"],
                "args": ["-I", "-B", "-u", "-c", bootstrap, str(root / "controls/qualify_owner.py"),
                         "--stage-sha256", result_pin["sha256"],
                         "--snapshot-sha256", result["source_snapshot"]["sha256"]],
                "cwd": str(root), "idempotency_key": cfg["keys"]["qualify"],
                "timeout_seconds": cfg["qualification_limits"]["H"], "nice": 10,
                "cpu_quota_percent": 100, "memory_max_bytes": 8589934592}
            request_pin = save(root, "UNEXECUTED_QUALIFY_REQUEST.json", canonical(request))
        print(canonical({"status": result["status"], "stage": result_pin,
                         "qualification_request_NOT_RUN": request_pin,
                         "root_postformat_review_required": True, "native": 0}).decode(), end="")
        signal.alarm(0)
    return code

raise SystemExit(main())
