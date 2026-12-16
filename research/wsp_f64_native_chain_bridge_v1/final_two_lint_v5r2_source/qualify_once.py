# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Corrected bounded copy/cache control; unchanged two-lint Rust qualification."""
import hashlib
import sys
from pathlib import Path
_COMMON = Path(__file__).resolve().with_name("control_common.py").read_bytes()
if len(_COMMON) != 15829 or hashlib.sha256(_COMMON).hexdigest() != "7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab":
    raise RuntimeError("FROZEN_V4_COMMON")
exec(compile(_COMMON, str(Path(__file__).with_name("control_common.py")), "exec"), globals())
import re
import shutil

def alarm(sig, frame):
    raise TimeoutError("V5_OWNER_PHASE_DEADLINE")

def error_record(exc):
    return {"type":type(exc).__name__,"message":str(exc)[:2000]}

_WORK_CPU_GATE_ACTIVE=False
_PARENT_WORK_CPU_STOP=110

def check_parent_work_cpu():
    if _WORK_CPU_GATE_ACTIVE:
        used=resource.getrusage(resource.RUSAGE_SELF)
        need(used.ru_utime+used.ru_stime<_PARENT_WORK_CPU_STOP,"PARENT_WORK_CPU_RESERVE")

def cache_scan(root, limits):
    need(root.is_absolute() and root.resolve(strict=True) == root, "REAL_OLD_CACHE")
    entries = []
    count = 0
    total = 0
    for path in root.rglob("*"):
        count += 1
        if count % 256 == 1:check_parent_work_cpu()
        need(count <= limits["cache_entries_max"], "CACHE_ENTRIES_BOUND")
        meta = os.lstat(path)
        name = path.relative_to(root).as_posix()
        if stat.S_ISDIR(meta.st_mode):
            continue
        need(stat.S_ISREG(meta.st_mode), "CACHE_REGULAR_ONLY:" + name)
        need(len(entries) < limits["cache_files_max"] and meta.st_size <= limits["cache_file_bytes_max"], "CACHE_FILE_CAP")
        total += meta.st_size
        need(total <= limits["cache_bytes_max"], "CACHE_TOTAL_CAP")
        entries.append({"name": name, "signature": signature(meta),
                        "mode": stat.S_IMODE(meta.st_mode), "mtime_ns": meta.st_mtime_ns})
    need(entries and total > 0, "NONEMPTY_EXISTING_CACHE")
    entries.sort(key=lambda x: x["name"])
    return entries, total

def cache_document(old, files, total):
    return canonical({"source_root":str(old),"files":files,"bytes":total,
        "copied_without_hardlinks":True,"original_not_mutated":True})

def predicted_cache_document_bytes(old, records, total):
    # All actual SHA strings contain exactly 64 lowercase ASCII characters.
    # Sorted names/sizes and every JSON framing byte are already known here.
    projected=[{"path":x["name"],"bytes":x["signature"][2],"sha256":"0"*64}
               for x in records]
    size=len(cache_document(old,projected,total))
    need(size<=8388608,"CACHE_MANIFEST_CAP_BEFORE_COPY")
    return size

def copy_source_preserving_mtime(source, destination, expected):
    before=os.lstat(source)
    copy_exact(source,destination,expected)
    need(signature(os.lstat(source))==signature(before),"OLD_SOURCE_CHANGED_DURING_COPY")
    os.utime(destination,ns=(before.st_atime_ns,before.st_mtime_ns),follow_symlinks=False)
    need(os.lstat(destination).st_mtime_ns==before.st_mtime_ns,"SOURCE_MTIME_NOT_PRESERVED")

def copy_cache_file(source, destination, expected_signature):
    # Capture complete source SHA in one copy read, then independently hash
    # the new destination. No historical cache-content SHA is invented.
    need(not destination.exists() and not destination.is_symlink(),"NEW_CACHE_FILE")
    destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    need(destination.parent.resolve(strict=True)==destination.parent,"REAL_CACHE_PARENT")
    src=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    dst=None;h=hashlib.sha256();size=0
    try:
        before=os.fstat(src)
        need(signature(before)==expected_signature and stat.S_ISREG(before.st_mode),"CACHE_SOURCE_SIGNATURE")
        dst=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
                    0o700 if before.st_mode&0o111 else 0o600)
        while True:
            block=os.read(src,1048576)
            if not block:break
            size+=len(block);need(size<=before.st_size,"CACHE_FILE_SIZE");h.update(block)
            view=memoryview(block)
            while view:
                n=os.write(dst,view);need(n>0,"CACHE_WRITE");view=view[n:]
        need(size==before.st_size and signature(os.fstat(src))==expected_signature,
             "CACHE_SOURCE_CHANGED_OR_TRUNCATED")
        os.fsync(dst)
    finally:
        os.close(src)
        if dst is not None:os.close(dst)
    syncdir(destination.parent)
    value={"bytes":size,"sha256":h.hexdigest()}
    identity(destination,536870912,value)
    need(signature(os.lstat(source))==expected_signature,"CACHE_PATH_CHANGED")
    return value

def copy_cache(old, new, records, deadline):
    new.mkdir(mode=0o700)
    pins = []
    for item in records:
        check_parent_work_cpu()
        need(time.monotonic() < deadline - 60, "CACHE_COPY_DEADLINE")
        src = old / safe_relative(item["name"])
        need(signature(os.lstat(src)) == item["signature"], "OLD_CACHE_CHANGED_BEFORE_COPY")
        dst = new / item["name"]
        value=copy_cache_file(src,dst,item["signature"])
        os.utime(dst, ns=(item["mtime_ns"], item["mtime_ns"]), follow_symlinks=False)
        need(signature(os.lstat(src)) == item["signature"], "OLD_CACHE_CHANGED_AFTER_COPY")
        pins.append({"path": item["name"], **value})
    syncdir(new)
    return pins

def cache_unchanged(old, records, limits):
    current,_=cache_scan(old,limits)
    need(current==records,"OLD_CACHE_SET_OR_METADATA_CHANGED")
    return True

def artifacts(logpath, target, name, test=None):
    found = set()
    for line in Path(logpath).read_text().splitlines():
        try:
            value = parse(line)
        except (ValueError, RuntimeError):
            continue
        if not isinstance(value, dict):
            continue
        if value.get("reason") == "compiler-artifact" and value.get("target", {}).get("name") == name and value.get("executable"):
            if test is not None and value.get("profile", {}).get("test") is not test:
                continue
            if test:
                need(value["profile"].get("opt_level") == "0", "OPT0_REAL_TEST_BINARY")
            p = Path(value["executable"]).resolve(strict=True)
            need(p.is_relative_to(target), "ONLY_NEW_TARGET_EXECUTABLE")
            found.add(p)
    need(len(found) == 1, "ONE_ACTUAL_ARTIFACT")
    p = next(iter(found))
    return {"path": str(p), **identity(p, 536870912)}

def main():
    global _WORK_CPU_GATE_ACTIVE, _PARENT_WORK_CPU_STOP
    cfgpath = Path(__file__).resolve().with_name("CONFIG.json")
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "EXACT_CONFIG_DIGEST")
    cfg = bounded_json({"path": str(cfgpath), "sha256": sys.argv[1]}, 131072)
    need(cfg["schema"] == "wsp-f64-final-two-lint-qualification-config.v1", "CONFIG_SCHEMA")
    root = Path(cfg["task_root"])
    need(Path(__file__).resolve().parent == root / "controls", "SEALED_NEW_OWNER_LOCATION")
    limits = cfg["limits"]
    _PARENT_WORK_CPU_STOP=limits["parent_work_cpu_stop"]
    _WORK_CPU_GATE_ACTIVE=True
    initialize_owner(cfg["cpu"], limits["parent_cpu_soft"], limits["parent_cpu_hard"],
                     limits["parent_as_soft"], limits["parent_as_hard"])
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    need(sys.version_info[:3] == (3, 14, 4) and sys.dont_write_bytecode and os.geteuid() == 1000,
         "FIXED_AI395_PYTHON_UID")
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM, signal.SIGXCPU):
        signal.signal(sig, alarm)
    started = time.monotonic()
    whole_deadline=started+limits["wall"]
    work_deadline=whole_deadline-limits["finalization_reserve"]
    signal.alarm(limits["wall"]-limits["finalization_reserve"])
    old = Path(cfg["old_workspace"])
    old_cache = Path(cfg["old_cache"])
    workspace = root / "workspace"
    out = root / "qualification_attempt_v1"
    need(not out.exists() and not workspace.exists(), "CREATE_ONLY_V5_ATTEMPT")
    os.umask(0o077)
    out.mkdir(mode=0o700)
    tmp = out / "tmp"; tmp.mkdir(mode=0o700)
    syncdir(root); syncdir(out)
    env = source_environment(cfg, tmp, out / "target")
    os.umask(0o022)
    runner = Runner(out, cfg["cpu"], work_deadline, env)
    expected = old_table = None
    old_before = protected = None
    cache_rows = []
    result = {"schema":"wsp-f64-final-two-lint-qualification.v1", "status":"FAILED_OR_PARTIAL",
              "tests":[], "native_calls":0, "model_calls":0, "DP_calls":0,
              "old34_tests":0, "old22_contract_tests_executed":0, "old8_semantic_tests_executed":0,
              "operator_executed":False, "production_registration":False, "refs":0,
              "automatic_retry":False, "old_source_or_target_write":False,
              "full_project_CI_claimed":False, "runtime_entry_production_integration":"NOT_IMPLEMENTED",
              "protected_test_supersession":cfg["source_only_supersession"]}
    failure = None
    success = False
    try:
        need(memory_available() >= limits["free_memory_min"] and
             shutil.disk_usage(root).free >= limits["free_disk_min"], "V5_RESOURCE_ADMISSION")
        previous = bounded_json(cfg["old_result"], 1048576)
        need(previous["all_descendants_reaped"] is True and previous["tests_passed"] == 27 and
             previous["tests_executed"] == 27 and previous["clippy_exit"] == 101 and
             previous["native_calls"] == previous["model_calls"] == 0,
             "EXACT_PREVIOUS_PARTIAL_NOT_SUCCESS")
        protected = [{"path":x["path"], **identity(x["path"], 536870912, x)} for x in cfg["protected"]]
        for x in cfg["tools"].values():
            identity(x["path"], 536870912, x)
        old_table = source_table(bounded_json(cfg["old_snapshot"], 4194304))
        old_before = inventory(old, old_table)
        need(old_before == cfg["old_source"], "COMPLETE_V4_SOURCE")
        expected = dict(old_table)
        edits = {x["path"]:x for x in cfg["changes"]}
        need(set(edits) == {"src/mcp/wsp_domain_owner/staging.rs", "src/mcp/wsp_domain_owner/staging_tests.rs"}, "ONLY_TWO_CHANGED_FILES")
        for name, edit in edits.items():
            need({k:old_table[name][k] for k in ("bytes","sha256")} == edit["before"] and
                 pin(edit["content"].encode()) == edit["after"], "EXACT_TWO_PATCH_PINS")
            expected[name] = {"path":name, **edit["after"]}
        snapshot = expected_snapshot(expected)
        need(pin(snapshot) == cfg["new_snapshot"], "EXACT_V5_SNAPSHOT")
        cache_rows, cache_bytes = cache_scan(old_cache, limits)
        cache_manifest_bytes=predicted_cache_document_bytes(old_cache,cache_rows,cache_bytes)
        need(shutil.disk_usage(root).free >= cache_bytes + cfg["new_source"]["bytes"] + 4294967296,
             "COPY_PLUS_BUILD_DISK_HEADROOM")
        probe = save(tmp, "WRITE_PROBE.bin", bytes(1048576))
        save(out,"ADMISSION.json",canonical({"previous":cfg["old_result"], "source_before":old_before,
            "tools":cfg["tools"],"protected_before":protected,"cache_files":len(cache_rows),
            "cache_bytes":cache_bytes,"cache_manifest_bytes_before_copy":cache_manifest_bytes,"cache_copy":"new independent inodes; old target readonly",
            "free_disk":shutil.disk_usage(root).free,"free_memory":memory_available(),
            "write_probe":probe,"quota_headroom":"NOT_PROVEN_BEYOND_COMPLETED_1MIB_PROBE",
            "TMPDIR":str(tmp),"CARGO_TARGET_DIR":str(out/"target"),"HOME":"INHERITED_UNCHANGED"}))
        workspace.mkdir(mode=0o700)
        for name, entry in sorted(old_table.items()):
            check_parent_work_cpu()
            dst = workspace / name
            if name in edits:
                save(workspace, name, edits[name]["content"].encode())
            else:
                copy_source_preserving_mtime(old / name, dst, entry)
        need(inventory(workspace,expected) == cfg["new_source"], "COPIED_SOURCE_IDENTITY")
        save(root,"SOURCE_SNAPSHOT.json",snapshot)
        copied = copy_cache(old_cache,out/"target",cache_rows,work_deadline)
        cache_raw=cache_document(old_cache,copied,cache_bytes)
        need(len(cache_raw)==cache_manifest_bytes,"CACHE_MANIFEST_EXACT_PREDICTION")
        save(out,"CACHE_CUSTODY.json",cache_raw)
        for name, argv in (
            ("cargo",[cfg["tools"]["cargo"]["path"],"--version","--verbose"]),
            ("rustc",[cfg["tools"]["rustc"]["path"],"-vV"]),
            ("cargo-clippy",[cfg["tools"]["cargo-clippy"]["path"],"--version"]),
            ("clippy-driver",[cfg["tools"]["clippy-driver"]["path"],"-vV"])):
            row = runner.run("VERSION_"+name.replace("-","_"),argv,workspace,10,5,2147483648,True)
            need({k:row["stdout"][k] for k in ("bytes","sha256")} == cfg["version_stdout"][name] and
                 row["stderr"]["bytes"] == 0,"ACTUAL_MATCHED_1_95")
        cargo = cfg["tools"]["cargo"]["path"]
        options = ["--config","profile.test.package.hepta-runtime.opt-level=0",
                   "--config","profile.test.package.hepta-runtime.codegen-units=16",
                   "--config","profile.dev.package.hepta-runtime.opt-level=0",
                   "--config","profile.dev.package.hepta-runtime.codegen-units=16"]
        result["fmt_exit"] = runner.run("FMT_CHECK",[cargo,"fmt","--all","--","--check"],
                                      workspace,60,30,2147483648,True)["returncode"]
        lint = runner.run("CLIPPY_MATCHED_1_95",
             [cfg["tools"]["cargo-clippy"]["path"],"clippy",*options,"--offline","--locked",
              "--all-targets","--all-features","--","-D","warnings"],
             workspace,900,900,limits["child_as"],True)
        result["clippy_exit"] = lint["returncode"]
        build = runner.run("BUILD_TEST",[cargo,*options,"test","-vv","--offline","--locked",
              "--all-features","--lib","--no-run","--message-format=json"],
              workspace,1200,1200,limits["child_as"],True)
        result["build_test_exit"] = build["returncode"]
        result["test_binary"] = artifacts(build["stdout"]["path"],out/"target","hepta_runtime",True)
        binary = result["test_binary"]["path"]
        listing = runner.run("LIST",[binary,"mcp::wsp_domain_owner::f64_native_chain::","--list","--format=terse"],
                             workspace,15,10,2147483648,True)
        names = sorted(x[:-6] for x in Path(listing["stdout"]["path"]).read_text().splitlines() if x.endswith(": test"))
        need(names == cfg["tests"] and len(names) == 27, "SAME27_ACTUAL_NAMES")
        for i,name in enumerate(names,1):
            row=runner.run("TEST_%02d"%i,[binary,name,"--exact","--nocapture","--test-threads=1","--color=never"],
                           workspace,15,10,2147483648)
            text=Path(row["stdout"]["path"]).read_text()
            passed=row["returncode"]==0 and re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;",text) is not None
            result["tests"].append({"name":name,"pass":passed,"returncode":row["returncode"],"label":row["label"]})
        build=runner.run("BUILD_OPERATOR",[cargo,*options,"build","--offline","--locked","--all-features",
             "--example","wsp_f64_chain","--message-format=json"],workspace,900,900,limits["child_as"],True)
        result["operator_build_exit"]=build["returncode"]
        result["operator_binary"]=artifacts(build["stdout"]["path"],out/"target","wsp_f64_chain")
        success=len(result["tests"])==27 and all(x["pass"] for x in result["tests"])
    except BaseException as exc:
        failure={"type":type(exc).__name__,"message":str(exc)[:4000]}
    finally:
        _WORK_CPU_GATE_ACTIVE=False
        signal.alarm(0)
        for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,signal.SIG_IGN)
        signal.signal(signal.SIGALRM,alarm)
        phase_role=reap_role=None;retention_errors=[]
        # Persist work outcome before any full-tree audit. It is not a PASS.
        try:
            signal.alarm(max(1,min(5,int(whole_deadline-time.monotonic()))))
            phase_role=save(out,"WORK_PHASE_END.json",canonical({
                "schema":"wsp-f64-work-ended-retention-pending.v1","status":"RETENTION_PENDING",
                "failure":failure,"tests":result["tests"],"runs":runner.rows,
                "active_child":runner.active.pid if runner.active is not None else None,
                "new_source_snapshot":cfg["new_snapshot"],"native_calls":0,"model_calls":0}))
        except BaseException as exc:
            retention_errors.append({"phase":"work_receipt",**error_record(exc)});success=False
        finally:signal.alarm(0)
        clean=False;runner.finish_errors=[]
        try:
            remaining=int(whole_deadline-time.monotonic())-limits["post_audit"]-limits["receipt"]
            need(remaining>0,"NO_REAP_WINDOW")
            signal.alarm(min(limits["reap"],remaining))
            clean=runner.finish()
        except BaseException as exc:
            runner.finish_errors.append({"phase":"reap",**error_record(exc)});success=False
        finally:signal.alarm(0)
        try:
            signal.alarm(max(1,min(5,int(whole_deadline-time.monotonic()))))
            reap_role=save(out,"REAP_RESULT.json",canonical({
                "schema":"wsp-f64-reap-before-audit.v1","all_descendants_reaped":clean,
                "finish_errors":runner.finish_errors,"work_phase":phase_role}))
        except BaseException as exc:
            retention_errors.append({"phase":"reap_receipt",**error_record(exc)});success=False
        finally:signal.alarm(0)
        final={}
        try:
            remaining=int(whole_deadline-time.monotonic())-limits["receipt"]
            need(remaining>0,"NO_POST_AUDIT_WINDOW")
            signal.alarm(min(limits["post_audit"],remaining))
            if old_table is not None:
                final["old_source"]=inventory(old,old_table)
                need(final["old_source"]==cfg["old_source"],"OLD_SOURCE_FINAL")
            final["protected"]=[{"path":x["path"],**identity(x["path"],536870912,x)} for x in cfg["protected"]]
            if protected is not None:need(final["protected"]==protected,"OLD_ARTIFACTS_FINAL")
            if cache_rows:final["old_cache_metadata_unchanged"]=cache_unchanged(old_cache,cache_rows,limits)
            if expected is not None and workspace.exists():
                final["new_source"]=inventory(workspace,expected)
                need(final["new_source"]==cfg["new_source"],"NEW_SOURCE_FINAL")
            for x in cfg["tools"].values():identity(x["path"],536870912,x)
        except BaseException as exc:
            final["failure"]={"type":type(exc).__name__,"message":str(exc)[:2000]}
            success=False
        signal.alarm(0)
        signal.alarm(max(1,min(limits["receipt"],int(whole_deadline-time.monotonic()))))
        success=success and failure is None and clean and not runner.finish_errors and not retention_errors and time.monotonic()<whole_deadline
        result.update(status="PASS_SAME27_BUILD_FMT_STRICT_CLIPPY" if success else "FAILED_OR_PARTIAL",
            failure=failure,final_identities=final,runs=runner.rows,adopted_children=runner.adopted,
            finish_errors=runner.finish_errors,all_descendants_reaped=clean,
            tests_executed=len(result["tests"]),tests_passed=sum(x["pass"] for x in result["tests"]),
            wall_seconds=time.monotonic()-started,new_source_snapshot=cfg["new_snapshot"],
            old_source_snapshot=cfg["old_snapshot"],cache_copy_writes_only_new_target=True,
            work_phase=phase_role,reap_receipt=reap_role,retention_errors=retention_errors,
            finalization_windows={k:limits[k] for k in("finalization_reserve","reap","post_audit","receipt")},
            full_project_CI_claimed=False)
        role=save(out,"RESULTS.json",canonical(result))
        complete=save(out,"COMPLETE.json",canonical({"schema":"wsp-f64-final-two-lint-complete.v1",
            "status":result["status"],"RESULTS":role,"all_descendants_reaped":clean,
            "new_source_snapshot":cfg["new_snapshot"],"old_source_or_target_written":False,
            "native_calls":0,"model_calls":0}))
        print(canonical({"status":result["status"],"RESULTS":role,"COMPLETE":complete,
            "tests_passed":result["tests_passed"],"operator_executed":False}).decode(),end="")
        signal.alarm(0)
    return 0 if success else 1

if __name__=="__main__":raise SystemExit(main())
