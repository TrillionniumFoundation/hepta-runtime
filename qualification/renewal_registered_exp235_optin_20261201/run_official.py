#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One official formatter pass or the five predeclared public wiring controls."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
NEW = (
    "exp235_optin_real_readout_uses_qualified_tanh_and_trace_words",
    "exp235_optin_bad_mode_refuses_before_source_parse_or_encoder",
    "exp235_optin_wire_and_semantic_budget_are_separate_and_no_auto_retry",
    "exp235_optin_retained_v2_inverse_and_cross_profile_refusal",
)
OLD = "fixed_b_registration_corrupt_candidate_and_certificate_still_restore_original"
FULL = (
    "mcp::weight_semantic::core::complete_graph::complete_graph_tests::" + NEW[0],
    "mcp::weight_semantic::core::complete_graph::complete_graph_tests::" + NEW[1],
    "mcp::rea_model::session::weight::renewal_fixed_b::tests::" + NEW[2],
    "mcp::weight_artifact::cohort::renewal_q147::fixed_b::tests::" + NEW[3],
    "mcp::weight_artifact::cohort::renewal_q147::fixed_b::tests::" + OLD,
)


def test_elf(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("complete built regular executable required")
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        if not 0 < before.st_size <= 512 << 20:
            raise ValueError("root test executable byte cap")
        if stream.read(4) != b"\x7fELF":
            raise ValueError("root test ELF magic")
        stream.seek(0)
        digest = hashlib.file_digest(stream,"sha256").hexdigest()
        after = os.fstat(stream.fileno())
    identity=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    if identity(before)!=identity(after):
        raise ValueError("test ELF changed during authentication")
    return dict(bytes=before.st_size,sha256=digest)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def alive(group):
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def main(mode, output):
    started, cpu = time.monotonic(), time.process_time()
    all_children_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    record = dict(schema="hepta-registered-numeric-optin-official-controls-v1",
        mode=mode, source_commit=os.environ["EXPECTED_SOURCE"], complete=False,
        commands=[], original_inputs_opened=0, private_model_calls=0,
        original_graph_calls=0, DP_calls=0, original_attempts_replayed=False,
        public_controls_executed=0, control_results=[], control_completion_unknown=False, production_adoption=False)
    def save():
        (output/"COMMAND_RESULT.json").write_bytes(encoded(record))
    def command(name, argv, timeout, control_name=None):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        at = time.monotonic()
        item = dict(name=name, argv=argv, timeout_seconds=timeout, status="STARTED")
        record["commands"].append(item)
        save()
        process = None
        if control_name is not None:
            record["selected_controls_requested"]=5
            record["active_control"]=control_name
            record["public_controls_executed"]=None
            record["control_completion_unknown"]=True
            save()
        try:
            with (output/(name+".stdout")).open("xb") as stdout, (output/(name+".stderr")).open("xb") as stderr:
                process = subprocess.Popen(argv, cwd=ROOT, stdout=stdout, stderr=stderr,
                    env=os.environ.copy(), start_new_session=True)
                item["pid"] = process.pid
                save()
                try:
                    status = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    item["timed_out"] = True
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=3)
                    status = process.returncode
            item.update(returncode=status, direct_child_reaped=True,
                process_group_alive_after_wait=alive(process.pid))
            if item["process_group_alive_after_wait"]:
                os.killpg(process.pid, signal.SIGKILL)
                raise RuntimeError("command descendants require official runner cleanup")
            item["status"] = "RETURNED"
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            item.update(waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                wall_seconds=time.monotonic()-at)
            for suffix in ("stdout","stderr"):
                path=output/(name+"."+suffix)
                if path.exists():
                    raw=path.read_bytes()
                    item[suffix]=pin(raw)
                    print(raw.decode(errors="replace"), end="", flush=True)
            if control_name is not None:
                observed="".join((output/(name+"."+suffix)).read_text(errors="replace")
                    for suffix in ("stdout","stderr") if (output/(name+"."+suffix)).exists())
                summary=re.search(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",observed)
                entry=dict(name=control_name, command=name, summary_observed=summary is not None,
                    returncode=item.get("returncode"))
                if summary:
                    entry.update(passed=int(summary.group(2)), failed=int(summary.group(3)),
                        ignored=int(summary.group(4)), name_observed=control_name in observed)
                record["control_results"].append(entry)
                known=all(row["summary_observed"] for row in record["control_results"])
                record["public_controls_executed"]=(sum(row["passed"]+row["failed"]
                    for row in record["control_results"]) if known else None)
                record["public_controls_passed_observed"]=(sum(row["passed"]
                    for row in record["control_results"]) if known else None)
                record["control_completion_unknown"]=not known
                record["active_control"]=None
            save()
            print("NUMERIC_OPTIN_COMMAND "+json.dumps(item,sort_keys=True),flush=True)
        if control_name is not None and not record["control_results"][-1]["summary_observed"]:
            raise RuntimeError("control completion remains unknown: "+name)
        if item.get("timed_out") or (status and control_name is None):
            raise RuntimeError("required command failed: "+name)
        # A known completed assertion failure does not suppress the remaining
        # independent fixed controls. Unknown/timeout cleanup already refuses.
        return status

    try:
        if mode not in ("format","controls"):
            raise ValueError("fixed mode required")
        plan=json.loads((HERE/"EXECUTION_PLAN.json").read_bytes())
        protocol=json.loads((HERE/"PATCH_PROTOCOL.json").read_bytes())
        if plan["phase"] != ("FROZEN_FORMAT_ONLY" if mode=="format" else "FROZEN_FIVE_DIRECT_LIBTEST_R2"):
            raise ValueError("frozen execution phase differs")
        if subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT).decode().strip()!=record["source_commit"]:
            raise ValueError("exact official checkout required")
        before={}
        for entry in protocol["source_files"]:
            path=entry["path"]
            raw=(ROOT/path).read_bytes()
            if pin(raw)!={key:entry[key] for key in ("bytes","sha256")}:
                raise ValueError("source pin differs: "+path)
            before[path]=raw
        if pin(Path(__file__).read_bytes())!=plan["runner"]:
            raise ValueError("command runner pin differs")
        record["source_files_verified"]=len(before)
        record["patch_protocol"]=pin((HERE/"PATCH_PROTOCOL.json").read_bytes())
        command("install-toolchain",["rustup","toolchain","install","1.95.0",
            "--profile","minimal","--component","rustfmt"],240)
        command("rustc-version",["rustc","+1.95.0","--version","--verbose"],15)
        command("cargo-version",["cargo","+1.95.0","--version"],15)
        if mode=="format":
            command("format-root",["cargo","+1.95.0","fmt","--all"],120)
            command("format-bridge",["cargo","+1.95.0","fmt","--manifest-path",
                "qualification/renewal_fixed_b_source_bridge_20261130/Cargo.toml","--all"],60)
            changed=set(filter(None,subprocess.check_output(
                ["git","diff","--name-only","-z"],cwd=ROOT).decode().split("\0")))
            allowed={p for p in before if p.endswith(".rs") and
                not p.startswith("qualification/renewal_numpy_tanh_compat_20261129/")}
            if not changed<=allowed:
                raise ValueError("formatter modified an unapproved or verbatim path: "+repr(sorted(changed-allowed)))
            inventory={}
            for path in sorted(before):
                raw=(ROOT/path).read_bytes()
                target=output/"files"/path
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
                inventory[path]=pin(raw)
            (output/"FILES.json").write_bytes(encoded(inventory))
            record["formatted_changed_files"]=sorted(changed)
            record["formatter_token_changes_for_review"]=[
                p for p in changed if before[p].split()!=(ROOT/p).read_bytes().split()]
            record["compiler_calls"]=0
        else:
            command("format-check-root",["cargo","+1.95.0","fmt","--all","--","--check"],120)
            command("format-check-bridge",["cargo","+1.95.0","fmt","--manifest-path",
                "qualification/renewal_fixed_b_source_bridge_20261130/Cargo.toml","--all","--","--check"],60)
            record["root_compile_attempted"]=True
            command("build-root-test-elf",["cargo","+1.95.0","test","--locked","--lib",
                "--all-features","--no-run","--message-format=json"],1800)
            build_messages=[json.loads(line) for line in
                (output/"build-root-test-elf.stdout").read_text().splitlines() if line.strip()]
            built=[row for row in build_messages if row.get("reason")=="compiler-artifact"
                and row.get("target",{}).get("name")=="hepta_runtime"
                and row.get("target",{}).get("kind")==["lib"]
                and row.get("profile",{}).get("test") is True and row.get("executable")]
            if len(built)!=1 or not any(row.get("reason")=="build-finished" and
                    row.get("success") is True for row in build_messages):
                raise ValueError("one complete root all-feature library test ELF required")
            executable=Path(built[0]["executable"]).resolve(strict=True)
            executable.relative_to((ROOT/"target").resolve())
            elf_pin=test_elf(executable)
            record["test_elf"]=elf_pin
            record["root_all_feature_test_binary_built"]=True
            (output/"TEST_ELF.json").write_bytes(encoded(dict(source_commit=record["source_commit"],
                artifact=built[0], executable=elf_pin, exact_tests=list(FULL))))
            command("list-root-tests",[str(executable),"--list","--format","terse"],30)
            listed=(output/"list-root-tests.stdout").read_text().splitlines()
            if any(listed.count(name+": test")!=1 for name in FULL):
                raise ValueError("every frozen full test name must occur once in this ELF")
            for ordinal,name in enumerate(FULL):
                if test_elf(executable)!=elf_pin:
                    raise ValueError("root test ELF changed before independent control")
                command("control-"+str(ordinal),[str(executable),name,"--exact","--nocapture",
                    "--test-threads","1"],120,control_name=name)
            if test_elf(executable)!=elf_pin:
                raise ValueError("root test ELF changed after controls")
            rows=record["control_results"]
            if (len(rows)!=5 or [row["name"] for row in rows]!=list(FULL)
                    or any(not row["summary_observed"] or row.get("passed")!=1
                        or row.get("failed")!=0 or row.get("ignored")!=0
                        or row.get("returncode")!=0 or not row.get("name_observed") for row in rows)):
                raise ValueError("all five independent exact controls must return one pass")
            raw=b"".join((output/("control-"+str(i)+"."+suffix)).read_bytes()
                for i in range(5) for suffix in ("stdout","stderr"))
            text=re.sub(r"\x1b\[[0-9;]*m","",raw.decode(errors="replace"))
            if text.count("FIXED_B_REGISTERED_INVERSE_PROOF ")!=2 or text.count("EXP235_OPTIN_READOUT_CONTROL ")!=1:
                raise ValueError("complete readout and both inverse reports required")
            readout=json.loads(text.split("EXP235_OPTIN_READOUT_CONTROL ",1)[1].splitlines()[0])
            if (readout["public_synthetic_readouts"]!=10 or readout["qualified_tanh_calls"]!=240
                    or readout["additional_public_tanh_reference_calls"]!=2
                    or readout["fused_fma_and_unfused_pairs_each"]!=3840
                    or not readout["actual_raw4_returned_without_second_readout"]
                    or any(readout[key] for key in ("private_checkpoint_calls","graph_calls","dp_calls"))):
                raise ValueError("observed fixture scope differs")
            record.update(public_controls_executed=5,control_completion_unknown=False,new_controls_passed=4,
                legacy_inverse_regressions_passed=1,public_readout_work=readout,
                root_all_feature_test_binary_built=True)
        record["complete"]=True
    except BaseException as error:
        record["error"]=dict(type=type(error).__name__,message=str(error))
        (output/"failure.traceback").write_text(traceback.format_exc())
    finally:
        (output/"workspace.diff").write_bytes(subprocess.check_output(
            ["git","diff","--no-ext-diff"],cwd=ROOT))
        all_children_after=resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(driver_cpu_seconds=time.process_time()-cpu,
            all_waited_child_cpu_seconds=all_children_after.ru_utime+all_children_after.ru_stime-all_children_before.ru_utime-all_children_before.ru_stime,
            wall_seconds_before_final_receipt=time.monotonic()-started,
            inclusive_cost_scope="After Python imports through workspace diff; command costs are included, not additive. Final receipt encoding, printing and official uploader tail remain outside this interval.")
        record["artifacts"]={str(p.relative_to(output)):pin(p.read_bytes())
            for p in sorted(output.rglob("*")) if p.is_file() and p.name!="COMMAND_RESULT.json"}
        save()
        print("NUMERIC_OPTIN_RESULT "+json.dumps(record,sort_keys=True),flush=True)
    return 0 if record["complete"] else 1


if __name__=="__main__":
    raise SystemExit(main(sys.argv[1],Path(sys.argv[2]).resolve()))
