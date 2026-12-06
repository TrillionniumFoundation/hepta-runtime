#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original complete read/SSH methods with named capture, clock and audit endpoints."""
import json
from pathlib import Path

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
BUILD_AUTHORITY_SHA="249494e0f165fb2308c0f3754b17b556525c2398d8bbd6daa015fbd30078d8f7"


def derive(args,guard,support):
    path=args.runtime/(T+"qualify_binding.py")
    raw=guard.capture(path)
    parser=support.module("legacy_read_original_exact_item",path,
        support.selected_source(raw.decode(),("exact_item",)))
    exact=parser.exact_item
    jobs=guard.capture(args.runtime/"src/mcp/runtime/jobs.rs").decode()
    ssh=guard.capture(args.runtime/"src/mcp/runtime/ssh.rs").decode()
    standard=guard.capture(args.rust_std/"time.rs").decode()
    unix=guard.capture(args.rust_std/"sys/pal/unix/time.rs").decode()
    guard.capture(args.rust_std/"sys/time/unix.rs")
    items={};changes={}
    def item(label,text,anchor,end="\n}",clock=False):
        original=exact(text,anchor,end)
        items[label]=dict(source=support.pin(original.encode()),anchor=anchor,end=end)
        result=original
        if clock:
            result=original.replace("tokio::time::Instant","crate::fixed_clock::Instant")
            assert result!=original and result.replace("crate::fixed_clock::Instant","tokio::time::Instant")==original
            changes[label]=dict(original=support.pin(original.encode()),derived=support.pin(result.encode()),
                                only_fixed_clock_dependency_substitution=True)
        return result
    method_specs=(
        ("shell_quote","pub fn shell_quote(",False),
        ("ssh_base","pub fn ssh_base(",False),
        ("run_capture_until","async fn run_capture_until(",True),
        ("run_jobctl","pub async fn run_jobctl(",True),
        ("decode_jobctl","fn decode_jobctl(",False),
        ("run_python_json","pub async fn run_python_json<",False),
        ("run_python_json_with_interpreter","pub async fn run_python_json_with_interpreter<",True),
        ("validate_python_interpreter","pub(crate) fn validate_python_interpreter(",False),
        ("python_json_command","fn python_json_command(",False),
        ("decode_remote_json","fn decode_remote_json<",False),
        ("JobObservation","pub(super) enum JobObservation<'a>",False),
    )
    ssh_methods="\n\n".join(item(name,ssh,anchor,clock=clock) for name,anchor,clock in method_specs)
    job_methods=[item("read_job",jobs,"pub async fn read_job("),
        item("private_remote_code",jobs,"fn private_remote_code("),
        item("bound_remote_code",jobs,"fn bound_remote_code(")]
    for name in ("PRIVATE_DIRECTORY_CODE","BOUND_OBSERVATION_CODE","READ_CODE"):
        job_methods.append(item(name,jobs,"const "+name+":",'"#;'))
    constants=[line for line in jobs.splitlines() if line.startswith("const MAX_LOG_READ_BYTES:")]
    assert len(constants)==1
    job_methods.append(constants[0]);items["MAX_LOG_READ_BYTES"]=support.pin(constants[0].encode())
    replacements={"ORIGINAL_SSH_METHODS":ssh_methods,"ORIGINAL_JOB_METHODS":"\n\n".join(job_methods),
        "ORIGINAL_TIMESPEC":item("Timespec",unix,"pub(crate) struct Timespec {"),
        "ORIGINAL_UNCHECKED":item("Timespec::new_unchecked",unix,"    const unsafe fn new_unchecked(","\n    }"),
        "ORIGINAL_ADD_DURATION":item("Timespec::checked_add_duration",unix,"    pub fn checked_add_duration(","\n    }"),
        "ORIGINAL_INSTANT_ADD":item("Instant::add",standard,"impl Add<Duration> for Instant {")}
    driver=guard.capture(args.source/"legacy_read_original_driver.rs").decode()
    source=driver
    for token,value in replacements.items():
        assert source.count(token)==1,token
        source=source.replace(token,value)
    return source.encode(),dict(complete_original_fragments=items,mechanical_clock_projection=changes,
        generated_source=support.pin(source.encode()),complete_read_job_and_SSH_methods_executed=True,
        fixed_std_1_95_checked_add_and_nonchecked_add_bodies_executed=True,
        check_ref_and_config_are_prior_admitted_inputs=True,physical_capture_is_test_endpoint=True,
        final_audit_is_identity_endpoint=True,final_public_result_not_claimed=True)


def build(args,guard,commands,support):
    # Reuse the qualified full original graph/feature/library/source/artifact
    # construction, with a byte-exact inverse for this small package's names.
    path=args.original_build_support
    raw=guard.capture(path)
    assert support.pin(raw)["sha256"]==BUILD_AUTHORITY_SHA
    before=support.selected_source(raw.decode(),("build",))
    after=before
    edits=[("raw,helper,proof=derive(args,guard,support)","raw,proof=derive(args,guard,support)"),
           ('    (source/"mcp/original_helper.rs").write_bytes(helper)\n',""),
           ('"original-status"','"original-legacy-read"'),
           ('"status-','"legacy-read-'),
           ('original-installed-status','original-direct-legacy-read')]
    applied=[]
    for old,new in edits:
        count=after.count(old)
        if not count:continue
        after=after.replace(old,new);applied.append((old,new,count))
    # The removed write is restored at its original neighbor during inversion.
    inverse=after
    for old,new,count in reversed(applied):
        if new:
            assert inverse.count(new)==count,(old,new)
            inverse=inverse.replace(new,old)
        else:
            anchor='    (source/"hia_tool_catalog.json").write_bytes('
            assert inverse.count(anchor)==1
            inverse=inverse.replace(anchor,old+anchor)
    assert inverse==before
    import os,tomllib
    module=support.module("legacy_read_original_normal_build",path,after,
        dict(derive=derive,Path=Path,json=json,os=os,tomllib=tomllib))
    binary,proof=module.build(args,guard,commands,support)
    proof["normal_builder_full_inverse"]=dict(authority=support.pin(raw),original=support.pin(before.encode()),
        derived=support.pin(after.encode()),whole_original_function_restored=True)
    return binary,proof
