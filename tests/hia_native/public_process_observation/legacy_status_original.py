#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full original status_record, helper owners and direct SSH methods.

The actual original Rust helper process implementation executes sealed products.
Only the already admitted host/record, direct capture and monotonic observations
are named test endpoints. Neither a snapshot shortcut nor a replacement status
policy is compiled into this oracle.
"""
import json
import os
from pathlib import Path
import tomllib

T="tests/hia_native/public_process_observation/"
STATUS_SHA="249494e0f165fb2308c0f3754b17b556525c2398d8bbd6daa015fbd30078d8f7"

def derive(args,guard,support):
    authority=args.status_source/"status_owner_original.py"
    raw=guard.capture(authority)
    assert support.pin(raw)["sha256"]==STATUS_SHA
    before=support.selected_source(raw.decode(),("derive",))
    old='"status_owner_original_driver.rs"';new='"legacy_status_original_driver.rs"'
    assert before.count(old)==1 and new not in before
    after=before.replace(old,new)
    assert after.replace(new,old)==before
    import ast
    base=support.module("legacy_status_full_original_status_derivation",authority,after,
        dict(ast=ast,T=T))
    source,helper,proof=base.derive(args,guard,support)
    path=args.runtime/(T+"qualify_binding.py")
    parser=support.module("legacy_status_exact_original_items",path,
        support.selected_source(guard.capture(path).decode(),("exact_item",)))
    exact=parser.exact_item
    jobs=guard.capture(args.runtime/"src/mcp/runtime/jobs.rs").decode()
    ssh=guard.capture(args.runtime/"src/mcp/runtime/ssh.rs").decode()
    std=guard.capture(args.rust_std/"time.rs").decode()
    unix=guard.capture(args.rust_std/"sys/pal/unix/time.rs").decode()
    guard.capture(args.rust_std/"sys/time/unix.rs")
    items={};clock_projections={}
    def item(label,text,anchor,end="\n}",clock=False):
        original=exact(text,anchor,end)
        items[label]=dict(source=support.pin(original.encode()),anchor=anchor,end=end)
        result=original
        if clock:
            result=original.replace("tokio::time::Instant","crate::fixed_clock::Instant")
            assert result!=original and result.replace("crate::fixed_clock::Instant","tokio::time::Instant")==original
            clock_projections[label]=dict(original=support.pin(original.encode()),derived=support.pin(result.encode()),
                only_fixed_monotonic_dependency_substitution=True)
        return result
    ssh_specs=(
        ("shell_quote","pub fn shell_quote(",False),("ssh_base","pub fn ssh_base(",False),
        ("run_capture_until","async fn run_capture_until(",True),
        ("run_jobctl","pub async fn run_jobctl(",True),("decode_jobctl","fn decode_jobctl(",False),
        ("run_python_json","pub async fn run_python_json<",False),
        ("run_python_json_with_interpreter","pub async fn run_python_json_with_interpreter<",True),
        ("validate_python_interpreter","pub(crate) fn validate_python_interpreter(",False),
        ("python_json_command","fn python_json_command(",False),
        ("decode_remote_json","fn decode_remote_json<",False),
        ("JobObservation","pub(super) enum JobObservation<'a>",False))
    legacy=[item("status_record",jobs,"async fn status_record("),
        item("private_remote_code",jobs,"fn private_remote_code("),
        item("bound_remote_code",jobs,"fn bound_remote_code(")]
    for name in ("PRIVATE_DIRECTORY_CODE","BOUND_OBSERVATION_CODE","STATUS_CODE"):
        legacy.append(item(name,jobs,"const "+name+":",'"#;'))
    fragments={
        "ORIGINAL_SSH_METHODS":"\n\n".join(item(name,ssh,anchor,clock=clock) for name,anchor,clock in ssh_specs),
        "ORIGINAL_LEGACY_CONTROL":"\n\n".join(legacy),
        "ORIGINAL_TIMESPEC":item("Timespec",unix,"pub(crate) struct Timespec {"),
        "ORIGINAL_UNCHECKED":item("Timespec::new_unchecked",unix,"    const unsafe fn new_unchecked(","\n    }"),
        "ORIGINAL_ADD_DURATION":item("Timespec::checked_add_duration",unix,"    pub fn checked_add_duration(","\n    }"),
        "ORIGINAL_INSTANT_ADD":item("Instant::add",std,"impl Add<Duration> for Instant {")}
    text=source.decode()
    for token,value in fragments.items():
        assert text.count(token)==1,token
        text=text.replace(token,value)
    source=text.encode()
    proof.update(original_status_deriver_full_inverse=dict(authority=support.pin(raw),
        original=support.pin(before.encode()),derived=support.pin(after.encode()),
        only_driver_basename_changed=True,whole_original_function_restored=True),
        original_status_record_and_direct_ssh_fragments=items,clock_dependency_projections=clock_projections,
        generated_source=support.pin(source),complete_original_status_record_executed=True,
        complete_original_direct_system_and_Python_methods_executed=True,
        original_installed_and_initial_environment_helper_selection=True,
        original_status_schedule_terminal_lifecycle_and_helper_source_retained=True,
        prior_admitted_host_record_endpoints=True,physical_SSH_capture_is_test_endpoint=True,
        monotonic_samples_are_test_inputs=True,pool_routes_qualified=False,
        pool_environment_and_legacy_routes_qualified=False)
    return source,helper,proof

def build(args,guard,commands,support):
    authority=args.status_source/"status_owner_original.py"
    raw=guard.capture(authority)
    assert support.pin(raw)["sha256"]==STATUS_SHA
    before=support.selected_source(raw.decode(),("build",));after=before
    replacements=(( '"original-status"','"original-legacy-status"'),
                  ('"status-','"legacy-status-'),
                  ('original-installed-status','original-direct-legacy-status'))
    counts=[]
    for old,new in replacements:
        count=after.count(old);assert count and new not in after
        after=after.replace(old,new);counts.append(count)
    inverse=after
    for (old,new),count in reversed(list(zip(replacements,counts))):
        assert inverse.count(new)==count
        inverse=inverse.replace(new,old)
    assert inverse==before
    module=support.module("legacy_status_full_original_build",authority,after,
        dict(derive=derive,Path=Path,json=json,os=os,tomllib=tomllib))
    binary,proof=module.build(args,guard,commands,support)
    proof["normal_builder_full_inverse"]=dict(authority=support.pin(raw),original=support.pin(before.encode()),
        derived=support.pin(after.encode()),whole_original_function_restored=True)
    return binary,proof
