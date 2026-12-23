"""Prepare declared manager data under complete explicit pins.

This command captures existing inputs and writes a private configuration.
Manager authority and actual native execution remain live qualification steps.
"""
from __future__ import annotations
import argparse
import copy
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import stat
import sys
import time
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
CANONICAL = HERE.parent / "hia_native_read_core826_live_v1"
sys.path.insert(0, str(CANONICAL))
sys.path.insert(0, str(HERE))
import live_read_protocol as protocol
import declared_live_input_contract as contract
import declared_live_selection as selection
from live_input_common import (Capture, absolute, decode, digest, open_path, pin,
                              require, stamp, wire, write_new)

PLAN_SCHEMA = "hepta.hia.native-read-declared-manager-staging-plan.v1"
INPUT_NAMES = {"author", "subject", "profile", "ledger", "entry", "config"}
POLICY_NAMES = {"policy_source", "policy_image", "compiler_input",
                "compiler_output", "compiler_receipt"}
FALSE_FIELDS = ("current_host_authority_observed", "lease_acquired", "lease_released",
    "live_read_qualified", "live_release_qualified", "manager_invoked",
    "manager_success_qualified", "remote_staging_written", "runtime_binary_selected",
    "runtime_provider_invoked", "rust_start_golden_verified", "whole_worker_release_qualified")
DRIVERS = {
    "stage_declared_manager.py": HERE / "stage_declared_manager.py",
    "declared_live_selection.py": HERE / "declared_live_selection.py",
    "declared_live_input_contract.py": HERE / "declared_live_input_contract.py",
    "live_input_common.py": HERE / "live_input_common.py",
    "live_read_protocol.py": CANONICAL / "live_read_protocol.py",
}


def validate_plan(plan):
    contract.closed(plan, ("schema", "output", "evidence_domain", "inputs",
                          "policy", "driver_sources"), "manager staging plan")
    require(plan["schema"] == PLAN_SCHEMA, "explicit manager staging schema required")
    absolute(plan["output"])
    contract.pin_row(plan["evidence_domain"], 65536, external=True)
    contract.closed(plan["inputs"], INPUT_NAMES, "original authored inputs")
    contract.closed(plan["policy"], ("manifest", "files"), "original success policy")
    contract.closed(plan["policy"]["files"], POLICY_NAMES, "complete original policy material")
    contract.closed(plan["driver_sources"], DRIVERS, "complete staging driver closure")
    for row in plan["inputs"].values():
        contract.pin_row(row, 2 << 20, external=True)
    contract.pin_row(plan["policy"]["manifest"], 1 << 20, external=True)
    for row in plan["policy"]["files"].values():
        contract.pin_row(row, 2 << 20, external=True)
    for name, row in plan["driver_sources"].items():
        contract.pin_row(row, 1 << 20, external=True)
        require(row["path"] == str(DRIVERS[name]), "staging driver origin differs")


def check_manifest(raw, selected_domain, policy):
    manifest = decode(raw)
    contract.closed(manifest, (*POLICY_NAMES, "compiler_sha256", "cold_qualified",
        "whole_stack_closure", "profile", "schema"), "original success policy manifest")
    require(manifest["schema"] == "hepta.hia.worker-terminal-success-native-manifest.v1"
            and manifest["profile"] == protocol.PROFILE
            and manifest["cold_qualified"] is False
            and manifest["whole_stack_closure"] is False
            and manifest["compiler_sha256"]
                == selected_domain.domain["source"]["retained_b3"]["sha256"],
            "original success policy identity differs")
    for name in POLICY_NAMES:
        row = contract.closed(manifest[name], ("path", "sha256"), "original policy locator")
        require(row == {key: policy[name][key] for key in ("path", "sha256")},
                "complete original policy locator differs")
    require(manifest["policy_source"]["sha256"] == protocol.POLICY_SOURCE
            and manifest["compiler_input"]["sha256"] == protocol.POLICY_SOURCE
            and manifest["policy_image"]["sha256"] == protocol.POLICY_IMAGE,
            "original success source or image differs")
    return manifest


def compose(raw_inputs, selected_domain, manifest_raw, manifest_locator):
    """Return a data draft; the capture owner supplies the final source check."""
    require(pin(manifest_raw) == contract.pin_row(manifest_locator, 1 << 20, external=True),
            "complete independently selected policy manifest differs")
    subject_raw = raw_inputs["subject"]
    profile = decode(raw_inputs["profile"])
    subject, ledger = selected_domain.check_inputs(subject_raw, profile, raw_inputs["ledger"], protocol)
    entry = decode(raw_inputs["entry"])
    require(entry["profile"] == contract.PROFILE
            and entry["subject_sha256"] == digest(subject_raw)
            and entry["identity"] == subject["identity"]
            and entry["limits"] == protocol.LIMITS, "original entry differs")
    original = decode(raw_inputs["config"])
    require(wire(original) == raw_inputs["config"]
            and original.get("hia_native_read") == profile
            and "hia_worker_terminal" not in original
            and original.get("hia_worker") is None,
            "one unmodified declared Read configuration required")
    config = copy.deepcopy(original)
    host = config["hosts"][profile["host"]]
    policy_root = absolute(str(Path(absolute(manifest_locator["path"])).parent))
    prefixes = host["allowed_read_path_prefixes"]
    require(type(prefixes) is list and len(prefixes) == len(set(prefixes))
            and all(absolute(value) for value in prefixes)
            and policy_root not in prefixes, "one new original policy read prefix required")
    host["allowed_read_path_prefixes"].append(policy_root)
    config["hia_worker_terminal"] = {
        "profile": protocol.PROFILE, "manifest": manifest_locator["path"],
        "manifest_sha256": digest(manifest_raw)}
    authority = {"controller_state_dir": config["state_dir"],
        "execution_mode": host["execution_mode"], "host": profile["host"],
        "remote_state_dir": host["remote_state_dir"], "ssh_target": host["ssh_target"],
        "worker_state_root": profile["state_root"]}
    require(digest(wire(authority, False)) == ledger["authority_sha256"],
            "staging cannot change the original authority")
    staged = {"schema": selection.STAGING_SCHEMA, "scope": selection.STAGING_SCOPE,
        "phase": "LOCAL_DATA_PREPARED", "evidence_domain": selected_domain.selected,
        "business_source": selected_domain.domain["source"],
        "helper_core": selected_domain.core, "component_evidence": subject["evidence"],
        "profile": protocol.PROFILE, "manager_scope": protocol.MANAGER_SCOPE,
        "limits": protocol.LIMITS, "journal_root": ledger["journal_root"],
        "authority_sha256": ledger["authority_sha256"], "authority": authority,
        "original_subject_profile_ledger_entry_unchanged": True,
        "source_before_after_equal": False,
        "original_inputs": {"selection/" + key + ".json": pin(raw_inputs[key])
                            for key in ("subject", "profile", "ledger", "entry")},
        "configuration_changes": ["hia_worker_terminal",
            "hosts." + profile["host"] + ".allowed_read_path_prefixes:+" + policy_root],
        **{name: False for name in FALSE_FIELDS}}
    staged["original_inputs"]["selection/runtime-config.json"] = pin(raw_inputs["config"])
    outputs = {"runtime-config.json": wire(config),
               "success-manifest.original.json": manifest_raw}
    staged["outputs"] = {name: pin(raw) for name, raw in outputs.items()}
    return config, profile, staged, outputs


def create_private_output(output):
    """Create through a captured parent; reject symlink ancestors before mutation."""
    parent = open_path(output.parent, directory=True)
    try:
        before = os.fstat(parent)
        require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid()
                and not before.st_mode & 0o022, "owned output parent required")
        try:
            os.mkdir(output.name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            raise ValueError("new private output required; preserve prior attempts") from None
        child = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                        | os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(child)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o700,
                    "new private output identity differs")
            fresh = open_path(output, directory=True)
            try:
                require(stamp(os.fstat(fresh)) == stamp(info),
                        "new private output locator changed")
            finally:
                os.close(fresh)
        finally:
            os.close(child)
    finally:
        os.close(parent)


def publish_staging(path, raw):
    """Publish only after all fallible writes, syncs and descriptor closes."""
    require(sys.platform == "linux", "declared manager staging requires the Linux profile")
    library = ctypes.CDLL(None, use_errno=True)
    rename = getattr(library, "renameat2", None)
    require(rename is not None, "atomic no-replace publication is unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                      ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    path = Path(absolute(str(path)))
    require(path.name == "STAGING.json", "one final staging publication required")
    pending = path.parent / ".STAGING.pending"
    expected = pin(raw)
    write_new(pending, raw)
    with Capture(pending, expected, time.monotonic() + 20,
                 maximum=2 << 20, mode=0o400) as captured:
        captured.check()
    result = {"path": str(path), **expected, "mode": 0o400}
    # All data and pending-directory writes are already synced. A crash may
    # leave the pending name; this preparation does not claim reboot recovery.
    # The atomic no-replace rename is the final filesystem operation. There is
    # deliberately no descriptor close or sync that can fail after publication.
    if rename(-100, os.fsencode(pending), -100, os.fsencode(path), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(path))
    return result


def stage(plan, *, plan_source=None):
    os.umask(0o077)
    output = None
    created = False
    deadline = time.monotonic() + 20
    try:
        with ExitStack() as stack:
            captures = []
            def capture(row, maximum):
                value = stack.enter_context(Capture(row["path"],
                    {key: row[key] for key in ("bytes", "sha256")}, deadline, maximum=maximum))
                captures.append(value)
                return value
            if plan_source is not None:
                contract.pin_row(plan_source, 2 << 20, external=True)
                original_plan = capture(plan_source, 2 << 20)
                require(decode(original_plan.raw) == plan, "complete original plan differs")
            validate_plan(plan)
            require(Path(__file__).absolute() == DRIVERS["stage_declared_manager.py"]
                    and Path(protocol.__file__).absolute() == DRIVERS["live_read_protocol.py"]
                    and Path(contract.__file__).absolute() == DRIVERS["declared_live_input_contract.py"]
                    and Path(selection.__file__).absolute() == DRIVERS["declared_live_selection.py"]
                    and Path(sys.modules["live_input_common"].__file__).absolute()
                        == DRIVERS["live_input_common.py"], "complete staging module origins differ")
            output = Path(plan["output"])
            create_private_output(output)
            created = True
            drivers = {name: capture(row, 1 << 20) for name, row in plan["driver_sources"].items()}
            domain = capture(plan["evidence_domain"], 65536)
            selected = selection.DeclaredLiveSelection(domain.raw, plan["evidence_domain"])
            inputs = {name: capture(row, 2 << 20) for name, row in plan["inputs"].items()}
            raw = {name: value.raw for name, value in inputs.items()}
            author = decode(raw["author"])
            require(author["schema"] == "hepta.hia.native-read-declared-live-input-author.v1"
                    and author["phase"] == "SOURCE_INPUTS_PREPARED" and author["passed"] is True
                    and author["source_after"] is True and author["cleanup_errors"] == []
                    and author["helper_core"] == contract.CORE
                    and author["runtime_checker_source"] == contract.RUNTIME
                    and author["independent_evidence_domain"] == domain.row()
                    and author["declared_source"] == selected.domain,
                    "complete original declared input author required")
            for name in ("native_worker_executed", "journal_initialized", "lease_acquired",
                         "live_read_qualified", "live_release_qualified",
                         "manager_success_qualified", "whole_worker_release_qualified"):
                require(author[name] is False, "input author cannot supply live authority")
            expected_names = {"subject.json", "profile.json", "ledger.json",
                              "entry.json", "runtime-config.json"}
            require(set(author["selection"]) == expected_names,
                    "complete original authored selection required")
            for name in ("subject", "profile", "ledger", "entry", "config"):
                filename = "runtime-config.json" if name == "config" else name + ".json"
                require(author["selection"][filename] == inputs[name].row(),
                        "staging must preserve the original authored input")
            manifest = capture(plan["policy"]["manifest"], 1 << 20)
            policy = {name: capture(row, 2 << 20)
                      for name, row in plan["policy"]["files"].items()}
            check_manifest(manifest.raw, selected, plan["policy"]["files"])
            require(policy["policy_source"].raw == policy["compiler_input"].raw,
                    "original success compiler input differs")
            config, profile, staged, outputs = compose(
                raw, selected, manifest.raw, plan["policy"]["manifest"])
            staged["original_inputs"]["AUTHOR.json"] = pin(raw["author"])
            staged["driver_sources"] = {name: value.row() for name, value in drivers.items()}
            staged["policy_captures"] = {name: value.row() for name, value in policy.items()}
            staged["policy_manifest_capture"] = manifest.row()
            staged["policy_compilation_replayed"] = False
            if plan_source is not None:
                staged["original_plan_capture"] = original_plan.row()
            for name, value in outputs.items():
                write_new(output / name, value)
            for value in captures:
                value.check()
            staged["source_before_after_equal"] = True
            local = {**raw, "config": outputs["runtime-config.json"],
                     "success_manifest": manifest.raw, "staging": wire(staged)}
            selected.check_staging(local, config, profile, raw["ledger"], protocol)
        # Input and plan close failures are failures of this preparation. Publish
        # the success record only after the complete capture owner has closed.
        staged["input_captures_closed"] = True
        result = publish_staging(output / "STAGING.json", wire(staged))
        return {"passed": True, "report": result,
                "manager_invoked": False, "live_read_qualified": False}
    except BaseException as error:
        if created:
            failure = {"schema": "hepta.hia.native-read-declared-manager-staging-failure.v1",
                       "passed": False, "error": {"type": type(error).__name__,
                       "message": str(error), "traceback": traceback.format_exc()},
                       **{name: False for name in FALSE_FIELDS}}
            try:
                write_new(output / "FAILED.json", wire(failure), 0o600)
            except BaseException as secondary:
                error.add_note("staging failure publication: " + repr(secondary))
        raise


def stage_from_plan(row):
    contract.pin_row(row, 2 << 20, external=True)
    with Capture(row["path"], {key: row[key] for key in ("bytes", "sha256")},
                 time.monotonic() + 30, maximum=2 << 20) as captured:
        plan = decode(captured.raw)
        captured.check()
    # Recapture the same independent pin into stage's complete input lifecycle.
    return stage(plan, plan_source=row)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--plan-bytes", type=int, required=True)
    args = parser.parse_args()
    result = stage_from_plan({"path": args.plan, "bytes": args.plan_bytes,
                              "sha256": args.plan_sha256})
    print(wire(result).decode(), end="")


if __name__ == "__main__":
    main()
