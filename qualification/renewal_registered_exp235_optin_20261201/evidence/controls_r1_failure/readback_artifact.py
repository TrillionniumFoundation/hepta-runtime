#!/usr/bin/env python3
"""Read one official public-control artifact; does not import the study or execute it."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()

def main(archive_path, destination, expected_source):
    source = Path(archive_path)
    output = Path(destination)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    archive = source.read_bytes()
    result = {"schema":"hepta-registered-numeric-optin-artifact-readback-v1",
              "source_commit":expected_source, "archive":pin(archive),
              "original_inputs_opened":0, "models_executed":0, "DP_calls":0,
              "scope":"Independent bytes/CRC/JSON and command-prefix validation only; official job outcome is separately required."}
    with zipfile.ZipFile(source) as z:
        infos = z.infolist()
        names = [i.filename for i in infos]
        if len(names) != len(set(names)):
            raise ValueError("duplicate artifact names")
        if sum(i.file_size for i in infos) > 128*1024*1024:
            raise ValueError("unexpected public artifact size")
        for info in infos:
            path = Path(info.filename)
            if path.is_absolute() or ".." in path.parts or info.flag_bits & 1:
                raise ValueError("unsafe artifact entry")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("artifact symlink")
        if z.testzip() is not None:
            raise ValueError("artifact CRC failure")
        members = {i.filename:z.read(i) for i in infos if not i.is_dir()}
    record = json.loads(members["COMMAND_RESULT.json"])
    if record["source_commit"] != expected_source or record["mode"] != "controls":
        raise ValueError("official source/mode mismatch")
    declared = record["artifacts"]
    if set(members) != set(declared) | {"COMMAND_RESULT.json"}:
        raise ValueError("artifact exact coverage mismatch")
    for name, expected in declared.items():
        if pin(members[name]) != expected:
            raise ValueError("artifact member digest mismatch: "+name)
    for command in record["commands"]:
        for suffix in ("stdout","stderr"):
            if suffix in command:
                name=command["name"]+"."+suffix
                if name not in members or pin(members[name]) != command[suffix]:
                    raise ValueError("command output commitment mismatch")
    for key in ("original_inputs_opened","private_model_calls","original_graph_calls","DP_calls"):
        if record[key] != 0:
            raise ValueError("unexpected original work")
    diff_unchanged = members.get("workspace.diff") == b""
    result.update(
        complete_artifact_readback=True,
        artifact_files=len(members),
        artifact_zip_members=len(infos),
        command_result=pin(members["COMMAND_RESULT.json"]),
        member_pins={name:pin(raw) for name,raw in sorted(members.items())},
        wrapper_complete=record["complete"],
        wrapper_error=record.get("error"),
        control_completion_unknown=record.get("control_completion_unknown",False),
        public_controls_executed=record.get("public_controls_executed"),
        new_controls_passed=record.get("new_controls_passed"),
        legacy_inverse_regressions_passed=record.get("legacy_inverse_regressions_passed"),
        source_workspace_unchanged=diff_unchanged,
        production_adoption=False,
        full_numpy_gate_qualified=False,
        generated_h_raw4_parity_qualified=False,
        model_quality_verified=False)
    if record["complete"]:
        if (record.get("public_controls_executed") != 5 or
            record.get("new_controls_passed") != 4 or
            record.get("legacy_inverse_regressions_passed") != 1 or
            record.get("control_completion_unknown") is not False or not diff_unchanged):
            raise ValueError("claimed completion lacks exact five-control/source closure")
        for command in record["commands"]:
            if (command.get("returncode") != 0 or
                command.get("direct_child_reaped") is not True or
                command.get("process_group_alive_after_wait") is not False):
                raise ValueError("claimed completion lacks command termination")
    for name,raw in members.items():
        target=output/"artifact"/name
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as f:
            f.write(raw)
    (output/"READBACK.json").write_bytes(encoded(result))
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main(*sys.argv[1:]))
