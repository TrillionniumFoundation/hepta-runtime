"""Bind and copy the already linked ELF; never assemble, emit, link or load it."""
from pathlib import Path
import os
from io_support import need, read_pin, decode, digest

PRIOR_KEY = "wsp601614-hia-midpoint-cut-aggregate40-20261221-v1"
ELF_SHA = "d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712"
ELF_BYTES = 71696
IMPORTS = ["abort", "memset"]
COPIES = ("CORE_PROGRAM.json", "MACHINE_TEXT.bin", "MACHINE_OBJECT.o",
          "EMISSION_RECEIPT.json", "BUILD_RESULT.json", "COMMAND_LOG.json",
          "midpoint_aggregate.so")


def loaded_libc_metadata(p):
    """Read loaded-file identity only; no memset/dlsym/dladdr probe call."""
    libpin = p["runtime_libc_pin"]
    data = read_pin(libpin)
    need(libpin["resolved"] == p["host"]["libc"], "exact retained libc path")
    st = Path(libpin["resolved"]).stat()
    with open("/proc/self/maps", "rb") as f:
        raw = f.read((1 << 20) + 1)
    need(len(raw) <= 1 << 20 and raw.endswith(b"\n"), "bounded complete mapped-file metadata")
    matched = []
    for line in raw.decode("ascii").splitlines():
        parts = line.split(None, 5)
        if len(parts) != 6 or parts[5] != libpin["resolved"]:
            continue
        device = tuple(int(x, 16) for x in parts[3].split(":"))
        need(device == (os.major(st.st_dev), os.minor(st.st_dev)) and
             int(parts[4]) == st.st_ino, "loaded libc inode/device agrees with pinned file")
        matched.append({"range": parts[0], "permissions": parts[1], "offset": parts[2],
                        "device": parts[3], "inode": int(parts[4]), "path": parts[5]})
    need(matched, "pinned libc is actually mapped in this worker")
    return {"path": libpin["resolved"], "bytes": len(data), "sha256": digest(data),
            "mapped_segments": matched, "direct_helper_probe_calls": 0,
            "scope": "pinned loaded libc file and ordinary loader trust; no general symbol-refinement proof"}


def retain_once(p, ev):
    raw = {name: read_pin(item) for name, item in p["retained_actual_files"].items()}
    manifest = decode(raw["ACTUAL_FILE_MANIFEST.json"])
    need(manifest["count"] == len(manifest["files"]) == 19 and
         manifest["bytes"] == 470011 and manifest["complete_readback"] is True,
         "complete original failed execution inventory")
    indexed = set()
    for item in manifest["files"]:
        name = item["path"]
        need(name not in indexed and name in raw, "unique retained original payload")
        indexed.add(name)
        need(len(raw[name]) == item["bytes"] and digest(raw[name]) == item["sha256"],
             "complete original payload bytes")
    need(set(raw) == indexed | {"ACTUAL_FILE_MANIFEST.json", "LAUNCH_RESULT.json", "COMPLETION.json"},
         "all original payload and terminal records; no omitted ELF")
    launch, result = decode(raw["LAUNCH_RESULT.json"]), decode(raw["worker/RESULT.json"])
    complete = decode(raw["COMPLETION.json"])
    protocol_raw = read_pin(p["prior_protocol_pin"])
    prior = decode(protocol_raw)
    need(prior["key"] == launch["key"] == result["key"] == complete["key"] == PRIOR_KEY and
         launch["protocol_sha256"] == result["protocol_sha256"] == digest(protocol_raw),
         "same original scientific identity")
    need(launch["passed"] is False and result["passed"] is False and complete["passed"] is False and
         launch["child_returncode"] == 1 and launch["raw_wait_status"] == 256 and
         launch["full_collection"] is True and launch["immutable_after"] is True and
         launch["unknown_execution_prefix"] is False and launch["cleanup_actions"] == [],
         "original normal complete pre-target failure; not an unknown or success")
    for name in ("LAUNCH_RESULT.json", "ACTUAL_FILE_MANIFEST.json"):
        field = "launch_result" if name == "LAUNCH_RESULT.json" else "actual_files_manifest"
        need(complete[field] == {"bytes": len(raw[name]), "sha256": digest(raw[name])},
             "original completion mirror")
    zero_names = ("factory_intents", "factory_returns", "reference_intents", "reference_returns",
                  "ELF_load_intents", "ELF_load_returns", "target_intents", "target_returns",
                  "cut_target_intents", "cut_target_returns", "aggregate_target_intents",
                  "aggregate_target_returns", "Actor_calls", "DP_calls", "training_steps",
                  "actual_checkpoint_calls", "old_qualification_calls", "source_text_calls")
    need(all(result["counters"][name] == 0 for name in zero_names) and
         launch["worker_counters"] == result["counters"] and result["pending"] is None and
         launch["worker_pending"] is None, "first40 references and targets remain unconsumed")
    need(result["compiler_entries"] == {"assemble": 1, "verify": 3, "emit": 2, "compile": 1} and
         result["error"] == "ValueError('only explicit trap import; no general math/host callbacks')",
         "specific original harness import-list failure after successful build")
    events = [decode(line) for line in raw["worker/EVENTS.jsonl"].splitlines()]
    need([e["event_ordinal"] for e in events] == [0, 1, 2] and
         [e["phase"] for e in events] == ["all_inputs_checked", "before_one_assembly", "before_one_compile"],
         "original three-event prefix")
    build = decode(raw["worker/BUILD_RESULT.json"])
    elf = raw["worker/midpoint_aggregate.so"]
    need(len(elf) == build["artifact_bytes"] == ELF_BYTES and
         digest(elf) == build["artifact_sha256"] == ELF_SHA,
         "one retained exact linked ELF")
    need(build["ok"] is True and build["status"] == "native_emitted_not_executed" and
         build["implementation_sha256"] == p["compiler_implementation_sha256"] and
         build["exports"] == build["binary_inventory"]["dynamic_exports"] == p["expected_public_exports"] and
         build["foreign_buffer_exports"] == p["foreign_buffer_exports"] and
         build["binary_inventory"]["unresolved_imports"] == IMPORTS and
         build["binary_inventory"]["source_exports_rechecked"] is True,
         "complete retained exports, ABI extents, compiler and exact libc imports")
    need(build["core_sha256"] == digest(raw["worker/CORE_PROGRAM.json"]) and
         build["machine_text_sha256"] == digest(raw["worker/MACHINE_TEXT.bin"]) and
         build["object_sha256"] == digest(raw["worker/MACHINE_OBJECT.o"]),
         "original Core/object/text lineage")
    commands = decode(raw["worker/COMMAND_LOG.json"])
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version" and
         "-shared" in commands[1]["argv"] and "-lc" in commands[1]["argv"] and
         all(x["status"] == "completed" and x["returncode"] == 0 for x in commands),
         "recorded original version and libc link; no new command")
    need(p["entry_caps"]["assemble"] == p["entry_caps"]["verify"] ==
         p["entry_caps"]["emit"] == p["entry_caps"]["compile"] ==
         p["entry_caps"]["linker_version"] == p["entry_caps"]["shared_link"] == 0,
         "new contract forbids all build operations")
    libc = loaded_libc_metadata(p)
    for name in COPIES:
        ev.put(name, raw["worker/" + name])
    report = {"schema": "hepta.midagg40.retained-build-binding.v2", "prior_key": PRIOR_KEY,
              "prior_protocol_sha256": digest(protocol_raw), "prior_passed": False,
              "prior_normal_pre_target_failure": True, "prior_compiler_entries": result["compiler_entries"],
              "prior_aggregate_CPU_seconds": launch["aggregate_CPU_seconds"],
              "new_compiler_commands": 0, "ELF_bytes": len(elf), "ELF_sha256": ELF_SHA,
              "exports": build["exports"], "foreign_buffer_exports": build["foreign_buffer_exports"],
              "native_external_imports": IMPORTS, "loaded_libc": libc,
              "direct_exported_helper_calls": 0, "native_memset_calls_instrumented": False,
              "memset_calls_implied_by_complete_successful_source_paths": 46,
              "source_fill_sites": 6, "maximum_one_fill_bytes": 10400,
              "claims": "Exact retained bytes; fixed standard libc clearing is part of the trusted runtime. No executed40 result yet."}
    ev.json("REUSE_BUILD_BINDING.json", report)
    ev.event({"phase": "retained_ELF_verified", "ELF_sha256": ELF_SHA,
              "new_compiler_entries": {"assemble": 0, "verify": 0, "emit": 0, "compile": 0},
              "native_external_imports": IMPORTS})
    return ELF_SHA
