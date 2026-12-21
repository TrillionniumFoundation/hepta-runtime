"""After-only validation of retained complete bytes; no target/reference imports."""
from pathlib import Path
import struct
from io_support import need, read_file, decode, digest

MAGIC = 0x3146343041474D48


def rows(raw):
    out = []
    for line in raw.splitlines():
        need(line, "nonempty complete JSONL line")
        out.append(decode(line))
    need(not raw or raw.endswith(b"\n"), "complete JSONL tail")
    return out


def frames(raw):
    out = []
    offset = 0
    while offset < len(raw):
        need(len(out) < 40 and offset + 128 <= len(raw), "complete bounded frame header")
        header = struct.unpack_from("<16Q", raw, offset)
        magic, version, ordinal, entry = header[:4]
        lengths, maps = header[4:7], header[7:10]
        need(magic == MAGIC and version == 1 and ordinal == len(out) and entry in (0, 1),
             "ordered fixed frame identity")
        need(header[10:] == (64, 0, 0, 0, 0, 0) and
             all(m in (4096, 8192, 12288) for m in maps) and
             all(m == ((n + 128 + 4095) // 4096) * 4096
                 for n, m in zip(lengths, maps)), "canonical mapped lengths")
        size = 128 + sum(maps)
        need(size <= 28800 and offset + size <= len(raw), "complete bounded frame")
        whole = raw[offset:offset + size]
        pages = []
        pos = 128
        for n in maps:
            pages.append(whole[pos:pos + n])
            pos += n
        out.append({"ordinal": ordinal, "entry": entry, "lengths": lengths, "maps": maps,
                    "offset": offset, "bytes": size, "raw": whole, "pages": pages})
        offset += size
    need(offset == len(raw), "no unindexed frame tail")
    return out


def check(p, root):
    root = Path(root)
    raw_files = {}
    for name, cap in p["worker_file_limits"].items():
        raw_files[name] = read_file(root / name, cap, private=True)
    need(set(x.name for x in root.iterdir()) == set(raw_files), "complete declared worker file set")
    need(sum(map(len, raw_files.values())) <= p["worker_output_cap"], "actual worker total cap")
    result, manifest = decode(raw_files["RESULT.json"]), decode(raw_files["PACK_MANIFEST.json"])
    need(result["key"] == p["key"] and result["passed"] is True and
         manifest["result_passed"] is True and not manifest["poisoned"],
         "successful result and complete metadata")
    need(set(manifest["objects"]) == set(raw_files) - {"PACK_MANIFEST.json"},
         "manifest covers every completed object except itself")
    for name, pin in manifest["objects"].items():
        need(len(raw_files[name]) == pin["bytes"] and digest(raw_files[name]) == pin["sha256"],
             "full original object length/SHA")
    counts = result["counters"]
    for name in ("reference_intents", "reference_returns", "target_intents", "target_returns"):
        need(counts[name] == 40, "all40 entry counts")
    for name, n in (("retained_ELF_copy_intents", 1), ("retained_ELF_copy_returns", 1),
                    ("factory_intents", 1), ("factory_returns", 1),
                    ("ELF_load_intents", 1), ("ELF_load_returns", 1),
                    ("cut_target_intents", 24), ("cut_target_returns", 24),
                    ("aggregate_target_intents", 16), ("aggregate_target_returns", 16),
                    ("libc_handle_acquisitions", 1)):
        need(counts[name] == n, "fixed successful operation count")
    for name in ("source_text_calls", "direct_exported_helper_calls", "old_qualification_calls",
                 "actual_checkpoint_calls", "Actor_calls", "DP_calls", "training_steps"):
        need(counts[name] == 0, "no out-of-scope work")
    need(result["compiler_entries"] == result["compiler_entry_caps"] ==
         {"assemble": 0, "verify": 0, "emit": 0, "compile": 0},
         "no new compile, assembly, verification or emission")
    need(result["fenv_counts"] == {"fegetenv_intents": 162, "fegetenv_returns": 162,
                                  "fesetenv_intents": 80, "fesetenv_returns": 80},
         "complete actual fenv count")
    need(result["buffer_counts"] == {"allocations": 120, "readonly_intents": 40,
          "readonly_returns": 40, "closed_mappings": 120, "close_errors": []},
         "all owned mappings closed")
    need(result["pending"] is None, "no uncertain call prefix")
    measure = result["reference_measurement"]
    need(measure == result["partial_reference_measurement"] and
         measure["reference_intents"] == measure["reference_returns"] ==
             {"cut": 24, "aggregate": 16} and
         measure["helper_intents"] == measure["helper_returns"] and
         measure["helper_total"] == sum(measure["helper_intents"].values()) <= 8192 and
         all(0 <= n <= 4096 for n in measure["helper_intents"].values()),
         "measured independent reference closure")
    for flag in ("complete_planner_qualified", "live_MCP_supported",
                 "general_machine_refinement_proved", "real9093_q_range_qualified",
                 "quality_admission", "production_admission"):
        need(result[flag] is False, "finite functional scope")
    need(result["ELF_sha256"] == digest(raw_files["midpoint_aggregate.so"]),
         "same retained and called ELF")
    build = decode(raw_files["BUILD_RESULT.json"])
    need(build["implementation_sha256"] == p["compiler_implementation_sha256"] and
         build["exports"] == p["expected_public_exports"] and
         build["foreign_buffer_exports"] == p["foreign_buffer_exports"] and
         build["artifact_sha256"] == result["ELF_sha256"], "complete actual build identity")
    need(build["binary_inventory"]["unresolved_imports"] == ["abort", "memset"] and
         result["native_external_imports"] == ["abort", "memset"] and
         result["native_memset_calls_instrumented"] is False and
         result["memset_calls_implied_by_complete_successful_source_paths"] == 46,
         "explicit standard-libc helper scope, not a zero-helper claim")
    reuse = decode(raw_files["REUSE_BUILD_BINDING.json"])
    need(reuse["prior_key"] == p["prior_key"] and reuse["prior_passed"] is False and
         reuse["prior_normal_pre_target_failure"] is True and
         reuse["new_compiler_commands"] == 0 and
         reuse["ELF_sha256"] == result["ELF_sha256"] ==
             p["retained_actual_files"]["worker/midpoint_aggregate.so"]["sha256"] and
         reuse["loaded_libc"]["sha256"] == p["runtime_libc_pin"]["sha256"],
         "original failure, retained ELF and actually mapped libc identity")
    for name in ("CORE_PROGRAM.json", "MACHINE_TEXT.bin", "MACHINE_OBJECT.o",
                 "EMISSION_RECEIPT.json", "BUILD_RESULT.json", "COMMAND_LOG.json",
                 "midpoint_aggregate.so"):
        original_pin = p["retained_actual_files"]["worker/" + name]
        need(len(raw_files[name]) == original_pin["bytes"] and
             digest(raw_files[name]) == original_pin["sha256"],
             "exact original build artifact copied, never rebuilt")
    commands = decode(raw_files["COMMAND_LOG.json"])
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version" and
         "-shared" in commands[1]["argv"] and
         all(r["status"] == "completed" and r["returncode"] == 0 for r in commands),
         "retained original identity query and link; no new linker command")
    axis = decode(raw_files["CASE_AXIS.json"])
    refs, calls = rows(raw_files["REFERENCE_RESULTS.jsonl"]), rows(raw_files["CALL_RESULTS.jsonl"])
    original = frames(raw_files["INPUT_FRAMES.bin"])
    expected = frames(raw_files["REFERENCE_FRAMES.bin"])
    actual = frames(raw_files["NATIVE_FRAMES.bin"])
    need(all(len(x) == 40 for x in (axis, refs, calls, original, expected, actual)),
         "40 complete original/reference/actual records")
    need(all(len(raw_files[n]) == 513024 for n in
             ("INPUT_FRAMES.bin", "REFERENCE_FRAMES.bin", "NATIVE_FRAMES.bin")),
         "exact original frame stream byte counts")
    frame_checks = []
    for i, (case, ref, call, before, wanted, got) in enumerate(
            zip(axis, refs, calls, original, expected, actual)):
        entry = "cut" if i < 24 else "aggregate"
        need(case["ordinal"] == ref["ordinal"] == call["ordinal"] == i and
             case["name"] == call["name"] == p["case_names"][i] and
             case["entry"] == ref["entry"] == call["entry"] == entry and
             case["status"] == ref["status"] == call["expected_return"] ==
                 call["return_u64"] == p["case_statuses"][i], "fixed case and full u64 return")
        need(ref["literal_words_passed"] is True and ref["literal_slots_passed"] is True and
             call["high32"] == 0 and call["passed"] is True and
             call["whole_mappings_equal"] is True, "recorded reference/target gates")
        need(before["lengths"] == wanted["lengths"] == got["lengths"] ==
             (case["input_bytes"], case["output_bytes"], case["work_bytes"]) and
             before["maps"] == wanted["maps"] == got["maps"] and
             before["entry"] == wanted["entry"] == got["entry"] == (i >= 24),
             "complete same frame shape")
        need(got["raw"] == wanted["raw"], "every actual byte equals independent reference")
        for j, (page, exp, act, body) in enumerate(
                zip(before["pages"], wanted["pages"], got["pages"], before["lengths"])):
            need(page[:64] == b"\xcc" * 64 and page[64 + body:] ==
                 b"\xcc" * (len(page) - 64 - body), "all initial canaries")
            need(exp[:64] == act[:64] == page[:64] and
                 exp[64 + body:] == act[64 + body:] == page[64 + body:],
                 "full unmapped-body canaries unchanged")
            if j == 0:
                need(page == exp == act and digest(page[64:64 + body]) == case["input_sha256"],
                     "complete readonly input unchanged")
            else:
                need(page[64:64 + body] == bytes((0xA5 if j == 1 else 0x5A,)) * body,
                     "declared initial sentinel")
        if case["status"]:
            need(before["raw"] == wanted["raw"] == got["raw"], "preflight refusal has no writes")
        out = got["pages"][1][64:64 + case["output_bytes"]]
        need(all(struct.unpack_from("<Q", out, off)[0] == value
                 for off, value in case["literal_output_words"]) and
             all(out[off:off + 208] == value.to_bytes(208, "little")
                 for off, value in case["literal_output_slots208"]),
             "predeclared expected literal bytes")
        for name, frame in (("input_frame", before), ("expected_frame", wanted),
                            ("actual_frame", got)):
            pin = call[name]
            need(pin["offset"] == frame["offset"] and pin["bytes"] == frame["bytes"] and
                 pin["sha256"] == digest(frame["raw"]), "saved full-frame binding")
        fenv = {}
        for name in ("before", "after", "original", "restored"):
            data = bytes.fromhex(call["fenv_" + name + "_hex"])
            need(len(data) == 32, "full stored glibc fenv")
            mxcsr = struct.unpack_from("<I", data, 28)[0]
            need(mxcsr == call["mxcsr_" + name], "raw fenv-derived MXCSR")
            fenv[name] = mxcsr
        need(fenv["before"] == fenv["after"] and fenv["original"] == fenv["restored"] and
             fenv["before"] == ((fenv["original"] & ~0xFFFF) | 0x1F80 | ((i % 4) << 13)) and
             call["rounding_mode"] == i % 4, "full requested caller MXCSR preserved/restored")
        frame_checks.append({"ordinal": i, "name": case["name"], "passed": True,
                             "full_frame_sha256": digest(got["raw"]),
                             "frame_bytes": got["bytes"]})
    events = rows(raw_files["EVENTS.jsonl"])
    phases = ["all_inputs_checked", "retained_ELF_verified", "before_factory", "factory_complete",
              "before_ELF_load", "ELF_load_returned"]
    phases += ["before_reference", "reference_complete", "before_target", "after_target"] * 40
    phases += ["worker_complete"]
    need(len(events) == 167 and [r["phase"] for r in events] == phases and
         [r["event_ordinal"] for r in events] == list(range(167)), "full durable event sequence")
    for i in range(40):
        group = events[6 + 4 * i:10 + 4 * i]
        need(all(r["ordinal"] == i for r in group) and
             group[2]["next_target_intent"] == i + 1 and
             group[3]["target_returns"] == i + 1 and group[3]["passed"] is True,
             "durable call intent and returned prefix")
    return {"schema": "hepta.midpoint-aggregate.saved-bytes.v2", "passed": True,
            "cases": 40, "cut": 24, "aggregate": 16, "frames": 120,
            "full_frame_checks": frame_checks, "events": 167,
            "worker_files": len(raw_files), "worker_bytes": sum(map(len, raw_files.values())),
            "source_generation_calls": 0, "reference_calls": 0, "target_calls": 0,
            "scope": "after-only full bytes, sentinels, counters, fenv and artifact identity"}
