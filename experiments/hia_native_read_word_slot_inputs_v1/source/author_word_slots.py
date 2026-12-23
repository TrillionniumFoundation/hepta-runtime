"""Author five word-stage data slots from complete original native observations.

This bridge reads admitted products and source contracts. It starts no producer,
does not change native budgets, and grants no worker or release qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import types

BASE_PIN = {"bytes": 24696, "sha256": "60771192f99cebf9a72a649993bc042e2f04bb3de19568ca0e5fa3035ba430c0"}
BASE_MODEL_PIN = {"bytes": 16589, "sha256": "d564992bc033c7723763cb117684dc0670c279d80d00270f6b5eed6d567f689c"}
SOURCE_PIN = {"bytes": 29786, "sha256": "7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360"}
NATIVE_PIN = {"bytes": 31282, "sha256": "54926e62b95eac986dcbb1e1a89f687c38e5d3dfb200ae1ca59211d95438d203"}
LATE_PIN = {"bytes": 39340, "sha256": "7dd0f755b87d055a281aef37fae368f54a145f7f43c68bfd36ae0881cb7dc90d"}
CAPSULE_PIN = {"bytes": 45984, "sha256": "b48be5113ec5365da9f138b8b1eab10bebee09ed459ae85b89b94e2bfc77e31f"}
WORD_LAUNCHER_PIN = {"bytes": 43228, "sha256": "83ca08676fd568d7c71a45373aa9f77013a386dd2eaf65b638c2bcc2f2560bbb"}
WORD_INSTALL_PIN = {"bytes": 51973, "sha256": "05b5870740b61f36360d9c2851fcfab4b62efbbee65cc4dfa07503d5635374ab"}
WORD_CAPSULE_PIN = {"bytes": 51750, "sha256": "0f7d70b0d24ee4b573c01619e3c0573502538dee1b0e64b5cecff5f752cdb893"}
MODEL_PIN = {"bytes": 18372, "sha256": "798487e83a38e73d19b05d508773bc87dfef7cb00f048ceafec55d40032a6a99"}
CAPTURE_PIN = {"bytes": 15057, "sha256": "a24aa3c2fb4957b7fdb646fdb253ca8504b3c3bbd1ac1a73ad0533a2d4e643eb"}
SCHEMA = "hepta.audit.declared-native-read-five-word-slot-author.v1"
PLAN_SCHEMA = "hepta.audit.native-read-five-word-slot-plan.v1"
REFERENCE = "experiments/hia_native_worker_read_82624_v1/"
TEMPLATES = {
    "WORD_READ_SET_INPUTS.json": {"bytes": 13937, "sha256": "1753ae23cd7f6e4b7035b28721bb7a13db6bb97ba74486e42577199b18b562bc"},
    "WORD_CAPSULE_INPUTS.json": {"bytes": 16824, "sha256": "aa0d53f1d1d5ca67d8f2f873fef0c82597109602c7837fffb79181810087c97d"},
    "WORD_READ_WORKER_INPUTS.json": {"bytes": 10131, "sha256": "1deac2c223ddbea39b3cbb07d75c25ae30c58fe1cf560959d527d609521a5c82"},
    "WORD_READ_WORKER_ORIGINAL_FIXTURES.json": {"bytes": 44084, "sha256": "696e1618035b02bfdc5dd1b13a7665856424edd8ecc2a04062aac0ba56a85bc8"},
}
BASE_SLOTS = {"CURRENT_INVENTORY_INPUTS.json", "READ_SET_INPUTS.json", "CAPSULE_SOURCE_PINS.json"}
WORD_SET_SLOTS = {"WORD_READ_SET_INPUTS.json", "WORD_LAUNCHER_INSTALL_FIXTURES.json"}
KINDS = {
    "word_set": {"outputs": WORD_SET_SLOTS, "slots": BASE_SLOTS,
                 "predecessors": {"install", "capsule", "word_launcher"}, "contracts": {"word_source"}},
    "word_capsule": {"outputs": {"WORD_CAPSULE_INPUTS.json"}, "slots": BASE_SLOTS | WORD_SET_SLOTS,
                     "predecessors": {"install", "capsule", "word_launcher", "word_install"}, "contracts": set()},
    "worker": {"outputs": {"WORD_READ_WORKER_INPUTS.json", "WORD_READ_WORKER_ORIGINAL_FIXTURES.json"},
               "slots": BASE_SLOTS | WORD_SET_SLOTS | {"WORD_CAPSULE_INPUTS.json"},
               "predecessors": {"install", "capsule", "word_launcher", "word_install", "word_capsule"},
               "contracts": {"file_resource"}},
}
PHASE_SLOTS = {
    "install": {"GENERATED_PROGRAMS.json", "CURRENT_INVENTORY_INPUTS.json", "READ_SET_INPUTS.json"},
    "capsule": {"GENERATED_PROGRAMS.json"} | BASE_SLOTS,
    "word_launcher": {"GENERATED_PROGRAMS.json"} | BASE_SLOTS,
    "word_install": {"GENERATED_PROGRAMS.json"} | BASE_SLOTS | WORD_SET_SLOTS,
    "word_capsule": {"GENERATED_PROGRAMS.json"} | BASE_SLOTS | WORD_SET_SLOTS | {"WORD_CAPSULE_INPUTS.json"},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fixed_module(path, expected, name):
    require(type(expected) is dict and set(expected) == {"bytes", "sha256"},
            "independent final reader pin required")
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "canonical fixed source required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size == expected["bytes"], "fixed source type/size differs")
        raw = b""
        while len(raw) < before.st_size:
            part = os.read(fd, min(65536, before.st_size - len(raw)))
            require(bool(part), "fixed source truncated")
            raw += part
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                           s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(not os.read(fd, 1) and hashlib.sha256(raw).hexdigest() == expected["sha256"]
                and stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat()), "fixed source changed")
    finally:
        os.close(fd)
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    return result


def external(inputs, row):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
            and type(row["path"]) is str and Path(row["path"]).is_absolute(),
            "complete external pin required")
    return inputs.read(row["path"], {k: row[k] for k in ("bytes", "sha256")})


def terminal(h, inputs, selected, report_row, selector, value):
    require(selector in ("phase", "kind") and type(selected) is dict
            and set(selected) == {"terminal", "terminal_read"}, "closed original H selection required")
    state = h.decode(external(inputs, selected["terminal"]))
    require(type(state) is dict and state.get("state") == "succeeded"
            and type(state.get("exit_code")) is int and state["exit_code"] == 0
            and all(state.get(k) is True for k in
                    ("output_complete", "output_durable", "terminal_publication_confirmed"))
            and state.get("cancelled") is False and state.get("timed_out") is False
            and type(state.get("job_id")) is str and state["job_id"], "original H terminal differs")
    observed = h.decode(external(inputs, selected["terminal_read"]))
    require(type(observed) is dict and observed.get("job_id") == state["job_id"],
            "original H terminal and complete stream job differ")
    streams = {}
    for name in ("stdout", "stderr"):
        row = observed.get(name, {})
        require(type(row) is dict and type(row.get("text")) is str
                and type(row.get("bytes_hex")) is str and type(row.get("offset")) is int
                and row["offset"] == 0 and row.get("eof") is True
                and type(row.get("size")) is int and row["size"] >= 0
                and type(row.get("next_offset")) is int and row["next_offset"] == row["size"],
                "complete original H stream required")
        raw = bytes.fromhex(row["bytes_hex"])
        require(len(raw) == row["size"] and raw.decode("utf-8", "strict") == row["text"],
                "original H stream bytes differ")
        require(state.get("log_bytes", {}).get(name) == {"seen": len(raw), "stored": len(raw)}
                and state.get("log_synced", {}).get(name) is True
                and state.get("log_truncated", {}).get(name) is False
                and state.get("log_errors", {}).get(name) is None,
                "original H terminal and stream retention differ")
        streams[name] = raw
    completion = h.decode(streams["stdout"])
    expected = {"status": "PASS", selector: value, "report": report_row["path"],
                **{k: report_row[k] for k in ("bytes", "sha256")}}
    require(type(completion) is dict and set(completion) == set(expected)
            and completion == expected and type(completion.get("bytes")) is int
            and streams["stderr"] == b"", "original H completion is not this selected report")
    return state


def same_context(left, right):
    omit = {"phase_inputs", "phase_inputs_sha256"}
    return {k: v for k, v in left.items() if k not in omit} == {
        k: v for k, v in right.items() if k not in omit}


def check_plan(plan):
    require(type(plan) is dict and set(plan) == {"schema", "kind", "inputs", "generated",
            "predecessors", "slots", "contracts", "output"} and plan.get("schema") == PLAN_SCHEMA
            and plan.get("kind") in KINDS, "closed word author plan required")
    kind = KINDS[plan["kind"]]
    for name in ("predecessors", "slots", "contracts"):
        require(type(plan[name]) is dict and set(plan[name]) == kind[name], "closed word " + name + " required")
    return kind


def enabled(kind):
    require(kind in KINDS, "unknown word slot selection")
    if kind in ("word_capsule", "worker"):
        require(type(WORD_INSTALL_PIN) is dict, "word installation reader is not independently frozen")
    if kind == "worker":
        require(type(WORD_CAPSULE_PIN) is dict, "word capsule reader is not independently frozen")


def word_slot(h, inputs, selected, name, identity, source_rows, author_sources):
    require(type(selected) is dict and set(selected) == {"data", "author_report"},
            "closed prior word slot required")
    raw = external(inputs, selected["data"])
    author = h.decode(external(inputs, selected["author_report"]))
    choices = [kind for kind, row in KINDS.items() if name in row["outputs"]]
    require(len(choices) == 1, "unique prior word slot kind required")
    kind = choices[0]
    require(author.get("schema") == SCHEMA and author.get("status") == "PASS"
            and author.get("kind") == kind and author.get("author_sources") == author_sources
            and author.get("reader_sources") == reader_bindings()
            and author.get("core") == h.CORE and author.get("runtime") == identity
            and author.get("source_rows") == source_rows and author.get("complete_source_unchanged") is True
            and author.get("evidence_errors") == []
            and all(author.get(k + "_after") is True for k in
                    ("independent-inputs", "core-source", "runtime-source", "installed-directories"))
            and all(author.get(k) is False for k in ("native_executed", "project_producer_executed",
                    "original_native_budgets_changed", "whole_worker_release_qualified"))
            and type(author.get("outputs")) is dict and set(author["outputs"]) == KINDS[kind]["outputs"]
            and author["outputs"][name] == selected["data"], "same-source completed word author required")
    for output_name, row in author["outputs"].items():
        require(Path(row["path"]).parent == Path(selected["author_report"]["path"]).parent
                and Path(row["path"]).name == output_name, "word author output locator differs")
        external(inputs, row)
    return raw, author


def paired_slots(selected):
    if WORD_SET_SLOTS <= set(selected):
        require(selected["WORD_READ_SET_INPUTS.json"]["author_report"]
                == selected["WORD_LAUNCHER_INSTALL_FIXTURES.json"]["author_report"],
                "word set and launcher fixture must share their one actual author")


def phase_slots(h, phase, generated, slots):
    require(type(phase) is dict and phase.get("phase") in PHASE_SLOTS
            and type(phase.get("files")) is dict
            and set(phase["files"]) == PHASE_SLOTS[phase["phase"]], "closed actual phase slots required")
    for name, row in phase["files"].items():
        selected = generated if name == "GENERATED_PROGRAMS.json" else slots[name]["data"]
        require({k: row[k] for k in ("path", "bytes", "sha256")} == selected,
                "original phase selected different actual slot bytes or path")


def admit_record(h, inputs, selected, phase_name, expected_pin, context, core_rows,
                 runtime_rows, identity, source_rows, generated, slots, output):
    require(type(selected) is dict and set(selected) == {"report", "terminal", "terminal_read"},
            "closed original word producer required")
    raw = external(inputs, selected["report"])
    report = h.decode(raw)
    state = terminal(h, inputs, {k: selected[k] for k in ("terminal", "terminal_read")},
                     selected["report"], "phase", phase_name)
    count = {"install": 4, "capsule": 31, "word_launcher": 4,
             "word_install": 4, "word_capsule": 31}[phase_name]
    require(report.get("schema") == "hepta.audit.declared-native-read-original-component.v1"
            and report.get("status") == "PASS" and report.get("phase") == phase_name
            and report.get("core") == h.CORE and report.get("runtime") == identity
            and report.get("source_rows") == source_rows
            and report.get("source_files") == {"core": len(core_rows), "runtime": len(runtime_rows)}
            and report.get("package_map") == h.pin(inputs.read(context["package_map"]))
            and type(report.get("original_outer_seconds")) is int and report["original_outer_seconds"] == 150
            and type(report.get("cleanup_seconds")) is int and report["cleanup_seconds"] == 3
            and report.get("native_execution_observed") is True
            and type(report.get("observed_native_call_count")) is int and report["observed_native_call_count"] == count
            and report.get("complete_source_unchanged") is True and report.get("evidence_errors") == []
            and all(report.get(k + "_after") is True for k in
                    ("independent-inputs", "component-directories", "core-source", "runtime-source"))
            and all(report.get(k) is False for k in
                    ("native_qualification_inherited", "live_executed", "whole_worker_release_qualified", "release_qualified")),
            "complete same-source word producer scope differs")
    folder = Path(selected["report"]["path"]).parent
    require(Path(selected["report"]["path"]).name == "REPORT.json", "original report locator required")
    inputs.read(folder / "DRIVER.py", expected_pin)
    config = h.decode(inputs.read(folder / "INPUTS.original.json", report["binding"]))
    require(same_context(config["context"], context), "original producer source context differs")
    pc, _core, _runtime, cr, rr, phase = h.admit(config, inputs, output)
    require(cr == core_rows and rr == runtime_rows and phase["phase"] == phase_name,
            "original producer complete source rows or phase differ")
    phase_slots(h, phase, generated, slots)
    products = folder / "products"
    require(report.get("build", {}).get("path") == str(products / "BUILD.json"), "original BUILD locator differs")
    build_raw = external(inputs, report["build"])
    retained_build = "BUILD.json.original" if phase_name in ("capsule", "word_capsule") else "BUILD.original.json"
    require(inputs.read(folder / retained_build) == build_raw, "original BUILD retention differs")
    build = h.decode(build_raw)
    require(h.pretty(build) == build_raw, "canonical original BUILD required")
    require(type(report.get("commands")) is list and len(report["commands"]) == 1,
            "one original owned command required")
    return {"selection": selected, "report_value": report, "job_id": state["job_id"],
            "report": selected["report"], "products": str(products), "context": pc, "phase": phase,
            "build": report["build"], "build_raw": build_raw, "build_value": build}


def word_launcher_record(h, native, cap, word, inputs, directories, records,
                         core_rows, runtime_rows, identity, source_rows, generated_pin, output):
    selected = records["word_launcher"]
    report = selected["report_value"]
    require(report.get("baseline_capsule") == records["capsule"]["report"]
            and report.get("installation_report") == records["install"]["report"],
            "word launcher must select the independently completed baseline jobs")
    require(report.get("observer_sources") == {"source": SOURCE_PIN, "native": NATIVE_PIN, "capsule": CAPSULE_PIN},
            "original word observer dependencies differ")
    original = report.get("original_inputs")
    require(type(original) is dict and set(original) == {"release_set", "installed_root", "capsule",
            "manifest", "original_authority", "physical_files"}, "complete original baseline inputs required")
    compiler = report.get("retained_compiler")
    require(type(compiler) is dict and {k: compiler.get(k) for k in ("bytes", "sha256")} == native.B3,
            "original retained word compiler differs")
    external(inputs, compiler)
    pc = selected["context"]
    phase = selected["phase"]
    release_set = Path(original["release_set"]["path"])
    installed = Path(original["installed_root"])
    capsule_path = Path(original["capsule"]["path"])
    baseline = word.admit_baseline(h, native, cap, inputs, directories,
        Path(records["capsule"]["report"]["path"]), records["capsule"]["report"]["sha256"],
        pc, phase, core_rows, runtime_rows, source_rows, identity, release_set, installed, capsule_path,
        output, Path(records["install"]["report"]["path"]), records["install"]["report"]["sha256"])
    require(report.get("original_inputs") == baseline["bindings"]
            and report.get("baseline_native_observation") == baseline["native_observation"],
            "baseline capsule native observation differs")
    products = Path(selected["products"])
    tail = ["--core-source-root", pc["core_root"], "--compiler", compiler["path"],
            "--release-set", str(release_set), "--installed-root", str(installed),
            "--capsule", str(capsule_path), "--output", str(products)]
    native.prior_command(h, inputs, Path(selected["report"]["path"]).parent,
        report["commands"][0], h.module_argv(pc, "build_word_launcher", tail), 150)
    observed = word.validate_word_build(h, native, cap, inputs, directories,
        selected["build_value"], phase, pc, core_rows, runtime_rows, products,
        Path(compiler["path"]), generated_pin, baseline)
    require(report.get("native_observation") == observed, "full word launcher observation differs")
    selected["validated_original_native_observation"] = observed
    return selected


def word_install_record(h, native, cap, word, install, inputs, directories, records,
                        authors, core_rows, runtime_rows, identity, source_rows, output):
    selected = records["word_install"]
    report = selected["report_value"]
    require(report.get("observer_sources") == {"source": SOURCE_PIN, "native": NATIVE_PIN,
            "capsule": CAPSULE_PIN, "word": WORD_LAUNCHER_PIN}, "original word installation readers differ")
    require(report.get("word_launcher_report") == records["word_launcher"]["report"],
            "installation selected another completed word-launcher job")
    pc = selected["context"]
    phase = selected["phase"]
    folder = Path(selected["report"]["path"]).parent
    manifest, manifest_raw = install.phase_data(h, inputs, phase, "WORD_READ_SET_INPUTS.json")
    roots_raw = external(inputs, report["component_roots"])
    require(inputs.read(folder / "COMPONENT_ROOTS.original.json") == roots_raw,
            "original word installation roots retention differs")
    roots, original_reports, _value = install.admit_roots(h, inputs, directories,
        roots_raw, phase, pc, output, manifest)
    prior = authors["READ_SET_INPUTS.json"]["producer_records"]
    require(roots == {"inventory": Path(prior["inventory"]["products"]),
                     "collection": Path(prior["collection"]["products"]),
                     "launcher": Path(records["word_launcher"]["products"])},
            "word installation roots differ from independently completed data predecessors")
    require(report.get("original_component_reports") == {
            name: {"path": str(path / "BUILD.json"), **h.pin(inputs.read(path / "BUILD.json"))}
            for name, path in roots.items()}, "complete original component report mapping differs")
    phase_raw = inputs.read(pc["phase_inputs"])
    require(report.get("phase_inputs") == {"path": pc["phase_inputs"], **h.pin(phase_raw)}
            and inputs.read(folder / "PHASE_INPUTS.original.json") == phase_raw,
            "original installation phase retention differs")
    compiler = report.get("retained_compiler")
    require(compiler == records["word_launcher"]["report_value"].get("retained_compiler"),
            "one original retained compiler relation required")
    external(inputs, compiler)
    predecessor = install.admit_word_predecessor(h, native, cap, word, inputs, directories,
        Path(records["word_launcher"]["report"]["path"]), records["word_launcher"]["report"]["sha256"],
        pc, phase, core_rows, runtime_rows, source_rows, identity, roots, manifest, manifest_raw,
        Path(compiler["path"]), output)
    require(report.get("word_source_relation") == predecessor["manifest_relation"]
            and report.get("word_native_observation") == predecessor["native_observation"]
            and report.get("word_launcher_report") == predecessor["report"],
            "full original word predecessor observation differs")
    products = Path(selected["products"])
    tail = []
    for name in ("inventory", "launcher", "collection"):
        tail += ["--" + name + "-build", str(roots[name])]
    tail += ["--output", str(products)]
    native.prior_command(h, inputs, folder, report["commands"][0],
        h.module_argv(pc, "install_word_read_set", tail), 150)
    observed = install.validate_build(h, inputs, directories, selected["build_value"], phase,
        pc, core_rows, runtime_rows, products, roots, manifest, manifest_raw, predecessor["extensions"])
    require(report.get("native_observation") == observed, "full original word installation observation differs")
    selected["validated_original_native_observation"] = observed
    return selected


def word_capsule_record(h, native, cap, word, install, capsule, inputs, directories, records,
                        core_rows, runtime_rows, identity, source_rows, output):
    selected = records["word_capsule"]
    report = selected["report_value"]
    require(report.get("observer_sources") == {"source": SOURCE_PIN, "native": NATIVE_PIN,
            "baseline": CAPSULE_PIN, "word": WORD_LAUNCHER_PIN, "install": WORD_INSTALL_PIN},
            "original word capsule reader closure differs")
    require(report.get("installation_report") == records["word_install"]["report"],
            "word capsule selected another independently completed installation")
    pc = selected["context"]
    phase = selected["phase"]
    folder = Path(selected["report"]["path"]).parent
    manifest, manifest_raw, _inventory, _iraw, _installation, installation_raw = capsule.admit_manifests(
        h, inputs, phase, Path(pc["core_root"]), core_rows, identity, cap)
    projection, extensions = capsule.pure_projection(h, inputs, Path(pc["runtime_root"]),
                                                    runtime_rows, manifest, cap)
    require(report.get("pure_projection_source") == capsule.PRODUCER_PIN
            and report.get("pure_projection_functions") == list(capsule.PURE_FUNCTIONS)
            and report.get("capsule_manifest") == {
                "path": phase["files"]["WORD_CAPSULE_INPUTS.json"]["path"], **h.pin(manifest_raw)},
            "original word capsule source projection or manifest differs")
    compiler = report.get("retained_compiler")
    require(compiler == records["word_install"]["report_value"].get("retained_compiler"),
            "word capsule selected another retained compiler")
    external(inputs, compiler)
    prior_build = records["word_install"]["build_value"]
    release_set = Path(prior_build["collection_path"])
    installed = Path(prior_build["installed_root"])
    require(report.get("installed_root") == str(installed)
            and report.get("release_set") == {"path": str(release_set), **prior_build["collection"]},
            "word capsule selected another complete installed release set")
    prior, checked_build = capsule.original_installation(h, inputs, directories,
        Path(records["word_install"]["report"]["path"]), records["word_install"]["report"]["sha256"],
        pc, phase, identity, source_rows, manifest, installation_raw, release_set, installed,
        output, core_rows, runtime_rows, Path(compiler["path"]), native, cap, word, install)
    require(prior == records["word_install"]["report"] and checked_build == prior_build,
            "word capsule complete original installation differs")
    raw_set, images, authority = capsule.capture_installation(h, inputs, directories,
        release_set, installed, manifest, projection)
    require(h.pin(raw_set) == prior_build["collection"], "word capsule installed set bytes differ")
    phase_raw = inputs.read(pc["phase_inputs"])
    require(report.get("phase_inputs") == {"path": pc["phase_inputs"], **h.pin(phase_raw)}
            and inputs.read(folder / "PHASE_INPUTS.original.json") == phase_raw,
            "original word capsule phase retention differs")
    products = Path(selected["products"])
    tail = ["--core-source-root", pc["core_root"], "--release-set", str(release_set),
            "--installed-root", str(installed), "--output", str(products)]
    native.prior_command(h, inputs, folder, report["commands"][0],
        h.module_argv(pc, "build_word_capsule", tail), 150)
    observed = capsule.validate_capsule(h, inputs, directories, selected["build_value"], phase,
        {**pc, "capsule_release_set": str(release_set), "capsule_installed_root": str(installed)},
        core_rows, runtime_rows, products, manifest, manifest_raw, raw_set, images, authority,
        projection, extensions)
    require(report.get("native_observation") == observed,
            "complete original 31-call word capsule observation differs")
    selected["validated_original_native_observation"] = observed
    return selected


def source_contract(h, capture, inputs, selected, kind, expected_record,
                    core_rows, runtime_rows, identity, source_rows, output):
    require(type(selected) is dict and set(selected) == {"report", "terminal", "terminal_read", "inputs"},
            "closed original source contract required")
    raw = external(inputs, selected["report"])
    report = h.decode(raw)
    terminal(h, inputs, {k: selected[k] for k in ("terminal", "terminal_read")},
             selected["report"], "kind", kind)
    spec = capture.KINDS[kind]
    folder = Path(selected["report"]["path"]).parent
    require(Path(selected["report"]["path"]).name == "REPORT.json", "original contract report locator differs")
    inputs.read(folder / "DRIVER.py", CAPTURE_PIN)
    config_raw = external(inputs, selected["inputs"])
    context, _core, _runtime, cr, rr, phase = h.admit(h.decode(config_raw), inputs, output)
    require(same_context(context, expected_record["context"])
            and phase == expected_record["phase"] and cr == core_rows and rr == runtime_rows,
            "source contract selected a different actual predecessor phase")
    logical = h.LOGICAL + spec["source"]
    repository_path = h.PACKAGE + logical
    require({k: runtime_rows[repository_path][k] for k in ("bytes", "sha256")} == spec["source_pin"],
            "original function differs from independently selected Runtime")
    function_raw = inputs.read(Path(context["runtime_root"]) / repository_path, spec["source_pin"])
    capture.original_function(function_raw, str(Path(context["runtime_root"]) / repository_path), spec)
    require(report.get("schema") == "hepta.audit.native-read-word-contract-source.v1"
            and report.get("status") == "PASS" and report.get("kind") == kind
            and report.get("phase") == spec["phase"] and report.get("core") == h.CORE
            and report.get("runtime") == identity and report.get("source_rows") == source_rows
            and report.get("source_files") == {"core": len(core_rows), "runtime": len(runtime_rows)}
            and report.get("package_map") == h.pin(inputs.read(context["package_map"]))
            and report.get("input") == h.pin(config_raw) and report.get("complete_source_unchanged") is True
            and report.get("evidence_errors") == []
            and all(report.get(k + "_after") is True for k in
                    ("loaded-source", "formal-source", "independent-inputs", "core-source", "runtime-source"))
            and all(report.get(k) is False for k in
                    ("native_executed", "builder_executed", "future_slot_module_imported", "release_qualified"))
            and report.get("entry") == capture.ENTRY_PIN and report.get("context_source") == capture.CONTEXT_PIN
            and report.get("selected_module") == h.MODULE + spec["module"]
            and report.get("function_source") == {"logical_path": logical, "repository_path": repository_path, **spec["source_pin"]}
            and report.get("function_name") == spec["function"]
            and report.get("function_expression") == spec["function_pin"]
            and type(report.get("source_function_calls")) is int and report["source_function_calls"] == 1
            and report.get("expected_original_source_reads") == (3 if kind == "file_resource" else None),
            "complete original source contract observation differs")
    contract = report.get("contract")
    require(type(contract) is dict and contract.get("path") == str(folder / spec["output"]),
            "original contract output locator differs")
    contract_raw = external(inputs, contract)
    result = h.decode(contract_raw)
    require(h.pretty(result) == contract_raw, "canonical original contract required")
    return result, {"report": selected["report"], "terminal": selected["terminal"],
                    "terminal_read": selected["terminal_read"], "inputs": selected["inputs"], "contract": contract}


def retain_directories(directories, records):
    directories.recheck()
    for path, identity in directories.captured.items():
        root = Path(path)
        records.append((root, (identity, sorted(p.name for p in root.iterdir()))))
    directories.recheck()


def installed_members(h, base, inputs, root, manifest, directories):
    require(type(manifest) is dict and len(manifest) == 27
            and all(type(n) is str and n and Path(n).name == n and n not in (".", "..") for n in manifest),
            "complete closed 27-member installation required")
    require(root.is_absolute() and root.resolve(strict=True) == root
            and stat.S_IMODE(root.stat().st_mode) == 0o500, "original installation directory mode differs")
    before = (h.stamp(root.stat()), sorted(p.name for p in root.iterdir()))
    require(before[1] == sorted(manifest), "complete installed membership differs")
    directories.append((root, before))
    files = {n: base.physical(h, inputs, root / n, {k: row[k] for k in ("bytes", "sha256")}, int(row["mode"], 8))
             for n, row in manifest.items()}
    require((h.stamp(root.stat()), sorted(p.name for p in root.iterdir())) == before,
            "original installed directory changed")
    return files


def project_slots(h, base, model, inputs, kind, current, templates, slots, records, contracts, directories):
    if kind == "word_set":
        launch = records["word_launcher"]
        image = base.physical(h, inputs, Path(launch["products"]) / "hia-agent-read-launcher",
                              {k: launch["build_value"]["executable"][k] for k in ("bytes", "sha256")}, 0o500)
        value, fixture = model.word_set_inputs(templates["WORD_READ_SET_INPUTS.json"], current,
            slots["READ_SET_INPUTS.json"], launch["build_raw"], image, contracts["word_source"])
        return {"WORD_READ_SET_INPUTS.json": value, "WORD_LAUNCHER_INSTALL_FIXTURES.json": fixture}
    install = records["word_install"]
    build = install["build_value"]
    products = Path(install["products"])
    collection = base.physical(h, inputs, products / "collection.hiaset", build["collection"], 0o400)
    root = Path(build["installed_root"])
    require(root == products / "depot" / h.pin(collection)["sha256"], "original word installation locator differs")
    manifest = model.decode(slots["WORD_READ_SET_INPUTS.json"])
    files = installed_members(h, base, inputs, root, manifest["physical_files"], directories)
    if kind == "word_capsule":
        physical = base.physical(h, inputs, products / "PHYSICAL.json", build["physical_manifest"], 0o400)
        value = model.word_capsule_inputs(templates["WORD_CAPSULE_INPUTS.json"], current,
            slots["CAPSULE_SOURCE_PINS.json"], slots["CURRENT_INVENTORY_INPUTS.json"],
            slots["WORD_READ_SET_INPUTS.json"], slots["WORD_LAUNCHER_INSTALL_FIXTURES.json"],
            install["build_raw"], collection, physical, files)
        return {"WORD_CAPSULE_INPUTS.json": value}
    require(kind == "worker", "unknown word projection")
    capsule = records["word_capsule"]
    capsule_root = Path(capsule["products"])
    expected = capsule["build_value"]["products"]
    raw_capsule = base.physical(h, inputs, capsule_root / "capsule.bin", expected["capsule.bin"], 0o400)
    raw_identity = base.physical(h, inputs, capsule_root / "native-identity.json", expected["native-identity.json"], 0o400)
    value, fixture = model.worker_inputs(templates["WORD_READ_WORKER_INPUTS.json"],
        templates["WORD_READ_WORKER_ORIGINAL_FIXTURES.json"], current,
        slots["WORD_READ_SET_INPUTS.json"], slots["WORD_CAPSULE_INPUTS.json"], install["build_raw"],
        capsule["build_raw"], raw_capsule, raw_identity, files["hia-agent-read-launcher"], contracts["file_resource"])
    return {"WORD_READ_WORKER_INPUTS.json": value, "WORD_READ_WORKER_ORIGINAL_FIXTURES.json": fixture}


def reader_bindings():
    return {"baseline_author": BASE_PIN, "baseline_model": BASE_MODEL_PIN, "source": SOURCE_PIN,
            "native": NATIVE_PIN, "late": LATE_PIN, "capsule": CAPSULE_PIN,
            "word_launcher": WORD_LAUNCHER_PIN, "word_install": WORD_INSTALL_PIN,
            "word_capsule": WORD_CAPSULE_PIN, "contract_capture": CAPTURE_PIN}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("baseline-author", "source-observer", "native-observer", "late-observer",
                 "capsule-observer", "word-launcher-observer", "contract-capture", "plan"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("word-install-observer", "word-capsule-observer"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--plan-bytes", type=int, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--runtime-tree", required=True)
    args = parser.parse_args()
    base = fixed_module(args.baseline_author, BASE_PIN, "word_slots_baseline_author")
    h = fixed_module(args.source_observer, SOURCE_PIN, "word_slots_source")
    native = fixed_module(args.native_observer, NATIVE_PIN, "word_slots_native")
    cap = fixed_module(args.capsule_observer, CAPSULE_PIN, "word_slots_capsule")
    word = fixed_module(args.word_launcher_observer, WORD_LAUNCHER_PIN, "word_slots_launcher")
    capture = fixed_module(args.contract_capture, CAPTURE_PIN, "word_slots_contract_capture")
    model = fixed_module(Path(__file__).absolute().with_name("word_slot_model.py"), MODEL_PIN, "word_slots_model")
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable == h.PYTHON
            and not os.environ.get("PYTHONPYCACHEPREFIX"), "original isolated no-bytecode interpreter required")
    inputs = h.Inputs()
    plan_raw = inputs.read(args.plan, {"bytes": args.plan_bytes, "sha256": args.plan_sha256})
    plan = h.decode(plan_raw)
    kind = check_plan(plan)
    enabled(plan["kind"])
    install = capsule = None
    if plan["kind"] in ("word_capsule", "worker"):
        require(args.word_install_observer is not None, "final word installation reader path required")
        install = fixed_module(args.word_install_observer, WORD_INSTALL_PIN, "word_slots_install")
    if plan["kind"] == "worker":
        require(args.word_capsule_observer is not None, "final word capsule reader path required")
        capsule = fixed_module(args.word_capsule_observer, WORD_CAPSULE_PIN, "word_slots_word_capsule")
    output = Path(plan["output"])
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.exists(), "new private word author output required")
    config = h.decode(external(inputs, plan["inputs"]))
    context, core, runtime, core_rows, runtime_rows, phase = h.admit(config, inputs, output)
    identity = {"commit": args.runtime_commit, "tree": args.runtime_tree}
    require(phase is None and all(h.digest(v, 40) for v in identity.values())
            and identity == {k: context["expected_runtime_" + k] for k in ("commit", "tree")},
            "independent final Runtime identity required")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    before = None
    primary = None
    directories = []
    report = {"schema": SCHEMA, "status": "STARTED", "kind": plan["kind"], "core": h.CORE,
              "runtime": identity, "evidence_errors": [], "outputs": {}, "native_executed": False,
              "project_producer_executed": False, "whole_worker_release_qualified": False,
              "original_native_budgets_changed": False, "reader_sources": reader_bindings()}
    try:
        for path, expected in ((args.baseline_author, BASE_PIN),
                (args.baseline_author.with_name("component_slot_model.py"), BASE_MODEL_PIN),
                (args.source_observer, SOURCE_PIN), (args.native_observer, NATIVE_PIN),
                (args.late_observer, LATE_PIN), (args.capsule_observer, CAPSULE_PIN),
                (args.word_launcher_observer, WORD_LAUNCHER_PIN), (args.contract_capture, CAPTURE_PIN)):
            inputs.read(path, expected)
        if install is not None:
            inputs.read(args.word_install_observer, WORD_INSTALL_PIN)
        if capsule is not None:
            inputs.read(args.word_capsule_observer, WORD_CAPSULE_PIN)
        sources = {Path(__file__).name: inputs.read(Path(__file__).absolute()),
                   "word_slot_model.py": inputs.read(Path(model.__file__), MODEL_PIN)}
        report["author_sources"] = {name: h.pin(raw) for name, raw in sources.items()}
        for name, raw in sources.items():
            h.save(output / name, raw)
        before = {"core": h.snapshot(core, core_rows), "runtime": h.snapshot(runtime, runtime_rows)}
        h.save(output / "SOURCE_BEFORE.json", h.pretty(before))
        source_rows = {"core": h.pin(inputs.read(context["core_source_rows"])),
                       "runtime": h.pin(inputs.read(context["runtime_source_rows"]))}
        report["source_rows"] = source_rows
        current = {"core": h.CORE, "core_snapshot": h.pin(h.pretty({n: {k: row[k] for k in
                   ("bytes", "sha256")} for n, row in core_rows.items()})),
                   "catalog": h.CATALOG_PIN, "retained_B3": native.B3, "producer": identity,
                   "core_files": len(core_rows)}
        templates = {name: model.decode(inputs.read(core / (REFERENCE + name), expected))
                     for name, expected in TEMPLATES.items()}
        generated = external(inputs, plan["generated"])
        paired_slots(plan["slots"])
        slots = {}
        authors = {}
        baseline_sources = {"author_component_slots.py": BASE_PIN, "component_slot_model.py": BASE_MODEL_PIN}
        for name, selected in plan["slots"].items():
            if name in BASE_SLOTS:
                slots[name], authors[name] = base.data_slot(h, inputs, selected, name,
                    identity, source_rows, baseline_sources)
            else:
                slots[name], authors[name] = word_slot(h, inputs, selected, name,
                    identity, source_rows, report["author_sources"])
        pins = {"install": LATE_PIN, "capsule": CAPSULE_PIN, "word_launcher": WORD_LAUNCHER_PIN,
                "word_install": WORD_INSTALL_PIN, "word_capsule": WORD_CAPSULE_PIN}
        records = {name: admit_record(h, inputs, selected, name, pins[name], context,
            core_rows, runtime_rows, identity, source_rows, plan["generated"], plan["slots"], output)
            for name, selected in plan["predecessors"].items()}
        captured = cap.Directories(h, inputs)
        word_launcher_record(h, native, cap, word, inputs, captured, records,
            core_rows, runtime_rows, identity, source_rows, h.pin(generated), output)
        if install is not None:
            word_install_record(h, native, cap, word, install, inputs, captured, records,
                authors, core_rows, runtime_rows, identity, source_rows, output)
        if capsule is not None:
            word_capsule_record(h, native, cap, word, install, capsule, inputs, captured, records,
                core_rows, runtime_rows, identity, source_rows, output)
        contracts = {}
        report["contracts"] = {}
        for name, selected in plan["contracts"].items():
            predecessor = records[capture.KINDS[name]["phase"]]
            contracts[name], report["contracts"][name] = source_contract(h, capture, inputs,
                selected, name, predecessor, core_rows, runtime_rows, identity, source_rows, output)
        values = project_slots(h, base, model, inputs, plan["kind"], current, templates,
                               slots, records, contracts, directories)
        require(set(values) == kind["outputs"], "complete selected word output set required")
        report["producer_records"] = {name: {k: row[k] for k in
            ("selection", "report", "job_id", "products", "build")} for name, row in records.items()}
        for name, value in sorted(values.items()):
            raw = model.wire(value)
            report["outputs"][name] = {"path": str(output / name), **h.save(output / name, raw)}
            inputs.read(output / name, h.pin(raw))
        retain_directories(captured, directories)
        report["status"] = "PASS"
    except BaseException as error:
        primary = error
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
                                            "traceback": traceback.format_exc()})
    finally:
        base.finalize(h, inputs, output, report, before, core, runtime, core_rows, runtime_rows,
                      started, primary, directories)


if __name__ == "__main__":
    main()

