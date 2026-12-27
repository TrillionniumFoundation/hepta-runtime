#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit eight official current owners and execute the retained SQL protocol suite.

The current catalog is an explicit input to both native schema calls. Original
transaction methods, native target budgets, strict result admission and complete
MCP byte comparisons remain in the retained executor. SQL/object transport is
hosted; ordinary audit and installed-worker qualification are separate gates.
"""
from __future__ import annotations
import argparse
import ast
import __future__
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
import types

EXECUTOR_SHA = "b985c4bbd88ce8a409da37a66229e7860414d04876d91534cb567a292c7e129c"
CASES_SOURCE_SHA = "5d469ba0e24c205aea081474abb2374ec5716835758287f2f847ad47a52db5af"
SLOT_TOOL_SHA = "2e4fd83fe7e38c273182333e683b894266a11801fc9134dca3e7cdfc8fc9eb2c"


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def original_case_contract(raw):
    # Hash complete original source, including decorators, instead of ast.dump:
    # Python 3.14 omits empty AST fields that Python 3.12 includes. The original
    # 98d25ff fixture and current fixture have identical bytes for these blocks.
    names = {"SlotStatusCases", "canonical", "hosted_environment", "domain_rows"}
    nodes = [node for node in ast.parse(raw).body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names]
    require(len(nodes) == len(names) and {node.name for node in nodes} == names,
            "complete original transaction class and source helpers required")
    lines = raw.decode("utf-8").splitlines(keepends=True)
    mapping = {node.name: "".join(lines[
        min([node.lineno] + [item.lineno for item in node.decorator_list]) - 1:node.end_lineno])
        for node in nodes}
    require(pin(canonical(mapping))["sha256"] == CASES_SOURCE_SHA,
            "an original transaction method, assertion or fixture helper changed")
    return {"complete_source_sha256": CASES_SOURCE_SHA, "complete_original_methods_unchanged": True,
            "complete_original_fixture_helpers_unchanged": True}


def retained_function(function, replacements):
    """Bind explicit input identities while keeping the original code object."""
    require(isinstance(function, types.FunctionType) and function.__closure__ is None,
            "closed retained function required")
    require(set(replacements) <= set(function.__globals__), "unknown retained input binding")
    bound = types.FunctionType(function.__code__, {**function.__globals__, **replacements},
                               function.__name__, function.__defaults__)
    bound.__kwdefaults__ = function.__kwdefaults__
    require(bound.__code__ is function.__code__, "retained executable function changed")
    return bound


def loaded_fixture_binding(module, path, raw):
    """Reject post-definition rebinding of any retained fixture executable."""
    original_case_contract(raw)
    wanted = {"SlotStatusCases", "canonical", "hosted_environment", "domain_rows"}
    nodes = {node.name: node for node in ast.parse(raw).body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in wanted}
    compiled = compile(raw, str(path), "exec", dont_inherit=True, optimize=0)

    def original_code(parent, name):
        found = [value for value in parent.co_consts
                 if isinstance(value, types.CodeType) and value.co_name == name]
        require(len(found) == 1, "one original fixture executable definition required")
        return found[0]

    def check_function(function, node, code):
        defaults = tuple(ast.literal_eval(value) for value in node.args.defaults) or None
        kwdefaults = {arg.arg: ast.literal_eval(value) for arg, value in
                      zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None} or None
        require(not node.decorator_list and isinstance(function, types.FunctionType)
                and function.__globals__ is module.__dict__ and function.__code__ == code
                and function.__defaults__ == defaults and function.__kwdefaults__ == kwdefaults,
                "loaded original fixture function, defaults or executable body was rebound")

    for name in wanted - {"SlotStatusCases"}:
        check_function(getattr(module, name), nodes[name], original_code(compiled, name))
    case = module.SlotStatusCases
    require(not nodes["SlotStatusCases"].bases and isinstance(case, type) and case.__bases__ == (object,)
            and case.__module__ == module.__name__ and case.__qualname__ == "SlotStatusCases",
            "loaded original transaction class identity differs")
    body = original_code(compiled, "SlotStatusCases")
    methods = {node.name: node for node in nodes["SlotStatusCases"].body
               if isinstance(node, ast.FunctionDef)}
    require({name for name, value in vars(case).items() if isinstance(value, types.FunctionType)} == set(methods),
            "loaded transaction method inventory differs")
    for name, node in methods.items():
        check_function(vars(case)[name], node, original_code(body, name))
    return {"complete_fixture": pin(raw), "original_methods": len(methods),
            "loaded_original_code_and_defaults_checked": True}


def current_reference_oracle(original, observations):
    """Bind the retained oracle proxy to the current explicit reference branch.

    Current HIAAgentService separates its installed native result selector from
    its original reference result method. The retained oracle's small proxy
    predates that split. Supply those two fields only on that proxy; actual
    service instances, selected native images and the oracle code stay intact.
    """
    from hepta.hia_agent_service import HIAAgentService
    require(not observations and original.__globals__.get("SimpleNamespace") is types.SimpleNamespace,
            "one retained original reference proxy constructor required")
    reference = HIAAgentService._reference_slot_status_result
    require(isinstance(reference, types.FunctionType) and reference.__closure__ is None
            and reference.__defaults__ is None and reference.__kwdefaults__ is None,
            "complete current original result reference method required")
    reference_code = reference.__code__
    proof = {"original_foreign_oracle_code_object_unchanged": True,
        "reference_method": reference.__qualname__,
        "reference_source": reference.__code__.co_filename,
        "reference_code_object_and_defaults_retained": True,
        "native_selector_on_reference_proxy": None, "actual_service_selector_changed": False,
        "actual_proxy_bindings": 0}

    def reference_proxy(**fields):
        require(set(fields) == {"catalog_sha256", "_slot_status_snapshot", "_observe_slot"}
                and fields["_slot_status_snapshot"] is None and callable(fields["_observe_slot"]),
                "retained reference proxy fields differ")
        require(HIAAgentService._reference_slot_status_result is reference
                and reference.__code__ is reference_code and reference.__defaults__ is None
                and reference.__kwdefaults__ is None,
                "actual current original result reference method changed")
        proxy = types.SimpleNamespace(**fields)
        proxy._slot_result = None
        proxy._reference_slot_status_result = types.MethodType(reference, proxy)
        proof["actual_proxy_bindings"] += 1
        return proxy

    selected = retained_function(original, {"SimpleNamespace": reference_proxy})
    observations.append(proof)
    return selected


def current_executor(legacy, source_pins, fixture_sha, catalog_sha, *, fixture_loader, journal_derivation):
    """Configure current source/catalog identities without changing old modules.

    source_pins comes only from complete official compiler products in this
    process. No success receipt or alternative test suite is supplied by a
    caller. The historical executor and helper files remain byte-identical.
    """
    require(set(source_pins) == set(legacy.ROLES), "exact complete owner inventory required")
    require(callable(fixture_loader) and callable(journal_derivation),
            "explicit source-bound fixture and retained journal derivation loaders required")
    constructor = retained_function(legacy.SealedClassicImage.__init__, {"SOURCE_PINS": source_pins})
    CurrentImage = type("CurrentOfficialServiceImage", (legacy.SealedClassicImage,), {"__init__": constructor})
    fixture_bindings = []
    reference_bindings = []

    def configured_import(name, path, raw):
        module = (fixture_loader(name, path, raw) if Path(path).name == "test_hia_agent_slot_status.py"
                  else legacy.imported(name, path, raw))
        if Path(path).name == "qualify_protocol_transactions.py":
            original = module.Protocol
            invoke = retained_function(original.invoke, {"CATALOG_SHA": catalog_sha})
            module.Protocol = type("CurrentCatalogProtocol", (original,), {"invoke": invoke})
        elif Path(path).name == "qualify_output_schema.py":
            original = module.Runner

            class CurrentCatalogOutput(original):
                def call(self, label, raw, expected, **kwargs):
                    require("catalog" not in kwargs or kwargs["catalog"] == catalog_sha,
                            "output schema attempted a different catalog binding")
                    return super().call(label, raw, expected, **{**kwargs, "catalog": catalog_sha})

            module.Runner = CurrentCatalogOutput
        elif Path(path).name == "qualify_slot_transactions.py":
            module.development_journal_entry = journal_derivation(module.development_journal_entry)
        elif Path(path).name == "qualify_slot_result.py":
            module.foreign_oracle = current_reference_oracle(module.foreign_oracle, reference_bindings)
        elif Path(path).name == "test_hia_agent_slot_status.py":
            require(pin(raw)["sha256"] == fixture_sha and not fixture_bindings,
                    "one exact current fixture source must execute")
            fixture_bindings.append(loaded_fixture_binding(module, path, raw))
        return module

    execute = retained_function(legacy.execute, {
        "SealedClassicImage": CurrentImage, "FIXTURE_SHA": fixture_sha,
        "CATALOG_SHA": catalog_sha, "imported": configured_import})
    execute.current_fixture_binding_records = fixture_bindings
    execute.current_reference_oracle_bindings = reference_bindings
    return CurrentImage, execute


def source_bound_fixture(compiler, inputs, name, path, raw):
    """Register the original private fixture with the unchanged source auditor."""
    from importlib.util import module_from_spec, spec_from_file_location
    path = Path(path)
    require(name == "_current_g3_slot_original_cases" and name not in sys.modules
            and path == compiler.hepta / "tests/test_hia_agent_slot_status.py"
            and inputs.read(path) == raw, "one complete admitted current fixture required")
    spec = compiler.source_loader.bind_source(name, path.relative_to(compiler.hepta).as_posix(),
                                             spec_from_file_location(name, path))
    module = module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        require(compiler.source_loader.executed.get(name) ==
                (path.relative_to(compiler.hepta).as_posix(), module),
                "original fixture did not pass actual current source execution audit")
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module


def captured_journal_derivation(original, *, root, output, inputs, observations):
    """Give the unchanged derived host adapter its own real source artifact.

    The old helper used a synthetic filename below the compiler repository for
    mechanically derived code. The compiler's source auditor correctly refuses
    that name. Preserve the original inverse and exact derived bytes, and bind
    their execution to an explicit Runtime qualification artifact instead.
    """
    require(isinstance(original, types.FunctionType) and original.__closure__ is None
            and "compile" not in original.__globals__, "unchanged original journal derivation required")

    def captured_compile(source, filename, mode):
        require(type(source) is str and mode == "exec" and filename ==
                str(root / "hepta/hia_agent_journal_native.py") + ":development-image-entry"
                and pin(source.encode()) == {"bytes": 7275,
                    "sha256": "55355b45cc588eb8007cb7e4be979f8a983f0b44804221d27d94f2da0a595e81"}
                and not observations, "complete original journal derivation bytes or site differs")
        target = output / "derived-journal-entry.py"
        with target.open("xb") as stream:
            stream.write(source.encode())
        raw = inputs.read(target)
        observations.append({"path": str(target), **pin(raw),
            "original_mechanical_derivation_function_code_unchanged": True,
            "compiler_source_auditor_disabled": False})
        return compile(raw, str(target), "exec", dont_inherit=True,
                       flags=original.__code__.co_flags & __future__.annotations.compiler_flag)

    preserved = types.FunctionType(original.__code__, {**original.__globals__, "compile": captured_compile},
                                   original.__name__, original.__defaults__)
    preserved.__kwdefaults__ = original.__kwdefaults__
    require(preserved.__code__ is original.__code__, "original journal derivation code changed")
    return preserved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler-root", "cold-report", "profile", "baseline", "generations", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--products", type=Path,
                        help="complete official modules from the existing compile/execute boundary")
    parser.add_argument("--products-sha256")
    args = parser.parse_args()
    require((args.products is None) == (args.products_sha256 is None),
            "explicit complete product selection and digest must occur together")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized Python without bytecode writes required")
    require(not any(name.startswith("HEPTA_HIA_") for name in os.environ), "ambient native selector refused")
    paths = {name: getattr(args, name).resolve(strict=True) for name in
             ("runtime", "compiler_root", "cold_report", "profile", "baseline", "generations")}
    if args.products is not None:
        paths["products"] = args.products.resolve(strict=True)
    output = args.output.resolve()
    require(all(output != path and path not in output.parents for path in paths.values()),
            "fresh execution evidence outside original input trees required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    runtime, root = paths["runtime"], paths["compiler_root"]
    captures, images, compiler, product_reader = {}, {}, None, None

    def capture(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captures or captures[path] == raw, "captured runtime input changed")
        captures[path] = raw
        return raw

    def recheck_runtime():
        require(all(path.read_bytes() == raw for path, raw in captures.items()), "runtime execution input changed")

    def recheck():
        recheck_runtime()
        if product_reader is not None:
            product_reader.recheck()
        elif compiler is not None:
            compiler._recheck()

    def load(name, path):
        require(name not in sys.modules, "fresh captured module name required")
        module = types.ModuleType(name)
        module.__file__, module.__package__ = str(path), ""
        sys.modules[name] = module
        exec(compile(capture(path), str(path), "exec", dont_inherit=True), module.__dict__)
        return module

    capture(Path(__file__).resolve())
    profile_raw = capture(paths["profile"])
    require(pin(profile_raw)["sha256"] == args.profile_sha256, "official current profile digest differs")
    api = load("current_business_compiler_api", runtime / "scripts/public_hia_service_compiler.py")
    capture(runtime / "scripts/public_hia_service_g3.py")
    g3 = api.current_g3_module(runtime)
    helper = runtime / "authoring/public_hia_slot_status_v1"
    legacy_path = helper / "current_protocol_executor.py"
    require(pin(capture(legacy_path))["sha256"] == EXECUTOR_SHA, "retained complete executor differs")
    legacy = load("current_business_retained_executor", legacy_path)
    recheck()
    started = time.monotonic()
    report = {"schema": "hia.current-official-slot-business-transactions.v1", "status": "HOLD",
        "profile": {"path": str(paths["profile"]), **pin(profile_raw)}, "components": {},
        "hosted_SQL_and_object_transport": True, "controlled_database_fixture_rows": True,
        "original_SQL_business_transactions_qualified": False,
        "ordinary_dispatch_and_audit_qualified": False, "installed_worker_qualified": False,
        "whole_service_native_complete": False, "production_activated": False,
        "old_development_observations_relabelled": False, "direct_native_backend_selected": False,
        "qualification_boundary": "existing precompiled-components/transaction execution"
            if args.products is not None else "combined component construction and transaction execution",
        "combined_eight_owner_180_gate_passed": False}
    try:
        area = output / "official-compiler"
        area.mkdir(mode=0o700)
        selected_products, existing_custody = None, None
        if args.products is not None:
            product_raw = capture(paths["products"])
            require(pin(product_raw)["sha256"] == args.products_sha256,
                    "explicit complete official product selection digest differs")
            selected_products = g3.read_json(product_raw)
            require(selected_products["schema"] == "hia.current-official-business-product-selection.v1"
                    and set(selected_products["components"]) == set(legacy.ROLES)
                    and selected_products["business_targets_executed"] is False,
                    "all eight independent official modules must precede transaction execution")
            selected = selected_products["components"][legacy.ROLES[0]]["manifest"]
            manifest_path = Path(selected["path"])
            require(set(selected) == {"path", "bytes", "sha256"}
                    and manifest_path.is_absolute() and manifest_path.resolve(strict=True) == manifest_path,
                    "complete original first component manifest required")
            manifest_raw = capture(manifest_path)
            require(pin(manifest_raw) == {key: selected[key] for key in ("bytes", "sha256")},
                    "original first component manifest bytes differ")
            existing_custody = g3.read_json(manifest_raw)["compiler_custody"]
        compiler = g3.compiler_type(api.compiler_api())(
            runtime, root, paths["cold_report"], area,
            g3_baseline=paths["baseline"], g3_generations=paths["generations"],
            _profile_input=paths["profile"], _existing_custody=existing_custody)
        inputs = legacy.Inputs(compiler.context.selection.capture_file)
        product_module = load("current_business_product_admission",
            Path(__file__).resolve().with_name("current_business_products.py"))
        if args.products is not None:
            require(inputs.read(paths["products"]) == product_raw
                    and inputs.read(manifest_path) == manifest_raw,
                    "complete existing product selection changed during compiler admission")
            product_reader = product_module.Products(compiler, g3, inputs, output / "product-admission")
            report["product_selection"] = {"path": str(paths["products"]), **pin(product_raw)}
            report["existing_complete_packer_admitted"] = existing_custody
            report["replacement_packer_compiled_at_execution_boundary"] = False
        fixture_path = root / "tests/test_hia_agent_slot_status.py"
        fixture_raw = inputs.read(fixture_path)
        case_proof = original_case_contract(fixture_raw)
        catalog_path = root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        catalog_raw = inputs.read(catalog_path)
        catalog = g3.read_json(catalog_raw)
        slot_tools = [row for row in catalog["tools"] if row["name"] == "hia_slot_status"]
        require(len(slot_tools) == 1 and pin(canonical(slot_tools[0]))["sha256"] == SLOT_TOOL_SHA,
                "complete original public slot tool/input/output contract differs")
        report["fixture_binding"] = {"fixture": pin(fixture_raw), "catalog": pin(catalog_raw),
            "original_slot_tool_sha256": SLOT_TOOL_SHA, **case_proof,
            "native_input_and_output_catalog_configured_explicitly": True,
            "retained_executor_source": pin(captures[legacy_path]),
            "retained_executor_and_protocol_function_code_objects_unchanged": True}
        sources = {
            "sdk": runtime / "native/public_hia_slot_service_sdk_request_v1.hepta",
            "http_session": runtime / "native/public_hia_slot_service_http_session_v1.hepta",
            "input_schema": root / "examples/hia_bootstrap/mcp_input_diagnostic.hepta",
            "agent_journal": root / "examples/hia_bootstrap/agent_journal.hepta",
            "slot_ledger": root / "examples/hia_bootstrap/slot_ledger.hepta",
            "slot_result": root / "examples/hia_bootstrap/slot_status_result.hepta",
            "output_schema": root / "examples/hia_bootstrap/agent_response_schema.hepta",
            "mcp_reply": runtime / "authoring/public_hia_service_upstream/examples/hia_bootstrap/mcp_service_reply.hepta",
        }
        products, source_pins = {}, {}
        report["current_slot_result_source_binding"] = product_module.current_slot_result_source(
            inputs.read(runtime / "native/public_hia_slot_status_result_v1.hepta"),
            inputs.read(sources["slot_result"]), catalog_raw)
        for role in legacy.ROLES:
            path = sources[role]
            original = inputs.read(path)
            if role in ("input_schema", "output_schema"):
                report.setdefault("current_schema_source_bindings", {})[role] = product_module.current_schema_source(
                    role, original, catalog_raw, root=root, capture=inputs.read)
            if selected_products is None:
                manifest_path = compiler.compile(role, path)
                manifest_raw = inputs.read(manifest_path)
                manifest = g3.read_json(manifest_raw)
                image_path = manifest_path.parent / manifest["image"]
                raw = inputs.read(image_path)
                require(manifest["name"] == role and manifest["source_sha256"] == pin(original)["sha256"]
                        and manifest["image_sha256"] == pin(raw)["sha256"] and manifest["entry_offset"] == 0
                        and manifest["compiler_custody_sha256"] == compiler.custody.pin["sha256"],
                        "actual complete official business source/image/producer differs")
                custody = {"profile": "official-current-cold-B3-and-G3", "manifest": pin(manifest_raw),
                    "manifest_path": str(manifest_path), "producer_path": manifest["producer_path"],
                    "producer_receipts": manifest["producer_receipts"], "original_source": pin(original),
                    "actual_image": pin(raw), "compiler_custody": compiler.bootstrap()}
            else:
                raw, custody = product_reader.admit(role, selected_products["components"][role], original)
            report["components"][role] = custody
            products[role] = raw, original, custody
            source_pins[role] = len(original), pin(original)["sha256"]
            if selected_products is None:
                recheck()
            else:
                # admit() just completed this full product/compiler boundary.
                # Only the separately captured qualifier sources remain here.
                recheck_runtime()
            print(json.dumps({"role": role, "producer_path": custody["producer_path"],
                "source": pin(original), "image": pin(raw)}, sort_keys=True), flush=True)
        derived_journal = []
        CurrentImage, execute = current_executor(legacy, source_pins,
            pin(fixture_raw)["sha256"], pin(catalog_raw)["sha256"],
            fixture_loader=lambda name, path, raw: source_bound_fixture(compiler, inputs, name, path, raw),
            journal_derivation=lambda function: captured_journal_derivation(function,
                root=root, output=output, inputs=inputs, observations=derived_journal))
        for role, (raw, original, custody) in products.items():
            images[role] = CurrentImage(role, raw, original, custody)
        recheck()
        transactions = execute(runtime=runtime, hepta=root, output=output / "transactions", inputs=inputs,
            images=images, compiler_custody=compiler.bootstrap(), recheck_producers=recheck)
        require(transactions["status"] == "PASS" and transactions["native_calls"] == 415
                and transactions["transactions"]["tests_run"] == 18
                and transactions["strict_actual_test_result_captured"] is True
                and transactions["native_calls_by_component"] == legacy.EXPECTED_CALLS,
                "complete unchanged transaction and native call domain did not pass")
        require(len(execute.current_fixture_binding_records) == 1
                and execute.current_fixture_binding_records[0]["complete_fixture"] == pin(fixture_raw),
                "actual executed original fixture binding was not checked")
        require(len(derived_journal) == 1, "one complete retained journal derivation must execute")
        require(len(execute.current_reference_oracle_bindings) == 1
                and execute.current_reference_oracle_bindings[0]["actual_proxy_bindings"]
                    == legacy.EXPECTED_CALLS["slot_result"],
                "each original actual result call must retain its independent reference oracle")
        inputs.recheck()
        recheck()
        result_raw = (output / "transactions/REPORT.json").read_bytes()
        report.update(status="CURRENT_OFFICIAL_SOURCE_SQL_PROTOCOL_TRANSACTIONS_PASS",
            actual_native_calls=transactions["native_calls"], actual_transaction_tests=18,
            original_SQL_business_transactions_qualified=True,
            native_calls_by_component=transactions["native_calls_by_component"],
            strict_original_transaction_result_admitted=True, current_producers_rechecked=True,
            loaded_original_fixture_binding=execute.current_fixture_binding_records[0],
            explicit_runtime_journal_derivation=derived_journal[0],
            current_reference_oracle_binding=execute.current_reference_oracle_bindings[0],
            transactions_report=pin(result_raw), compiler_custody=compiler.bootstrap(),
            compiler_source_identity=compiler.source_identity,
            full_reply_business_count=transactions["full_reply_business_count"],
            full_reply_input_error_count=transactions["full_reply_input_error_count"])
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        cleanup = []
        for image in images.values():
            try:
                image.close()
            except BaseException:
                cleanup.append(traceback.format_exc())
        if cleanup:
            report["status"] = "HOLD"
        report.update(cleanup_errors=cleanup, elapsed_seconds=time.monotonic() - started,
            captured_runtime_inputs={str(path): pin(raw) for path, raw in captures.items()})
        (output / "CURRENT_BUSINESS_RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    require(report["status"] == "CURRENT_OFFICIAL_SOURCE_SQL_PROTOCOL_TRANSACTIONS_PASS",
            "all current-source business gates and cleanup must pass")
    print(json.dumps({key: report[key] for key in ("status", "actual_native_calls",
        "actual_transaction_tests", "full_reply_business_count", "full_reply_input_error_count")}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
