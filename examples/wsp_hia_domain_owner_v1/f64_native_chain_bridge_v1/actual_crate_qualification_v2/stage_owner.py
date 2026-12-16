# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One create-only exact-copy stage and explicit rustfmt derivation, no Rust build/test."""
# OUTER passes the already whole-hashed, duplicate-key-checked CARRIER.
_common = CARRIER["controls"]["control_common.py"]["content"].encode()
import hashlib
if len(_common) != 10810 or hashlib.sha256(_common).hexdigest() != "4d27c57eb0a441f4b0a9acd88900edc6e93445621b4dadfbaf3ead8ffce089f5":
    raise RuntimeError("SEALED_COMMON")
exec(compile(_common, "sealed_control_common.py", "exec"), globals())
import shutil
import difflib
import sys

CONFIG_PIN = {"bytes":2866,"sha256":"a850916bc596977c3e5f9d765248ed02f56250ba76e4fa3909b30124623f126d"}
PACKAGE_MANIFEST = {"bytes":9446,"sha256":"64086019f38803d8ca1ba464131f245b651a03b075e18a3f617fbbe1c4455710"}

def main():
    started = time.monotonic()
    cfg_raw = CARRIER["controls"]["CONFIG.json"]["content"].encode()
    need(pin(cfg_raw) == CONFIG_PIN, "EXACT_CONFIG")
    cfg = parse(cfg_raw)
    root = Path(cfg["task_root"])
    need(root.is_absolute() and root.parent.resolve(strict=True) == root.parent and
         not root.exists() and not root.is_symlink(), "CREATE_ONLY_TASK_ROOT")
    need(CARRIER["schema"] == "wsp-f64-crate-execution-stage-carrier.v1", "CARRIER_SCHEMA")
    package = CARRIER["package"]
    manifest_raw = CARRIER["package_manifest"].encode()
    need(pin(manifest_raw) == PACKAGE_MANIFEST, "SOURCE_MANIFEST_BYTES")
    manifest = parse(manifest_raw)
    desired = {x["path"]: x for x in manifest["files"]}
    need(set(package) == set(desired) and len(package) == 35, "EXACT_35_PACKAGE_MEMBERS")
    all_bytes = 0
    for name, row in package.items():
        safe_relative(name)
        raw = row["content"].encode()
        need(pin(raw) == {k: desired[name][k] for k in ("bytes", "sha256")} == 
             {k: row[k] for k in ("bytes", "sha256")}, "ALL_SOURCE_PINS")
        all_bytes += len(raw)
    need(all_bytes == 205919, "WHOLE_PACKAGE_BYTES")
    for name, row in CARRIER["controls"].items():
        need(name in ("CONFIG.json", "control_common.py", "stage_owner.py", "qualify_owner.py",
                      "TREE_COMPARISON.json") and "/" not in name, "CLOSED_CONTROL_SET")
        need(pin(row["content"].encode()) == {k: row[k] for k in ("bytes", "sha256")}, "CONTROL_PIN")
    need(len(CARRIER["controls"]) == 5, "ALL_FIVE_CONTROL_ROLES")
    initialize_owner(cfg["cpu"], 90, 100, 536870912, 2147483648)
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    need(memory_available() >= 8589934592 and shutil.disk_usage(root.parent).free >= 8589934592,
         "COPY_AND_LATER_BUILD_ADMISSION")
    # Claims/control originals precede later source failures; never delete on error.
    root.mkdir(mode=0o700)
    syncdir(root.parent)
    for name, row in CARRIER["controls"].items():
        save(root / "controls", name, row["content"].encode())
    for name, row in package.items():
        save(root / "package", name, row["content"].encode())
    save(root, "PACKAGE_MANIFEST.original.json", manifest_raw)
    carrier_pin = save(root, "STAGE_CARRIER.original.json", CARRIER_RAW)
    def interrupted(sig, frame):
        raise TimeoutError("STAGE_OWNER_SIGNAL:" + str(sig))
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(150)
    failure = None
    env = dict(os.environ)
    env.update(CARGO_NET_OFFLINE="true", RUSTUP_SKIP_UPDATE_CHECK="1", NO_COLOR="1")
    version_out = root / "stage_commands"
    version_out.mkdir(mode=0o700)
    run = Runner(version_out, cfg["cpu"], started + 150, env)
    result = {}
    try:
        _, previous_raw = identity(cfg["previous_stage_failure"]["path"], 4096, cfg["previous_stage_failure"], True)
        previous = parse(previous_raw)
        need(previous["status"] == "FAILED_OR_PARTIAL" and
             previous["failure"]["message"] == "ORIGINAL_MODULE_EXPOSURE" and
             previous["all_descendants_reaped"] is True and previous["runs"] == [],
             "EXACT_PRESERVED_V1_PRE_FORMAT_FAILURE")
        previous_pin = save(root, "PREVIOUS_STAGE_FAILURE.original.json", previous_raw)
        old = bounded_json(cfg["old_stage"])
        actual = bounded_json(cfg["old_result"])
        original = bounded_json(cfg["old_inventory"])
        probe = bounded_json(cfg["old_toolchain_probe"])
        need(old["commit"] == cfg["actual_export_commit"] and old["status"] == "COMPLETE" and
             old["workspace"] == cfg["old_workspace"] and old["original_inventory"] == cfg["old_inventory"],
             "EXACT_OLD_STAGE")
        need(actual["status"] == "PASS" and actual["tests_executed"] == actual["tests_passed"] == 34 and
             actual["all_descendants_reaped"] is True and actual["native_gate_calls"] == 0,
             "EXACT_OLD34_COMPLETION")
        expected = {x["path"]: x for x in original["files"]}
        for x in old["overlays"]:
            expected[x["relative_path"]] = x
        for x in actual["fs_target_pins"]:
            expected[x["path"]] = x
        oldroot = Path(cfg["old_workspace"])
        before = inventory(oldroot, expected)
        need(before == {"files": 11028, "bytes": 250115930}, "OLD_COMPLETE_SOURCE_IDENTITY")
        install = parse(package["INSTALL_SPEC.json"]["content"])
        for item in install["base_pins"]:
            identity(oldroot / item["path"], 67108864, item["pin"])
        contract = identity(oldroot / "src/mcp/wsp_domain_owner/owner_contract.rs", 32768, data=True)[1]
        imported = b"use rmcp::schemars;\n"
        need(contract.count(imported) == 1 and pin(contract.replace(imported, b"")) ==
             install["owner_contract_before_import"], "QUALIFIED_SCHEMA_IMPORT")
        mcp = identity(oldroot / "src/mcp/mod.rs", 16384, cfg["original_mcp_module"], True)[1]
        private_line = b"pub(crate) mod wsp_domain_owner;\n"
        public_line = b"pub mod wsp_domain_owner;\n"
        need(mcp.count(private_line) == 1 and public_line not in mcp and
             b"pub mod runtime;" in mcp.splitlines(), "EXACT_QUALIFIED_PRIVATE_MODULE")
        library = identity(oldroot / "src/lib.rs", 65536, data=True)[1]
        need(b"pub mod mcp;" in library.splitlines(), "EXISTING_LIBRARY_MCP_ACCESS")
        exposed_mcp = mcp.replace(private_line, public_line, 1)
        need(len(exposed_mcp) == 3634, "ONLY_SINGLE_MODULE_VISIBILITY_CHANGE")
        saved_mcp = save(root, "original_qualified_mcp_mod.rs", mcp)
        exposure_pin = save(root, "MODULE_EXPOSURE.json", canonical({
            "scope": "NEW_ISOLATED_COPY_ONLY_NO_MCP_REGISTRATION", "target": "src/mcp/mod.rs",
            "before": pin(mcp), "after": pin(exposed_mcp), "retained_before": saved_mcp,
            "replace_count": 1, "old_line": private_line.decode(), "new_line": public_line.decode(),
            "reason": "External example crate requires public path to f64_native_chain::operator_plan",
            "old_workspace_written": False, "production_registration": False}))
        tool = probe["actual_toolchains"][cfg["toolchain_index"]]
        need(tool["matches_required_1_95_0"] is True, "EXISTING_RUST_1_95")
        tools = {}
        for name in ("rustc", "cargo"):
            p = Path(tool[name]["path"])
            tools[name] = {"path": str(p), **identity(p, 536870912, tool[name])}
        binroot = Path(tools["rustc"]["path"]).parent
        need(Path(tools["cargo"]["path"]).parent == binroot, "SAME_OBSERVED_TOOLCHAIN")
        run.env.update(PATH=str(binroot) + ":/usr/bin:/bin", RUSTC=tools["rustc"]["path"],
                       RUSTFMT=str(binroot / "rustfmt"))
        for name in ("rustfmt", "cargo-fmt", "cargo-clippy", "clippy-driver"):
            p = binroot / name
            tools[name] = {"path": str(p), **identity(p, 536870912)}
            run.run("VERSION_" + name.replace("-", "_"), [str(p), "--version"],
                    root, 10, 5, 1073741824, True)
        rawroot, workspace = root / "unformatted_source", root / "workspace"
        rawroot.mkdir(mode=0o700)
        workspace.mkdir(mode=0o700)
        replacements = {item["target"]: package[item["source"]]["content"].encode()
                        for item in install["new_files"]}
        core_before = identity(oldroot / install["core_target"], 65536, install["core_before"], True)[1]
        mod_before = identity(oldroot / install["module_target"], 16384, install["module_before"], True)[1]
        save(root, "original_qualified_core.rs", core_before)
        save(root, "original_qualified_mod.rs", mod_before)
        replacements["src/mcp/mod.rs"] = exposed_mcp
        replacements[install["core_target"]] = package[install["core_source"]]["content"].encode()
        replacements[install["module_target"]] = mod_before + b"\n// Isolated operator experiment; no MCP enable or production owner.\npub mod f64_native_chain;\n"
        raw_expected = dict(expected)
        for name, data in replacements.items():
            raw_expected[name] = {"path": name, **pin(data)}
        for name, wanted in sorted(raw_expected.items()):
            if name in replacements:
                save(rawroot, name, replacements[name])
            else:
                copy_exact(oldroot / name, rawroot / name, wanted)
            copy_exact(rawroot / name, workspace / name, wanted)
        need(inventory(rawroot, raw_expected)["files"] == 11040, "EXACT_NEW_COPY_SET")
        # Explicit formatting derivative in a NEW owned copy. Neither sealed raw
        # package nor old successful workspace is modified. Root reads every diff
        # and exact post-format snapshot before issuing the separate build request.
        run.run("FORMAT_DERIVE", [tools["cargo"]["path"], "fmt", "--all"],
                workspace, 60, 45, 1073741824, True)
        final_expected = {}
        differences = []
        diff_size = 0
        for name, wanted in sorted(raw_expected.items()):
            observed = identity(workspace / name, 67108864)
            if observed != {k: wanted[k] for k in ("bytes", "sha256")}:
                need(name.endswith(".rs"), "FORMAT_CHANGED_NON_RUST")
                raw_before = identity(rawroot / name, 67108864, wanted, True)[1].decode("utf-8")
                raw_after_bytes = identity(workspace / name, 67108864, observed, True)[1]
                raw_after = raw_after_bytes.decode("utf-8")
                diff = "".join(difflib.unified_diff(raw_before.splitlines(True), raw_after.splitlines(True),
                                                   fromfile="before/" + name, tofile="after/" + name))
                diff_size += len(diff.encode())
                need(diff_size <= 8388608 and len(differences) < 256, "BOUNDED_FORMAT_DIFF")
                saved = save(root / "format_after", name, raw_after_bytes)
                differences.append({"path": name, "before": {k: wanted[k] for k in ("bytes", "sha256")},
                                    "after": observed, "retained_after": saved, "diff": diff})
            final_expected[name] = {"path": name, **observed}
        source = inventory(workspace, final_expected)
        unchanged_old = inventory(oldroot, expected)
        need(unchanged_old == before, "OLD_SOURCE_UNCHANGED")
        need(inventory(rawroot, raw_expected)["files"] == 11040, "RAW_PACKAGE_COPY_UNCHANGED")
        diff_pin = save(root, "FORMAT_DERIVATION.json", canonical({"status": "DERIVED_NOT_COMPILED",
            "formatter": tools["rustfmt"], "cargo_fmt": tools["cargo-fmt"],
            "changes": differences, "old_workspace_unchanged": True,
            "root_postformat_review_required": True}))
        source_pin = save(root, "SOURCE_SNAPSHOT.json", canonical({"files": list(final_expected.values())}))
        control_files = [{"path": str(root / "controls" / name), **pin(row["content"].encode())}
                         for name, row in sorted(CARRIER["controls"].items())]
        result = {"schema": "wsp-f64-crate-source-stage.v1", "status": "SOURCE_INSTALLED_NOT_COMPILED",
                  "workspace": str(workspace), "unformatted_source": str(rawroot),
                  "reference_commit": cfg["original_reference_branch"], "actual_export_commit": cfg["actual_export_commit"],
                  "source_snapshot": source_pin, "source_count": source["files"],
                  "source_bytes": source["bytes"], "format_derivation": diff_pin,
                  "old_result": cfg["old_result"], "old_stage": cfg["old_stage"],
                  "old_source_unchanged": True, "old_target_accessed": False,
                  "toolchain": tools, "control_files": control_files,
                  "source_package_manifest": cfg["source_package_manifest"], "stage_carrier": carrier_pin,
                  "module_exposure": exposure_pin, "preserved_v1_failure": previous_pin,
                  "runs": run.rows,
                  "new_Rust_build": 0, "new_Rust_tests": 0, "native_calls": 0,
                  "model_calls": 0, "refs": 0, "root_postformat_review_required": True}
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        # Finalization has its own hard alarm. If exhausted, keep the claim and
        # partial originals; never infer PASS or replay from a missing receipt.
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(20)
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        clean = run.finish()
        if failure is not None or not clean:
            result.update(schema="wsp-f64-crate-stage-failed.v1", status="FAILED_OR_PARTIAL",
                          failure=failure, runs=run.rows, native_calls=0, model_calls=0)
        result.update(all_descendants_reaped=clean, adopted_children=run.adopted,
                      wall_seconds=time.monotonic() - started, automatic_retry=False)
        saved = save(root, "STAGE_RESULT.json", canonical(result))
        if result["status"] == "SOURCE_INSTALLED_NOT_COMPILED":
            owner_row = CARRIER["controls"]["qualify_owner.py"]
            bootstrap = 'import hashlib,sys; p=sys.argv.pop(1); r=open(p,"rb").read(); assert len(r)==%d and hashlib.sha256(r).hexdigest()=="%s"; sys.argv[0]=p; exec(compile(r,p,"exec"),{"__name__":"__main__","__file__":p})' % (owner_row["bytes"], owner_row["sha256"])
            request = {"host": "ai395", "executable": cfg["python"]["path"],
                       "args": ["-I", "-B", "-u", "-c", bootstrap, str(root / "controls/qualify_owner.py"),
                                "--stage-sha256", saved["sha256"]],
                       "cwd": str(root), "idempotency_key": "wsp-f64-real-crate-new25-20261215-5177-v2",
                       "timeout_seconds": 2460, "nice": 10, "cpu_quota_percent": 100,
                       "memory_max_bytes": 8589934592}
            save(root, "UNEXECUTED_QUALIFY_REQUEST.json", canonical(request))
        print(canonical({"status": result["status"], "stage_result": saved, "native_calls": 0,
                         "Rust_tests": 0, "reaped": clean}).decode(), end="")
        signal.alarm(0)
    return 0 if result["status"] == "SOURCE_INSTALLED_NOT_COMPILED" else 1

raise SystemExit(main())
