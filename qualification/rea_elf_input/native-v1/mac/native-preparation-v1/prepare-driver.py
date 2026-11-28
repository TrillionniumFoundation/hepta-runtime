# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mac-only static preparation. Never starts Desktop or any native product."""
from pathlib import Path
import ast, hashlib, io, json, os, stat, subprocess, sys, tarfile, time, traceback
B = Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
S = B / "source"
Q = B / "qualification/rea-elf-input-native-preparation-v1"
P = B / "rea-elf-input-native-preparation-payload-v1.json"
SHA = lambda data: hashlib.sha256(data).hexdigest()
os.umask(0o077)
Q.mkdir(mode=0o700, exist_ok=False)
payload_raw = P.read_bytes()
payload = json.loads(payload_raw)
assert payload["schema"] == "hepta.runtime.rea-elf-input-preparation-payload.v1"
(Q / "payload.json").write_bytes(payload_raw)
(Q / "prepare-driver.py").write_bytes(Path(__file__).read_bytes())
started = time.monotonic()
result = {}
def signature(path):
    s = path.stat()
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]
paused_paths = [B / "run-redb-get-native-desktop-v3.py",
                S / "scripts/durable_audit_redb_get_source.py.txt",
                S / "native/durable_audit_redb_get.hepta"]
paused_before = {str(p): {"bytes": len(p.read_bytes()), "sha256": SHA(p.read_bytes()),
                          "identity": signature(p)} for p in paused_paths}
files = {}
def add(name, raw):
    assert name not in files and not Path(name).is_absolute() and ".." not in Path(name).parts
    files[name] = raw
def text_raw(field):
    item = payload[field]
    raw = item["text"].encode("utf-8")
    assert len(raw) == item["size"] and SHA(raw) == item["sha256"]
    return raw
def functions(text):
    tree = ast.parse(text)
    return {node.name: (node, ast.get_source_segment(text, node))
            for node in tree.body if isinstance(node, ast.FunctionDef)}
try:
    report_bytes = text_raw("root_report_qualifier")
    js_bytes = text_raw("root_js_qualifier")
    capture_bytes = text_raw("frame_capture")
    equivalent_bytes = text_raw("frame_equivalence")
    assert SHA(report_bytes) == "806c922f782b502e76bf8eef539e8f91576ff2550109a4f8cadd41c731bfb1e1"
    assert SHA(js_bytes) == "8abea861f78c581e7a7c5d9b133caf577962f72ca155167e53a329e2eceb1e54"
    assert SHA(capture_bytes) == "df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
    assert SHA(equivalent_bytes) == "6337d71e0ea7165ac009e6704312ba69008c9f0e70bc697aa12d8b83b5954a4c"
    rf, jf = functions(report_bytes.decode()), functions(js_bytes.decode())
    names = [("report", name) for name in ("image", "successor_image", "finish_successor_image", "numeric", "decode_borrow")]
    names += [("js", name) for name in ("request", "child")]
    extracted = "\n\n".join((rf if origin == "report" else jf)[name][1] for origin, name in names) + "\n"
    qa = payload["prefix"].replace("@@MECHANICAL_FUNCTIONS@@", extracted) + payload["suffix"]
    assert "@@" not in qa
    final_functions = functions(qa)
    ast_records = []
    for origin, name in names:
        original_node = (rf if origin == "report" else jf)[name][0]
        actual_node = final_functions[name][0]
        assert ast.dump(original_node, include_attributes=False) == ast.dump(actual_node, include_attributes=False), name
        ast_records.append({"name": name, "origin": origin,
                            "whole_function_source_sha256": SHA((rf if origin == "report" else jf)[name][1].encode()),
                            "ast_unchanged": True})
    assert len(final_functions) == sum(isinstance(node, ast.FunctionDef) for node in ast.parse(qa).body)
    for filename, raw in (
        ("qualify_rea_elf_input.py", qa.encode()),
        ("readback_rea_elf_input_frames.py", payload["readback"].encode()),
        ("run-driver.py", payload["remote_driver"].encode()),
        ("hia_full_frame_capture.py", capture_bytes),
    ):
        ast.parse(raw, filename=filename)
        compile(raw, filename, "exec")
        add(filename, raw)
    # Both mutable counters and actual native functions keep distinct names.
    assert not any(isinstance(node, ast.For) and isinstance(node.target, ast.Name) and node.target.id == "value"
                   for node in ast.walk(ast.parse(qa)))
    source_delivery = json.loads((S / "qualification/rea_elf_input/source-v1/handoff.json").read_bytes())
    source_snapshot = {}
    for row in source_delivery["source_paths"]:
        path = S / row["path"]
        raw = path.read_bytes()
        assert len(raw) == row["bytes"] and SHA(raw) == row["sha256"]
        assert stat.S_IMODE(path.stat().st_mode) == row["mode"]
        source_snapshot[row["path"]] = {**row, "identity": signature(path)}
        add("source/" + row["path"], raw)
    assert len(source_snapshot) == 17
    native_raw = (S / "native/rea_elf_input.hepta").read_bytes()
    assert SHA(native_raw) == "df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6"
    add("rea_elf_input.hepta", native_raw)
    fixed_cases = (B / "qualification/rea-elf-input-fixtures-v1/cases.jsonl").read_bytes()
    assert len(fixed_cases) == 319843
    assert SHA(fixed_cases) == "2f3b97fb69f0fdd82cc627715969fe8fe59a2dfd511ada0cbc64a4860f650ceb"
    cases = [json.loads(line) for line in fixed_cases.split(b"\n") if line]
    assert len(cases) == 902
    label_rows = {}
    for ordinal, case in enumerate(cases):
        assert case["ordinal"] == ordinal and case["label"] not in label_rows
        assert json.loads(case["request_json"])["op"] in ("input", "mcp_input")
        label_rows[case["label"]] = case
    labels = ["root-0:input", "root-11:mcp_input", "path-12:input", "path-24:mcp_input",
              "max_file_bytes-number-12:input", "max_file_bytes-number-0:mcp_input",
              "max_entries-number-16:mcp_input", "length-string-51:mcp_input",
              "exception-drops-prior:mcp_input", "aggregate-order:input", "aggregate-order:mcp_input",
              "unknown-order-5:mcp_input", "unknown-order-8:mcp_input", "proto-only:input", "proto-only:mcp_input"]
    nested = [case["label"] for case in cases if case["label"].startswith("length-nested-63-") and case["label"].endswith(":mcp_input")]
    assert len(nested) == 5
    labels.extend(nested[:2])
    extra = []
    for label in labels:
        row = label_rows[label]
        assert len(row["request_json"].encode()) < 4096
        extra.append({"ordinal": row["ordinal"], "label": label, "lane": "fragmented",
                      "chunk": 7, "sort_budget": 1, "output_capacity": 256})
    for label in ("large-key:input", "large-key:mcp_input", "large-order-duplicates:mcp_input"):
        row = label_rows[label]
        extra.append({"ordinal": row["ordinal"], "label": label, "lane": "failure-chunks",
                      "chunk": 65536, "sort_budget": 65536, "output_capacity": 4096})
    assert len(extra) == 20
    original_stdin = b"".join(case["request_json"].encode("utf-8") + b"\n" for case in cases)
    assert len([line for line in original_stdin.split(b"\n") if line]) == 902
    add("cases.jsonl", fixed_cases)
    add("original.stdin", original_stdin)
    plan = {"schema": "hepta.runtime.rea-elf-input-native-plan.v1",
            "source_commit": "b3ab2128d00684522f99f756e58e0490ffb21f5f",
            "source_tree": "36461ad40c2adf5e5d2f3e56df8a8b9afe01df6d",
            "cases": 902, "extra_lanes": extra, "frame_controls": 87,
            "cases_sha256": SHA(fixed_cases), "original_stdin_bytes": len(original_stdin),
            "original_stdin_sha256": SHA(original_stdin), "semantic_python_oracle": False,
            "reference": "Complete original Rust input/mcp_input append-only observer; actual execution required",
            "original_wire_retained": True, "original_wire_projection_qualified": False,
            "compiler_build_seconds": 20, "native_seconds": 120, "reference_seconds": 120,
            "readback_seconds": 120, "cleanup_seconds": 3,
            "full_preimages": True, "full_readback_required_before_qualification": True,
            "all_actual_decoder_arena_bytes_captured": True,
            "capture_source_sha256": SHA(capture_bytes),
            "capture_equivalence_receipt_sha256": SHA(equivalent_bytes),
            "paused_btree_v3_included": False, "native_execution": False,
            "native_hia_qualified": False, "public_worker_qualified": False, "whole_runtime_qualified": False}
    add("plan.json", (json.dumps(plan, sort_keys=True, indent=2) + "\n").encode())
    add("originals/root-report-qualifier.py.txt", report_bytes)
    add("originals/root-js-number-qualifier.py.txt", js_bytes)
    add("originals/frame-capture-equivalence.json", equivalent_bytes)
    add("originals/mechanical-ast-relations.json", (json.dumps(ast_records, sort_keys=True, indent=2) + "\n").encode())
    add("originals/source-snapshot.json", (json.dumps(source_snapshot, sort_keys=True, indent=2) + "\n").encode())
    input_manifest = {"schema": "hepta.runtime.rea-elf-input-prepared-files.v1",
                      "files": {name: {"bytes": len(raw), "sha256": SHA(raw)}
                                for name, raw in sorted(files.items())},
                      "native_execution": False}
    add("input-manifest.json", (json.dumps(input_manifest, sort_keys=True, indent=2) + "\n").encode())
    bundle_root = Q / "bundle"
    bundle_root.mkdir(mode=0o700)
    for name, raw in sorted(files.items()):
        destination = bundle_root / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(raw)
        destination.chmod(0o400)
    with (Q / "inputs.tar").open("xb") as output:
        with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, raw in sorted(files.items()):
                header = tarfile.TarInfo(name)
                header.size, header.mode, header.mtime = len(raw), 0o400, 0
                header.uid = header.gid = 0
                header.uname = header.gname = ""
                archive.addfile(header, io.BytesIO(raw))
    bundle_bytes = (Q / "inputs.tar").read_bytes()
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:") as archive:
        members = archive.getmembers()
        assert len(members) == len(files)
        for member in members:
            assert member.isfile() and member.name in files and member.mode == 0o400
            assert archive.extractfile(member).read() == files[member.name]
    # Publish only the two new QA source files in this own Git worktree.
    for filename in ("qualify_rea_elf_input.py", "readback_rea_elf_input_frames.py"):
        destination = S / "scripts" / filename
        assert not destination.exists()
        with destination.open("xb") as stream:
            stream.write(files[filename])
        destination.chmod(0o644)
    for relative, before in source_snapshot.items():
        path = S / relative
        assert signature(path) == before["identity"] and SHA(path.read_bytes()) == before["sha256"]
    assert paused_before == {str(p): {"bytes": len(p.read_bytes()), "sha256": SHA(p.read_bytes()),
                                      "identity": signature(p)} for p in paused_paths}
    git = subprocess.run(["git", "-C", str(S), "rev-parse", "HEAD", "HEAD^{tree}"],
                         capture_output=True, timeout=10)
    (Q / "git.stdout").write_bytes(git.stdout)
    (Q / "git.stderr").write_bytes(git.stderr)
    assert git.returncode == 0
    assert git.stdout.splitlines() == [b"b3ab2128d00684522f99f756e58e0490ffb21f5f",
                                       b"36461ad40c2adf5e5d2f3e56df8a8b9afe01df6d"]
    result = {"state": "PASS_PREPARATION_ONLY", "cases": 902, "extra_lanes": 20,
              "frame_controls": 87, "mechanical_functions_ast_unchanged": ast_records,
              "files": len(files), "bundle_bytes": len(bundle_bytes), "bundle_sha256": SHA(bundle_bytes),
              "input_manifest_sha256": SHA(files["input-manifest.json"]),
              "source_commit": plan["source_commit"], "source_paths_unchanged": 17,
              "paused_btree_bytes_identity_unchanged": True,
              "native_execution": False, "native_hia_qualified": False,
              "public_worker_qualified": False, "whole_runtime_qualified": False,
              "elapsed": time.monotonic() - started,
              "new_sources": {name: {"bytes": len(files[name]), "sha256": SHA(files[name])}
                              for name in ("qualify_rea_elf_input.py", "readback_rea_elf_input_frames.py", "run-driver.py")}}
except BaseException:
    result = {"state": "FAIL_PREPARATION_ONLY", "traceback": traceback.format_exc(),
              "native_execution": False, "native_hia_qualified": False,
              "public_worker_qualified": False, "whole_runtime_qualified": False,
              "elapsed": time.monotonic() - started}
    raise
finally:
    (Q / "terminal.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result), flush=True)
