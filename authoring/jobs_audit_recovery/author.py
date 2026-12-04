#!/usr/bin/env python3
"""Emit a sealed-input recovery program through the existing HIA source author."""
import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

def load(name, path):
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module

def functions(path):
    text = path.read_text()
    return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body
            if isinstance(node, ast.FunctionDef)}

def inspector(hepta, literal):
    common = hepta / "tools/generate_hia_mcp_job_bridge_common.py"
    journal = HERE.parent / "jobs_audit_intent/journal.pseudo"
    timed = HERE.parent / "jobs_audit_intent/timed_audit_base.py"
    recovery = functions(HERE / "recovery.pseudo")
    # Extract writer literals and the exact same scan and name grammar; no
    # independent JSON serialization or Turing-machine model of the scan.
    audit_text = next(node.value for node in ast.parse(timed.read_text()).body
                      if isinstance(node, ast.Assign)
                      and any(isinstance(item, ast.Name) and item.id == "TEXT" for item in node.targets))
    strings = {node.arg: ast.literal_eval(node.value) for node in audit_text.keywords}
    common_bytes = common.read_bytes()
    if sha256(common_bytes).hexdigest() != "50482b732907a7b369678af468f10337754bdb3ba9e0efa7376df8136768cd64":
        raise ValueError("intent diagnosis requires the reviewed D6056 writer name grammar")
    common_text = ast.parse(common_bytes)
    helper_source = next(ast.literal_eval(node.value) for node in common_text.body
                         if isinstance(node, ast.Assign)
                         and any(isinstance(item, ast.Name) and item.id == "COMMON" for item in node.targets))
    grammar = {node.name: ast.get_source_segment(helper_source, node) for node in ast.parse(helper_source).body
               if isinstance(node, ast.FunctionDef)}
    texts = {
        "name_reservation": ".hia-intent-", "name_key": "hia-agent-",
        "row_start": strings["open"] + strings["start_intent"] + strings["time"],
        "row_host": strings["host"] + '"',
        "row_subject": '"' + strings["intent"] + strings["subject"] + '"',
        "row_end": '-1"' + strings["end"],
    }
    sources = [(HERE / "inspect_intent.pseudo").read_text(), functions(journal)["journal_scan"],
                grammar["name_ok"], grammar["lowerhex"]]
    sources.extend(recovery[name] for name in (
        "safe_directory", "safe_regular", "same_identity", "bad_fd", "descriptor_stat", "named_stat",
        "effect", "begin_read", "read_call", "read_progress", "window",
    ))
    sources.extend(literal(name, value.encode()) for name, value in texts.items())
    constants = {
        "NO_ACTIVE": 0, "ROW_NOT_STARTED": 1, "ORPHAN": 3, "INVALID_MARKER": 4, "ROW_MISMATCH": 5,
        "ROW_PREFIX": 6, "ROW_COMPLETE": 7, "SCAN_LIMIT": 8, "DIR_LIMIT": 4 * 1024 * 1024,
        "STREAM_LIMIT": 8 * 1024 * 1024, "MARKER_STAT": 1152, "MARKER_PRESENT": 1408, "RESULT": 1416,
        "FOUND_NAMES": 1424, "FOUND_MARKERS": 1432, "DIR_BYTES": 1440, "HOST_SIZE": 1448, "SCAN_OFFSET": 1456,
        "J_LINE": 1464, "J_MATCH": 1472, "J_FOUND": 1480, "J_LENGTH": 1792 + 56, "HEADER": 1792,
        "RESERVATION_NAME": 2048, "DIR_BUFFER": 12288, "J_READ": 4096, "JSON": 3072,
    }
    return sources, constants, (HERE / "inspect_intent.pseudo", HERE / "inspect_effect.S", journal, timed), (
        str(common.relative_to(hepta)), common_bytes)

def exporter(inspection_source):
    path = HERE / "export_evidence.pseudo"
    # Reuse the same probe and its exact alias verification branch. Only
    # replace the terminal response with the private export state machine.
    report = functions(HERE / "inspect_intent.pseudo")["inspect_report"]
    alias_verification = "        return start_stream_scan(o,w)"
    header_verification = "        return directory_next(o,w)\n    if phase>=20"
    if any(inspection_source.count(anchor) != 1 for anchor in (report, alias_verification, header_verification)):
        raise ValueError("inspect/export source anchors differ")
    inspection_source = inspection_source.replace(report, "").replace(
        alias_verification, "        put(w,ALIAS_VERIFIED,1)\n" + alias_verification).replace(
        header_verification, "        put(w,HEADER_BOUND,1)\n" + header_verification)
    constants = {
        "ALIAS_VERIFIED": 1496, "OUTPUT_READY": 1504, "OUTPUT_DEV": 1512, "OUTPUT_INO": 1520,
        "MARKER_KIND": 1528, "MARKER_BYTES": 1536, "ALIAS_BYTES": 1544, "ARCHIVE_BYTES": 1552,
        "COMPARE_MODE": 1560, "SECTION": 1568, "SECTION_OFFSET": 1576, "BUNDLE_OFFSET": 1584,
        "CHUNK_BUFFER": 1592, "CHUNK_SIZE": 1600, "CHUNK_DONE": 1608, "HEADER_BOUND": 1616,
        "BUNDLE_HEADER": 3072, "BUNDLE_HEADER_SIZE": 256, "VERIFY_BUFFER": 8192,
        "MAX_AUDIT": 64 * 1024 * 1024, "MAX_MARKER": 1024 * 1024,
    }
    return [path.read_text(), inspection_source], constants, path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inspect", action="store_true", help="author the read-only intent diagnostic")
    modes.add_argument("--export", action="store_true", help="author the sealed offline evidence exporter")
    modes.add_argument("--persist", action="store_true", help="author the durable custody publisher")
    args = parser.parse_args()
    support_path = ROOT / "authoring/public_publication_v1/source_support.py"
    audit = ROOT / "authoring/jobs_audit_event"
    seed = ROOT / "native/directory_errno.hepta"
    author_path = audit / "author_append.py"
    event_path = audit / "event.pseudo"
    recovery_path = HERE / "recovery.pseudo"
    support = load("recovery_support", support_path)
    author = load("recovery_literals", author_path)
    nodes = functions(event_path)
    buffer_sources = (
        nodes["read64"].replace("def read64", "def get"),
        nodes["read64"].replace("def read64", "def read_input"),
        nodes["put"],
    )
    common_sources = (*buffer_sources,
        author.literal("name_audit", b"audit\0"),
        author.literal("name_sink", b"events.jsonl\0"),
        author.literal("name_snapshot", b".events-recovery-v1-"),
        author.literal("name_active", b".hia-intent.active\0"),
    )
    request, response, target = "HIARRQ01", "HIARRW01", "jobs_audit_recovery"
    inputs = (support_path, author_path, event_path, seed, recovery_path, Path(__file__), HERE / "kernel.S")
    constants = {"CLEAN": 0, "RECOVERED": 1, "REFUSE": 2, "PREPARED": 3, "UNKNOWN": 4,
                 "EFFECT": 16, "AGAIN": 17, "SIGN": 1 << 63,
                 "NEG2": (1 << 64) - 2, "NEG4": (1 << 64) - 4}
    extra = {}
    if args.persist:
        path = HERE / "persist_evidence.pseudo"
        inspection_path = HERE / "inspect_intent.pseudo"
        primitives = functions(recovery_path)
        inspection = functions(inspection_path)
        sources = [path.read_text(), *(primitives[name] for name in (
            "effect", "descriptor_stat", "bad_fd", "window", "same_identity",
            "begin_read", "read_call", "read_progress",
        )), *(inspection[name] for name in ("same_bytes", "same_stat"))]
        common_sources = buffer_sources
        request, response, target = "HIAEFW01", "HIAEPW01", "jobs_audit_persist"
        constants.update(
            BUNDLE_MAGIC=support.WORD("HIAEVA01"), MAX_AUDIT=64 * 1024 * 1024,
            MAX_MARKER=1024 * 1024, TOTAL=144, DEST=40, DIRECTORY_FD=32, REUSE=152, LIMIT=160,
            OFFSET=168, COUNT=176, COPY=184, WRITTEN=192, VERIFIED=200,
            DIRECTORY_STAT=512, DEST_STAT=656, VERIFIED_STAT=800, CHECK_STAT=944,
            RENAMED_STAT=1088, SOURCE_BUFFER=4096, DEST_BUFFER=8192,
            FINAL_NAME=256, PENDING_NAME=288, CURRENT_DIRECTORY=304,
            READ_ONLY=657408, READ_WRITE=657410, CREATE_EXCLUSIVE=657602, OPEN_DIRECTORY=720896,
            EXISTS=(1 << 64) - 17,
        )
        inputs += (path, inspection_path, HERE / "persist_effect.S")
    elif args.inspect or args.export:
        sources, inspection, extra_inputs, (common_name, common_bytes) = inspector(args.hepta, author.literal)
        request, response, target = "HIAIRQ01", "HIAIRW01", "jobs_audit_inspection"
        constants.update(inspection, JOURNAL=support.WORD("HIAAI001"))
        inputs += extra_inputs
        extra[common_name] = support.identity(common_bytes)
        if args.export:
            prefix, extension, export_input = exporter(sources[0])
            sources = [*prefix, *sources[1:]]
            constants.update(extension, BUNDLE_MAGIC=support.WORD("HIAEVA01"))
            request, response, target = "HIAEFQ01", "HIAEFW01", "jobs_audit_export"
            inputs += (export_input,)
    else:
        sources = [recovery_path.read_text()]
    pseudo = "\n\n".join((*sources, *common_sources))
    api = support.tools(args.hepta)
    program, names, proof = support.compile_new(api, seed.read_bytes(), {}, pseudo, {
        **constants, "REQUEST": support.WORD(request), "RESPONSE": support.WORD(response),
    }, f"runtime_{target}")
    provenance = {
        "schema": "hepta.runtime.jobs-audit-recovery-author.v1", "names": names, **proof,
        "source_inputs": {str(path.relative_to(ROOT)): support.identity(path.read_bytes()) for path in inputs},
        "production_activated": False,
    }
    args.output.mkdir(mode=0o700)
    if extra:
        provenance["hepta_inputs"] = extra
    (args.output / f"{target}.hepta").write_bytes(program)
    (args.output / "AUTHOR.json").write_bytes(support.ENCODE(provenance))
    print(json.dumps(proof, sort_keys=True))

if __name__ == "__main__":
    main()
