# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check captured finite native Read component reports as pure data.

The caller supplies an already validated frozen v2 subject and exact report
bytes from its owned capture. This module opens no paths, creates no process,
grants no launch/lease authority and promotes none of the original false scope
flags. Producer Git authenticity, filesystem custody, complete installed
bytes/capsule validation and the current execution remain separate obligations.
"""
import base64 as _nre_base64
import hashlib as _nre_hashlib
import json as _nre_json

_NRE_MAX_REPORT = 16 << 20
_NRE_KEYS = ("installation", "capsule", "ordinary_read")
_NRE_SCHEMAS = {
    "installation": "hepta.hia.c245-word-read-set-install-development.v1",
    "capsule": "hepta.hia.c245-native-word-read-capsule.v1",
    "ordinary_read": "hepta.hia.c245-word-read-worker-development.v1",
}
_NRE_PROFILES = {
    "installation": "c245-native-word-read-set-install-development-v1",
    "capsule": "c245-native-word-read-capsule-development-v1",
    "ordinary_read": "c245-native-word-read-worker-development-v1",
}
_NRE_ROLES = (
    "hia-worker-admit", "hia-worker-journal-call", "hia-agent-worker-arguments",
    "hia-agent-mcp-input-schema", "hia-agent-journal-read-workflow", "hia-agent-journal",
    "hia-agent-read-carrier", "hia-agent-store", "hia-agent-store-ready",
    "hia-agent-read-effect", "hia-agent-read-request", "hia-agent-read-page",
    "hia-worker-data", "hia-artifact", "hia-agent-store-unique", "hia-worker-response",
    "hia-agent-mcp-response-schema", "hia-agent-journal-cost", "hia-worker-terminal",
)
_NRE_FILES = tuple(sorted(set(_NRE_ROLES) | {
    "hia-agent-batch-commit", "hia-agent-read-launcher", "hia-agent-store-init",
    "hia-sqlite-agent-cost-sequence", "module-0.bin", "module-1.bin", "module-2.bin", "module-3.bin",
}))
_NRE_SCOPE_FALSE = (
    "cold_qualified", "final_release_pair_qualified", "installed_worker_qualified",
    "ordinary_mcp_worker_qualified", "release_or_recovery_qualified",
    "subject_publication_authorized", "whole_worker_release_qualified",
)
_NRE_DOMAIN_KEYS = ("backend_sha256", "catalog_sha256", "native_helpers_sha256", "worker_sha256")
_NRE_OWNER_SOURCE = "tools/hia_selfhost_process_owner.py"
_NRE_PREFIX = "experiments/hia_native_worker_read_c245_v1/"

# A complete schema triple selects one reviewed business-source domain.
# Catalog/B3 retain their existing contract and captured-material checks.
_NRE_DOMAINS = ({'name': 'c245',
  'schemas': {'installation': 'hepta.hia.c245-word-read-set-install-development.v1',
              'capsule': 'hepta.hia.c245-native-word-read-capsule.v1',
              'ordinary_read': 'hepta.hia.c245-word-read-worker-development.v1'},
  'profiles': {'installation': 'c245-native-word-read-set-install-development-v1',
               'capsule': 'c245-native-word-read-capsule-development-v1',
               'ordinary_read': 'c245-native-word-read-worker-development-v1'},
  'prefix': 'experiments/hia_native_worker_read_c245_v1/',
  'source_files': 4396,
  'source': {'core': {'commit': 'c245535dbccdc304c5076f36157d069c8d9952cf',
                      'tree': '8ac44bc4ca4cffba97bae50fc0190a9b3bfaa3ac'},
             'core_snapshot': {'bytes': 738699,
                               'sha256': '1caa84202467efde6e876d5fe3847ac5f0dc9f42cdef378b0e6f33a956116291'},
             'source_profiles': {'artifact': {'commit': '465c8fef592ab19ceb5cc4c3dd5a135b5fcf69e6',
                                              'tree': '89a4746a4148c9d766c86fc7d752a8cc04a9d8af'},
                                 'business': {'commit': '1c9de0dd077c404d4e1d31ba012d41569ae504d2',
                                              'tree': 'cec0780a75dd08e0e66c0f633b3b2991942420e5'},
                                 'carrier': {'commit': '465c8fef592ab19ceb5cc4c3dd5a135b5fcf69e6',
                                             'tree': '89a4746a4148c9d766c86fc7d752a8cc04a9d8af'},
                                 'launcher': {'commit': '57d4dae7d874cc095a3a786f4e41c61f6ddfa98e',
                                              'tree': '15fc3ef32307d49eeffe817f842b7b0e7c767d65'},
                                 'request': {'commit': '8ba0b294f75415a160ab7dfd623f2f5398d9e28a',
                                             'tree': '049c50c198549be4ea7924f6d9468d66ec10da44'},
                                 'store': {'commit': '029e4d3af1c75b5b24e3f7898e78f39fe1818b26',
                                           'tree': '0cce632338474bf7162810a52072d62d814dabda'}}}},
 {'name': 'core82624',
  'schemas': {'installation': 'hepta.hia.core82624-word-read-set-install-development.v1',
              'capsule': 'hepta.hia.core82624-native-word-read-capsule.v1',
              'ordinary_read': 'hepta.hia.core82624-word-read-worker-development.v1'},
  'profiles': {'installation': 'core82624-native-word-read-set-install-development-v1',
               'capsule': 'core82624-native-word-read-capsule-development-v1',
               'ordinary_read': 'core82624-native-word-read-worker-development-v1'},
  'prefix': 'experiments/hia_native_worker_read_82624_v1/',
  'source_files': 4650,
  'source': {'core': {'commit': '82624c4070a947982595e49b49d1a428675f6dd0',
                      'tree': 'd1ad8a28295df6368492e01a6e08bb251c6fe998'},
             'core_snapshot': {'bytes': 788011,
                               'sha256': '624a42ff4f5e29836628f198a008e314c5d16b8503e941f418e6ecd15250760c'},
             'source_profiles': {'artifact': {'commit': 'dd414ac33e2d2461da93e7da83f19711899731a8',
                                              'tree': '466df4afd3e66ba4c31be3fe180c4c3d61a88dba'},
                                 'business': {'commit': '8602d05305aeabbf35fc09b37a60ab1278262a18',
                                              'tree': '4870551ce7027427c9b14b52c6ed277684c894ba'},
                                 'carrier': {'commit': 'dd414ac33e2d2461da93e7da83f19711899731a8',
                                             'tree': '466df4afd3e66ba4c31be3fe180c4c3d61a88dba'},
                                 'launcher': {'commit': 'cecbfa8e0200979c5e14d5515ca597df6f4fec66',
                                              'tree': '28a98612d97135204f8331bec08262c843544e83'},
                                 'request': {'commit': 'be1034f2eec1097b224a3450b2e6236c25cf0cd3',
                                             'tree': '29762a02bd7d74723dbc6544ffc236148709a8dd'},
                                 'store': {'commit': '95edccf1cd7c0ee8a09e188ae600327fb539632d',
                                           'tree': 'e844f60e63782c52010317e702b7fc8bd9926534'}}}})
_NRE_CALL_CASES = (
    ("store-initialize", "hia-agent-store-init", "init"),
    ("artifact-put-text", "hia-artifact", "put"),
    ("artifact-get-text", "hia-artifact", "get"),
    ("artifact-put-binary", "hia-artifact", "put"),
    ("artifact-get-binary", "hia-artifact", "get"),
    ("store-seed-artifacts", "hia-agent-store", "store"),
    ("store-reopen-artifacts", "hia-agent-store", "store"),
    ("read-text-first", "hia-agent-read-launcher", "read"),
    ("read-text-reopen", "hia-agent-read-launcher", "read"),
    ("read-text-page-1", "hia-agent-read-launcher", "read"),
    ("read-text-page-2", "hia-agent-read-launcher", "read"),
    ("read-binary", "hia-agent-read-launcher", "read"),
    ("resource-read", "hia-agent-read-launcher", "read"),
    ("read-missing-artifact", "hia-agent-read-launcher", "read"),
    ("capsule-mismatch", "hia-agent-read-launcher", "read"),
    ("store-after-worker", "hia-agent-store", "store"),
)
_NRE_CONTROL_NAMES = (
    "native-store-initialized", "native-artifacts-published-and-committed",
    "same-request-fresh-process", "cursor-recovered-by-fresh-processes",
    "binary-page", "resource-uri-read", "missing-artifact-rejected",
    "capsule-pin-refusal-before-state-effects",
)


class NativeReadEvidenceRefused(ValueError):
    """The captured component evidence is incomplete, inconsistent or stale."""


def _nre_need(condition, message):
    if not condition:
        raise NativeReadEvidenceRefused("native Read component evidence: " + message)


def _nre_encode(value, lf=False):
    raw = _nre_json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    return raw + b"\n" if lf else raw


def _nre_same(actual, expected, message):
    # JSON representations distinguish true/1 and 1/1.0, unlike Python ==.
    _nre_need(_nre_encode(actual) == _nre_encode(expected), message)


def _nre_integer(value, minimum=0, maximum=(1 << 63) - 1):
    _nre_need(type(value) is int and minimum <= value <= maximum, "bounded integer required")
    return value


def _nre_hex(value, size=64):
    _nre_need(type(value) is str and len(value) == size
              and all(c in "0123456789abcdef" for c in value)
              and value != "0" * size, "exact nonzero lowercase identity required")
    return value


def _nre_pin(value, maximum=_NRE_MAX_REPORT, nonempty=False):
    _nre_need(type(value) is dict and set(value) == {"bytes", "sha256"}, "closed byte pin required")
    _nre_integer(value["bytes"], int(nonempty), maximum)
    _nre_hex(value["sha256"])
    return value


def _nre_project_pin(value, maximum=_NRE_MAX_REPORT, nonempty=True):
    _nre_need(type(value) is dict, "byte-pinned object required")
    return _nre_pin({"bytes": value["bytes"], "sha256": value["sha256"]}, maximum, nonempty)


def _nre_bytes(raw):
    return {"bytes": len(raw), "sha256": _nre_hashlib.sha256(raw).hexdigest()}


def _nre_git(value):
    _nre_need(type(value) is dict and set(value) == {"commit", "tree"}, "closed Git identity required")
    for item in value.values():
        _nre_hex(item, 40)
    return value


def _nre_flags(value, names, expected=True):
    for name in names:
        _nre_need(value.get(name) is expected, name + " is not the original boolean observation")


def _nre_parse(raw):
    _nre_need(type(raw) is bytes and 0 < len(raw) <= _NRE_MAX_REPORT, "bounded original bytes required")
    def unique(pairs):
        out = {}
        for key, value in pairs:
            _nre_need(key not in out, "duplicate report field")
            out[key] = value
        return out
    def constant(_):
        raise NativeReadEvidenceRefused("nonfinite report number")
    value = _nre_json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)
    _nre_need(type(value) is dict, "report must be an object")
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        _nre_need(depth <= 64 and count <= 100000, "report structure bound exceeded")
        if type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    return value


def _nre_owner(owner, implementation, identities):
    _nre_need(type(owner) is dict, "original owner missing")
    for field, expected in {"schema": "hepta.hia.selfhost-process-owner.v1",
                            "status": "OWNED_PROCESS_COMPLETED", "platform": "linux",
                            "qualification_seconds": 20, "cleanup_seconds": 3,
                            "returncode": 0, "supervisor_returncode": 0}.items():
        _nre_same(owner[field], expected, "original owner " + field + " differs")
    _nre_flags(owner, ("qualification_started", "exit_observed_before_deadline", "subreaper_enabled"))
    _nre_flags(owner, ("timed_out", "event_overflow", "historical_descendant_inventory_complete"), False)
    _nre_same(owner["interrupted_signals"], [], "owner was interrupted")
    _nre_same(owner["implementation_sha256"], implementation, "owner implementation differs from captured source")
    _nre_hex(owner["request_sha256"])
    _nre_hex(owner["receipt_sha256"])
    original = {k: v for k, v in owner.items() if k not in ("receipt_sha256", "supervisor_returncode")}
    raw = _nre_encode(original, lf=True)
    _nre_same(_nre_bytes(raw)["sha256"], owner["receipt_sha256"], "embedded owner differs from original receipt bytes")
    pid = _nre_integer(owner["qualification_pid"], 1)
    supervisor = _nre_integer(owner["supervisor_pid"], 1)
    parent = _nre_integer(owner["parent_pid"], 1)
    _nre_need(len({pid, supervisor, parent}) == 3, "owner PID identities collide")
    seen = owner["direct_and_adopted_children"]
    _nre_need(type(seen) is list and len(seen) == 1, "original finite owner inventory differs")
    birth = seen[0]
    ticks = _nre_integer(birth["start_ticks"], 1)
    _nre_same(birth, {"pid": pid, "ppid": supervisor, "pgid": supervisor,
                      "sid": supervisor, "start_ticks": ticks}, "original child birth differs")
    identity = (supervisor, pid, ticks)
    _nre_need(identity not in identities, "one owner was reused as independent calls")
    identities.add(identity)
    events = owner["events"]
    _nre_need(type(events) is list and len(events) == 4, "original owner event sequence differs")
    _nre_same([event["kind"] for event in events], ["qualification_started", "owned_child_observed",
              "qualification_exit_observed", "owned_child_reaped"], "owner event order differs")
    times = [_nre_integer(event["monotonic_ns"], 1) for event in events]
    _nre_need(times == sorted(times) and times[2] - times[0] <= 20_000_000_000,
              "original child exit missed the original 20-second deadline")
    _nre_same(events[0], {"kind": "qualification_started", "monotonic_ns": times[0], "pid": pid}, "start identity differs")
    _nre_same(events[1], {"kind": "owned_child_observed", "monotonic_ns": times[1], **birth}, "birth event differs")
    _nre_same(events[2], {"kind": "qualification_exit_observed", "monotonic_ns": times[2],
                         "pid": pid, "si_code": 1, "si_status": 0}, "original exit differs")
    _nre_same(events[3], {"kind": "owned_child_reaped", "monotonic_ns": times[3], "pid": pid,
                         "start_ticks": ticks, "returncode": 0}, "original reap differs")
    cleanup = owner["cleanup"]
    _nre_flags(cleanup, ("attempted", "complete", "leader_reaped", "observed_echild"))
    _nre_flags(cleanup, ("deadline_exceeded",), False)
    _nre_same(cleanup["errors"], [], "owner cleanup errors remain")
    _nre_same(cleanup["remaining_direct_children"], [], "owner children remain")
    start = _nre_integer(cleanup["started_ns"], 1)
    elapsed = _nre_integer(cleanup["elapsed_ns"], 0, 3_000_000_000)
    _nre_need(times[2] <= start <= times[3] <= start + elapsed,
              "original reap does not belong to bounded cleanup")
    return _nre_bytes(raw)


def _nre_evidence_domain(subject):
    schemas = {kind: subject["evidence"][kind]["schema"] for kind in _NRE_KEYS}
    matches = [domain for domain in _NRE_DOMAINS
               if _nre_encode(schemas) == _nre_encode(domain["schemas"])]
    _nre_need(len(matches) == 1,
              "subject evidence schema differs across reviewed domains")
    domain = matches[0]
    source = {key: subject["source"][key] for key in ("core", "core_snapshot", "source_profiles")}
    _nre_same(source, domain["source"], "subject source evidence domain differs")
    return domain


def _nre_common(report, kind, subject, domain):
    _nre_same(report["schema"], domain["schemas"][kind], "component schema differs")
    _nre_same(report["profile"], domain["profiles"][kind], "component profile differs")
    _nre_flags(report, ("passed", "source_after"))
    _nre_flags(report, _NRE_SCOPE_FALSE, False)
    _nre_same(report["cleanup_errors"], [], "component cleanup errors remain")
    _nre_same(_nre_git(report["core"]), subject["source"]["core"], "component Core differs")
    _nre_same(_nre_pin(report["complete_core_snapshot"], 8 << 20, True),
              subject["source"]["core_snapshot"], "complete Core snapshot differs")
    _nre_integer(report["complete_core_source_files"], 1, 100000)
    _nre_same(report["complete_core_source_files"], domain["source_files"],
              "component source file counts differ from the selected evidence domain")
    _nre_same(_nre_pin(report["catalog"], 1 << 20, True), subject["source"]["catalog"], "catalog differs")
    loaded = report["loaded_sources" if kind == "capsule" else "loaded_repository_sources"]
    authors = report["driver_sources" if kind == "capsule" else "author_sources"]
    _nre_need(type(loaded) is dict and 0 < len(loaded) <= 256
              and type(authors) is dict and 0 < len(authors) <= 256, "source closure is missing or unbounded")
    for group in (loaded, authors):
        for path, value in group.items():
            _nre_need(type(path) is str and path and len(path) <= 4095
                      and not path.startswith("/") and all(p not in ("", ".", "..") for p in path.split("/")),
                      "noncanonical source member")
            _nre_pin(value, 16 << 20)
    for path in loaded.keys() & authors.keys():
        _nre_same(loaded[path], authors[path], "loaded author changed")
    expected = {"installation": "install_word_read_set.py", "capsule": "build_word_capsule.py",
                "ordinary_read": "qualify_word_read_worker.py"}[kind]
    _nre_same(authors[domain["prefix"] + expected], loaded[domain["prefix"] + expected], "actual component author missing")
    return loaded, authors


def _nre_inventory(subject):
    for field, expected in (("format", "HIASET01"), ("members", 27), ("volumes", 1)):
        _nre_same(subject["collection"][field], expected, "closed collection shape differs")
    inventory = subject["installation"]["inventory"]
    _nre_same(inventory["directories"], [{"path": "", "mode": 0o500}], "flat installation directory differs")
    files = inventory["files"]
    _nre_need(type(files) is list and len(files) == 27, "complete 27-file subject required")
    _nre_same([row["path"] for row in files], list(_NRE_FILES), "physical member closure differs")
    for row in files:
        _nre_same(row["mode"], 0o400 if row["path"].startswith("module-") else 0o500, "member mode differs")
        _nre_project_pin(row, 8 << 20)
    _nre_same(subject["installation"]["inventory_sha256"],
              _nre_bytes(_nre_encode(inventory, lf=True))["sha256"], "subject inventory digest differs")
    table = {row["path"]: row for row in files}
    _nre_same(subject["installation"]["launcher"], table["hia-agent-read-launcher"], "launcher row differs")
    roles = subject["roles"]
    _nre_need(type(roles) is list and len(roles) == 19, "complete 19-role subject required")
    for ordinal, (row, name) in enumerate(zip(roles, _NRE_ROLES), 1):
        _nre_same(row, {"ordinal": ordinal, "name": name, **_nre_project_pin(table[name])}, "role byte identity differs")
    return table


def _nre_original_member_rows(rows, table):
    _nre_need(type(rows) is dict and set(rows) == set(_NRE_FILES), "original 27-file capture differs")
    for name, expected in table.items():
        row = rows[name]
        _nre_same(_nre_pin(row["image"], 8 << 20, True), _nre_project_pin(expected), "captured member bytes differ")
        identity = row["identity"]
        _nre_same(identity["parents"], [], "captured installation is not flat")
        leaf, root = identity["file"], identity["root"]
        _nre_need(type(leaf) is list and len(leaf) == 9 and type(root) is list and len(root) == 9,
                  "original FD metadata missing")
        for value in leaf + root:
            _nre_integer(value)
        _nre_need(leaf[1] > 0 and root[1] > 0 and leaf[0] == root[0], "member volume identity differs")
        _nre_same(leaf[2], 0o100000 | expected["mode"], "original regular-file mode differs")
        _nre_same(root[2], 0o040500, "original immutable root mode differs")
        _nre_same(leaf[3:5], root[3:5], "original owner differs from installation")
        _nre_same(leaf[5], 1, "original member is not single-linked")
        _nre_same(leaf[6], expected["bytes"], "original FD extent differs")


def _nre_installation(report, subject, table, implementation, identities):
    _nre_same(report["phase"], "completed", "installation did not complete")
    _nre_same(report["budgets"], {"CPU_seconds": 10, "address_bytes": 2 << 30,
              "cleanup_seconds": 3, "output_bytes": 32 << 20, "wall_seconds": 20}, "original install budgets differ")
    _nre_flags(report, ("copied_outputs_after", "installed_collection_byte_exact", "installed_outputs_after", "original_inputs_after"))
    _nre_flags(report, ("capsule_issued", "generic_install_receipt_relabelled", "native_subject_issued", "ordinary_worker_invoked"), False)
    for key, expected in (("completed_native_operations", 4), ("native_target_entries", 4), ("physical_files", 27)):
        _nre_same(report[key], expected, "installation count differs")
    _nre_same(report["role_names"], list(_NRE_ROLES), "installed logical roles differ")
    collection = _nre_project_pin(subject["collection"], 64 << 20)
    _nre_same(_nre_pin(report["collection"], 64 << 20, True), collection, "installation collection differs")
    _nre_same(report["payload_bytes"], sum(row["bytes"] for row in table.values()), "installation payload extent differs")
    _nre_original_member_rows(report["source_members"], table)
    _nre_original_member_rows(report["installed_members"], table)
    _nre_pin(report["physical_manifest"], 1 << 20, True)
    _nre_need(type(report["installed_root"]) is str
              and report["installed_root"].endswith("/" + collection["sha256"]), "original installed collection locator differs")
    calls = report["native_calls"]
    _nre_need(type(calls) is list and len(calls) == 4, "four original installation operations required")
    _nre_same([row["phase"] for row in calls], ["source-pack", "install", "verify", "installed-pack"], "installation operation order differs")
    empty = _nre_bytes(b"")
    for index, call in enumerate(calls):
        _nre_flags(call, ("passed",))
        owner_pin = _nre_owner(call["owner"], implementation, identities)
        files = call["files"]
        _nre_same(sorted(files), sorted(("entry-ready.json", "input.bin", "owner.json", "owner.json.request.json",
                  "program", "request.json", "stderr.bin", "stdout.bin")), "installation original file manifest differs")
        for name, row in files.items():
            _nre_need(type(row) is dict and set(row) == {"mode", "pin"}, "closed installation file observation required")
            mode = "0500" if name == "program" else "0400" if name in ("entry-ready.json", "input.bin", "request.json") else "0600"
            _nre_same(row["mode"], mode, "installation evidence mode differs")
            _nre_pin(row["pin"], 64 << 20)
        for field, name in (("program", "program"), ("input", "input.bin"), ("request", "request.json"),
                            ("stdout", "stdout.bin"), ("stderr", "stderr.bin")):
            _nre_same(call[field], files[name]["pin"], "installation complete stream pin differs")
        _nre_same(owner_pin, files["owner.json"]["pin"], "installation original owner pin differs")
        _nre_same(call["owner"]["request_sha256"], files["owner.json.request.json"]["pin"]["sha256"], "installation owner request pin differs")
        if index in (0, 3):
            _nre_same(call["input"], empty, "packer input is not empty")
            _nre_same(call["stdout"], collection, "original packer did not produce exact collection")
            _nre_same(call["stderr"], _nre_bytes((collection["sha256"] + "\n").encode()), "original packer digest stream differs")
        else:
            _nre_same(call["input"], collection, "installer did not consume original collection")
            _nre_same(call["stderr"], empty, "installer stderr differs")
            receipt = report["install_receipt" if index == 1 else "verify_receipt"]
            expected = {"schema": "hepta.hia.release-set-install.v1", "sha256": collection["sha256"],
                        "files": 27, "bytes": collection["bytes"], "published": index == 1, "volumes": 1}
            _nre_same(receipt, expected, "original native installation receipt differs")
            # The original native formatter emits these six fields in this order.
            stdout = _nre_json.dumps(expected, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            _nre_same(call["stdout"], _nre_bytes(stdout), "original install/verify receipt stream differs")
    _nre_same(calls[0]["program"], calls[3]["program"], "original/repack tool changed")
    _nre_same(calls[1]["program"], calls[2]["program"], "install/verify tool changed")


def _nre_capsule(report, subject, table, implementation, identities):
    _nre_flags(report, ("all_19_role_images_authenticated", "all_27_physical_files_bound_by_collection",
                        "capsule_issued", "mappings_closed", "original_outputs_reconciled_after_ECHILD"))
    _nre_flags(report, ("complete_role_set_loaded", "python_installation_identity_used"), False)
    for key, value in (("qualification_seconds", 20), ("cleanup_seconds", 3),
                       ("native_positive_calls", 20), ("native_refusal_calls", 11)):
        _nre_same(report[key], value, "capsule original budget/count differs")
    _nre_owner(report["owner"], implementation, identities)
    _nre_same(report["identity_bindings"], subject["identity"], "capsule identity domains differ")
    _nre_same(report["release_set"], _nre_project_pin(subject["collection"], 64 << 20), "capsule collection differs")
    capsule = _nre_project_pin(subject["capsule"], 1 << 20)
    _nre_same(report["products"], {"capsule.bin": capsule,
              "native-identity.json": _nre_project_pin(subject["native_identity"], 65536)}, "capsule/identity product differs")
    _nre_pin(report["native_result"], _NRE_MAX_REPORT, True)
    preflight = report["source_import_preflight"]
    _nre_flags(preflight, ("passed", "source_after"))
    _nre_flags(preflight, _NRE_SCOPE_FALSE, False)
    for field in ("core", "catalog", "complete_core_source_files", "profile"):
        _nre_same(preflight[field], report[field], "capsule preflight differs")
    _nre_same(preflight["schema"], report["schema"] + ".preflight", "capsule preflight schema differs")
    _nre_same(preflight["physical_files"], 27, "capsule physical closure differs")
    _nre_same(preflight["native_target_entries"], 0, "preflight claims execution")
    _nre_same(preflight["role_names"], list(_NRE_ROLES), "capsule role preflight differs")
    calls = report["native_calls"]
    _nre_need(type(calls) is list and len(calls) == 31, "original 31 capsule calls required")
    row_keys = {"code_unchanged", "digest_written", "expected_returncode", "extent", "guards_unchanged",
                "input", "input_unchanged", "name", "operation", "ordinal", "output_flags_unchanged",
                "returncode", "selected_sha256"}
    for row in calls:
        _nre_need(type(row) is dict and set(row) == row_keys, "capsule call fields differ")
        _nre_flags(row, ("code_unchanged", "guards_unchanged", "input_unchanged", "output_flags_unchanged"))
        _nre_pin(row["input"], 8 << 20, True)
        _nre_hex(row["selected_sha256"])
    positive = [("capsule", 1, 0, capsule)] + [
        ("role-" + name, 2, ordinal, _nre_project_pin(table[name]))
        for ordinal, name in enumerate(_NRE_ROLES, 1)]
    for row, (name, operation, ordinal, pinned) in zip(calls[:20], positive):
        for field, expected in {"name": name, "operation": operation, "ordinal": ordinal,
                                "input": pinned, "extent": pinned["bytes"],
                                "selected_sha256": pinned["sha256"], "digest_written": True,
                                "expected_returncode": 1, "returncode": 1}.items():
            _nre_same(row[field], expected, "capsule positive " + field + " differs")
    first = _nre_project_pin(table[_NRE_ROLES[0]])
    negatives = (
        ("capsule-digest-differs", 1, 0, capsule, True, "digest"),
        ("role-digest-differs", 2, 1, first, True, "digest"),
        ("role-count", 1, 0, capsule, False, "structure"),
        ("helpers-presence", 1, 0, capsule, False, "structure"),
        ("decimal-limit", 1, 0, capsule, False, "structure"),
        ("role-order", 1, 0, capsule, False, "structure"),
        ("unknown-operation", 3, 1, first, False, "same"),
        ("zero-role", 2, 0, first, False, "same"),
        ("out-of-range-role", 2, 20, first, False, "same"),
        ("elf-class", 2, 1, first, False, "structure"),
        ("input-extent", 2, 1, first, False, "extent"),
    )
    for row, (name, operation, ordinal, pinned, written, change) in zip(calls[20:], negatives):
        for field, expected in {"name": name, "operation": operation, "ordinal": ordinal,
                                "extent": pinned["bytes"] + int(change == "extent"),
                                "digest_written": written, "expected_returncode": 0, "returncode": 0}.items():
            _nre_same(row[field], expected, "capsule refusal " + field + " differs")
        if change == "structure":
            _nre_same(row["input"]["bytes"], pinned["bytes"], "capsule malformed extent differs")
            _nre_need(row["input"]["sha256"] != pinned["sha256"], "capsule malformed case did not change input")
        else:
            _nre_same(row["input"], pinned, "capsule refusal input differs")
        selected = row["input"]["sha256"]
        if change == "digest":
            selected = format(int(selected[:2], 16) ^ 1, "02x") + selected[2:]
        _nre_same(row["selected_sha256"], selected, "capsule refusal selected digest differs")


def _nre_content(result, expected_artifact, encoding):
    _nre_need(type(result) is dict and set(result) == {"artifact", "content", "encoding", "next_cursor"}, "read page shape differs")
    _nre_same(result["artifact"], expected_artifact, "read page artifact differs")
    _nre_same(result["encoding"], encoding, "read page encoding differs")
    _nre_need(type(result["content"]) is str, "read content is not text")
    if encoding == "utf8":
        return result["content"].encode("utf-8")
    return _nre_base64.b64decode(result["content"], validate=True)


def _nre_ordinary(report, subject, table, implementation, identities, reports, pins, domain):
    _nre_same(report["phase"], "completed", "ordinary component did not complete")
    _nre_same(report["budgets"], {"CPU_seconds": 10, "address_bytes": 2 << 30,
              "cleanup_seconds": 3, "file_bytes": 67_112_960, "native_process_seconds": 3,
              "output_bytes": 8 << 20, "wall_seconds": 20}, "ordinary original resource budgets differ")
    _nre_flags(report, ("artifact_reopen_component_passed", "complete_role_set_selected", "cursor_reopen_component_passed",
                        "finite_read_component_passed", "native_store_ready_observed", "native_worker_stdio_invoked",
                        "original_installed_outputs_after"))
    _nre_flags(report, ("python_store_used", "python_worker_used", "runtime_provider_integrated", "subject_issued"), False)
    _nre_same(report["completed_controls"], 8, "ordinary control count differs")
    _nre_same(report["completed_native_processes"], 16, "ordinary process count differs")
    for key, subject_key, bound in (("capsule", "capsule", 1 << 20),
                                     ("native_identity", "native_identity", 65536),
                                     ("release_set", "collection", 64 << 20)):
        _nre_same(report[key], _nre_project_pin(subject[subject_key], bound), "ordinary " + key + " differs")
    _nre_same(report["identity_bindings"], subject["identity"], "ordinary four identity domains differ")
    _nre_same(report["installed_root"], reports["installation"]["installed_root"], "ordinary tested another original installation")
    _nre_hex(report["operator_profile_sha256"])
    components = report["original_components"]
    _nre_need(type(components) is dict and set(components) == {"read_set", "capsule"}, "ordinary original component links differ")
    for local, kind in (("read_set", "installation"), ("capsule", "capsule")):
        _nre_same(components[local], {**subject["evidence"][kind]["producer"],
                  "profile": domain["profiles"][kind], "schema": domain["schemas"][kind],
                  "report": pins[kind]}, "ordinary component producer/report differs from frozen subject")
    calls = report["native_calls"]
    _nre_need(type(calls) is list and len(calls) == 16, "sixteen original ordinary processes required")
    empty = _nre_bytes(b"")
    for index, (call, expected) in enumerate(zip(calls, _NRE_CALL_CASES)):
        _nre_same([call["case"], call["tool"], call["mode"]], list(expected), "ordinary call order or tool differs")
        _nre_flags(call, ("passed", "original_after_ECHILD", "pipe_boundary_observed"))
        _nre_same(call["native_returncode"], 4 if index == 14 else 0, "ordinary native returncode differs")
        _nre_same(call["program"], _nre_project_pin(table[call["tool"]]), "ordinary executed image differs from installed member")
        for stream, maximum in (("input", 512 << 10), ("request", 1 << 20), ("stdout", 8 << 20), ("stderr", 65536)):
            _nre_pin(call[stream], maximum)
        owner_pin = _nre_owner(call["owner"], implementation, identities)
        files = call["files"]
        _nre_same(sorted(files), sorted(("entry-ready.json", "native-process.json", "native.stderr.bin", "native.stdout.bin",
                  "owner.json", "owner.json.request.json", "owner.stderr.bin", "owner.stdout.bin", "request.json")),
                  "ordinary original evidence manifest differs")
        for value in files.values():
            _nre_pin(value, 8 << 20)
        for field, name in (("request", "request.json"), ("stdout", "native.stdout.bin"), ("stderr", "native.stderr.bin")):
            _nre_same(call[field], files[name], "ordinary complete stream pin differs")
        _nre_same(files["owner.json"], owner_pin, "ordinary embedded owner bytes differ")
        _nre_same(call["owner"]["request_sha256"], files["owner.json.request.json"]["sha256"], "ordinary owner request differs")
        _nre_same(files["owner.stdout.bin"], empty, "ordinary owner stdout differs")
        _nre_same(files["owner.stderr.bin"], empty, "ordinary owner stderr differs")
        if index != 14:
            _nre_same(call["stderr"], empty, "ordinary native stderr differs")
        if 7 <= index <= 13:
            terminal = call["terminal"]
            _nre_need(type(terminal) is dict and set(terminal) == set(_NRE_DOMAIN_KEYS) | {
                "complete", "schema", "tool", "profile_sha256", "request_sha256", "response"}, "ordinary terminal shape differs")
            _nre_flags(terminal, ("complete",))
            _nre_same(terminal["schema"], "hia-agent-worker-report-v1", "ordinary terminal schema differs")
            _nre_same(terminal["tool"], "hia_resource_read" if index == 12 else "hia_read", "ordinary terminal tool differs")
            _nre_same(terminal["profile_sha256"], report["operator_profile_sha256"], "ordinary terminal profile differs")
            _nre_hex(terminal["request_sha256"])
            # These original seven terminal streams use canonical UTF-8 plus LF.
            # Bind their retained structured values back to the complete stream.
            _nre_same(_nre_bytes(_nre_encode(terminal, lf=True)), call["stdout"],
                      "ordinary terminal differs from complete native stdout")
            for field in _NRE_DOMAIN_KEYS:
                _nre_same(terminal[field], subject["identity"][field], "ordinary terminal identity differs")
            response = terminal["response"]
            status = "rejected" if index == 13 else "completed"
            _nre_need(type(response) is dict and set(response) == {
                "contract_version", "request_id", "status", "error" if index == 13 else "result"},
                "ordinary response fields differ")
            _nre_same(response["contract_version"], "hepta.hia.agent-native.v1", "ordinary response contract differs")
            _nre_same(response["status"], status, "ordinary response status differs")
            _nre_need(type(response["request_id"]) is str and response["request_id"].startswith("r-"), "ordinary request ID missing")
            _nre_hex(response["request_id"][2:])
        else:
            _nre_need("terminal" not in call, "nonterminal case claims a terminal response")
    for index, rows, commits, queries, ack in ((5, 0, 1, 0, [0, 27, 27, 2]),
                                               (6, 2, 0, 2, [0, 27, 27, 3]),
                                               (15, 2, 0, 2, [0, 27, 27, 3])):
        _nre_same(calls[index]["store"], {"acknowledgements": ack, "artifact_rows": rows,
                  "bytes": calls[index]["stdout"]["bytes"], "commit_receipts": commits,
                  "query_completions": queries, "startup_ready_observed": True}, "native Store initialization/commit/reopen differs")
    controls = report["controls"]
    _nre_need(type(controls) is list and len(controls) == 8, "eight original controls required")
    _nre_same([row["name"] for row in controls], list(_NRE_CONTROL_NAMES), "ordinary control sequence differs")
    for row in controls:
        _nre_flags(row, ("passed",))
    _nre_same(controls[0]["receipt"], calls[0]["stdout"], "native initializer receipt differs")
    artifacts = report["actual_artifacts"]
    _nre_need(type(artifacts) is dict and set(artifacts) == {"text", "binary"}, "original artifacts differ")
    for kind, put_index, get_index in (("text", 1, 2), ("binary", 3, 4)):
        artifact = artifacts[kind]
        _nre_same(artifact, {"id": "native-read-" + kind, "uri": "hia://artifacts/native-read-" + kind,
                            "sha256": calls[get_index]["stdout"]["sha256"]}, "native artifact identity differs")
        _nre_same(calls[put_index]["input"], calls[get_index]["stdout"], "native artifact put/get bytes differ")
    _nre_same(controls[1]["artifacts"], artifacts, "committed artifacts differ")
    _nre_same(controls[1]["actual_rows"], 2, "committed artifact row count differs")
    _nre_flags(controls[2], ("result_bytes_equal", "terminal_bytes_equal"))
    for field in ("input", "stdout", "terminal"):
        _nre_same(calls[7][field], calls[8][field], "fresh same-request replay differs")
    text = b"".join(_nre_content(calls[index]["terminal"]["response"]["result"], artifacts["text"], "utf8")
                    for index in (7, 9, 10))
    _nre_same(_nre_bytes(text), calls[2]["stdout"], "complete reopened cursor bytes differ")
    _nre_same(controls[3]["content"], _nre_bytes(text), "cursor control bytes differ")
    _nre_same(controls[3]["pages"], 3, "original three-page traversal differs")
    for index in (7, 9):
        cursor = calls[index]["terminal"]["response"]["result"]["next_cursor"]
        _nre_need(type(cursor) is str and cursor.startswith("page-"), "next cursor missing")
        _nre_hex(cursor[5:])
    _nre_same(calls[10]["terminal"]["response"]["result"]["next_cursor"], None, "cursor traversal did not terminate")
    for index, control in ((11, 4), (12, 5)):
        result = calls[index]["terminal"]["response"]["result"]
        binary = _nre_content(result, artifacts["binary"], "base64")
        _nre_same(_nre_bytes(binary), calls[4]["stdout"], "binary/resource bytes differ")
        _nre_same(controls[control]["content"], _nre_bytes(binary), "binary/resource control bytes differ")
        _nre_same(result["next_cursor"], None, "binary/resource control did not complete")
    _nre_flags(controls[5], ("public_catalog_tool",), False)
    error = calls[13]["terminal"]["response"]["error"]
    _nre_same(error, {"code": "E_HIA_ARTIFACT_IDENTITY", "details_artifact": None,
                     "message": "artifact reference was not issued in this runtime namespace",
                     "phase": "admission", "retry_action": "correct_input"}, "original missing-artifact refusal differs")
    _nre_same(controls[6]["error"], error, "missing-artifact control differs")
    _nre_same(calls[14]["stdout"], empty, "capsule mismatch produced output")
    _nre_same(calls[14]["stderr"]["bytes"], 28, "original capsule mismatch diagnostic extent differs")
    _nre_same(controls[7]["diagnostic"], calls[14]["stderr"], "capsule refusal diagnostic differs")
    _nre_same(controls[7]["native_returncode"], 4, "capsule refusal returncode differs")


def check_native_read_component_evidence(subject, captured):
    """Return the three checked original byte pins; this is not launch authority.

The ordinary report's original component links must identify the subject's
installation and capsule producers and these exact report bytes. A report does
not contain its own Git commit; authenticity of the subject's producer mapping
is the existing immutable publication/capture boundary, not inferred here.
"""
    try:
        _nre_need(type(subject) is dict and len(_nre_encode(subject)) <= 1 << 20, "bounded frozen subject required")
        _nre_need(type(captured) is dict and set(captured) == set(_NRE_KEYS), "all three captured reports required")
        for key, expected in {"schema": "hepta.hia.worker-release-subject.v2",
                              "profile": "linux-x86_64-native-read-word-operator-snapshot-v2",
                              "selection_kind": "operator-pinned-native-read-v2",
                              "implementation": "native-hia-read", "target": "linux-x86_64-lp64"}.items():
            _nre_same(subject[key], expected, "frozen native subject " + key + " differs")
        _nre_git(subject["source"]["core"])
        _nre_need(type(subject["identity"]) is dict and set(subject["identity"]) == set(_NRE_DOMAIN_KEYS), "four native identity domains required")
        for value in subject["identity"].values():
            _nre_hex(value)
        _nre_same(subject["source"]["catalog"]["sha256"], subject["identity"]["catalog_sha256"], "subject catalog domain differs")
        _nre_same(subject["limits"], {"native_process_seconds": 3, "wall_seconds": 20, "cleanup_seconds": 3,
                  "CPU_seconds": 10, "address_bytes": 2 << 30, "stack_bytes": 8 << 20, "core_bytes": 0,
                  "file_bytes": 67_112_960, "output_bytes": 8 << 20, "stderr_bytes": 65536,
                  "request_bytes": 512 << 10, "nofile": "inherit-and-check"}, "frozen original entry limits differ")
        evidence = subject["evidence"]
        _nre_need(type(evidence) is dict and set(evidence) == set(_NRE_KEYS), "closed subject evidence closure required")
        domain = _nre_evidence_domain(subject)
        reports, pins, closures = {}, {}, {}
        for kind in _NRE_KEYS:
            row = evidence[kind]
            _nre_need(type(row) is dict and set(row) == {"schema", "producer", "report"}, "closed subject evidence reference required")
            _nre_same(row["schema"], domain["schemas"][kind], "subject evidence schema differs")
            _nre_git(row["producer"])
            raw = captured[kind]
            _nre_need(type(raw) is bytes and 0 < len(raw) <= _NRE_MAX_REPORT, "bounded original report required")
            pins[kind] = _nre_bytes(raw)
            _nre_same(pins[kind], _nre_project_pin(row["report"]), "captured report bytes differ from frozen subject pin")
            reports[kind] = _nre_parse(raw)
            closures[kind] = _nre_common(reports[kind], kind, subject, domain)
        _nre_same([report["complete_core_source_files"] for report in reports.values()],
                  [reports["installation"]["complete_core_source_files"]] * 3, "component source file counts differ")
        combined = {}
        for groups in closures.values():
            for group in groups:
                for name, value in group.items():
                    if name in combined:
                        _nre_same(value, combined[name], "shared component source bytes differ")
                    combined[name] = value
        implementation = _nre_pin(combined[_NRE_OWNER_SOURCE], nonempty=True)["sha256"]
        table, identities = _nre_inventory(subject), set()
        _nre_installation(reports["installation"], subject, table, implementation, identities)
        _nre_capsule(reports["capsule"], subject, table, implementation, identities)
        _nre_ordinary(reports["ordinary_read"], subject, table, implementation, identities, reports, pins, domain)
        _nre_need(len(identities) == 21, "original 4+1+16 owner identity closure differs")
        return {kind: {**pins[kind], "schema": domain["schemas"][kind],
                       "producer": dict(evidence[kind]["producer"])} for kind in _NRE_KEYS}
    except NativeReadEvidenceRefused:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise NativeReadEvidenceRefused("native Read component evidence: malformed or missing original data") from error


# The declaration is independently captured by the caller. These constants
# describe the reviewed report protocol, never a future build's own Git pin.
_NRE_DECLARED_SCHEMA = "hepta.hia.native-read-evidence-domain.v1"
_NRE_DECLARED_PROFILE = "native-read-word-declared-source-domain-v1"
_NRE_DECLARED_SUBJECT_PROFILE = "linux-x86_64-native-read-word-declared-operator-snapshot-v2"
_NRE_DECLARED_SELECTION = "operator-pinned-native-read-declared-v2"
_NRE_DECLARED_PREFIX = "experiments/hia_native_worker_read_declared_v1/"
_NRE_DECLARED_REPORTS = {
    "installation": ("hepta.hia.declared-word-read-set-install-development.v1",
                     "declared-native-word-read-set-install-development-v1"),
    "capsule": ("hepta.hia.declared-native-word-read-capsule.v1",
                "declared-native-word-read-capsule-development-v1"),
    "ordinary_read": ("hepta.hia.declared-word-read-worker-development.v1",
                      "declared-native-word-read-worker-development-v1"),
}


def _nre_decode_declared_domain(domain_raw, expected_domain_sha256):
    """Validate a closed declaration against a separate operator-supplied pin."""
    _nre_hex(expected_domain_sha256)
    _nre_need(type(domain_raw) is bytes and 0 < len(domain_raw) <= 65536,
              "bounded independent declaration bytes required")
    _nre_same(_nre_bytes(domain_raw)["sha256"], expected_domain_sha256,
              "independent declaration digest differs")
    declaration = _nre_parse(domain_raw)
    _nre_need(_nre_encode(declaration, lf=True) == domain_raw,
              "independent declaration is not canonical")
    _nre_need(set(declaration) == {"schema", "profile", "source_prefix", "source_files", "source", "evidence"},
              "closed independent declaration required")
    _nre_same(declaration["schema"], _NRE_DECLARED_SCHEMA, "declared schema differs")
    _nre_same(declaration["profile"], _NRE_DECLARED_PROFILE, "declared profile differs")
    _nre_same(declaration["source_prefix"], _NRE_DECLARED_PREFIX, "declared source prefix differs")
    _nre_integer(declaration["source_files"], 1, 100000)
    source = declaration["source"]
    _nre_need(type(source) is dict and set(source) == {
        "core", "core_snapshot", "retained_b3", "catalog", "source_profiles"},
        "closed declared source required")
    _nre_git(source["core"])
    _nre_pin(source["core_snapshot"], 8 << 20, True)
    for key in ("retained_b3", "catalog"):
        _nre_pin(source[key], 1 << 20, True)
    profiles = source["source_profiles"]
    _nre_need(type(profiles) is dict and set(profiles) == {
        "artifact", "business", "carrier", "launcher", "request", "store"},
        "complete declared source profiles required")
    for row in profiles.values():
        _nre_git(row)
    evidence = declaration["evidence"]
    _nre_need(type(evidence) is dict and set(evidence) == set(_NRE_KEYS),
              "complete declared report family required")
    for kind, row in evidence.items():
        _nre_need(type(row) is dict and set(row) == {"schema", "profile", "producer"},
                  "closed declared report slot required")
        _nre_same(row["schema"], _NRE_DECLARED_REPORTS[kind][0], "declared report schema differs")
        _nre_same(row["profile"], _NRE_DECLARED_REPORTS[kind][1], "declared report profile differs")
        _nre_git(row["producer"])
    return declaration


def _nre_evidence_declared_domain(subject, domain_raw, expected_domain_sha256):
    declaration = _nre_decode_declared_domain(domain_raw, expected_domain_sha256)
    _nre_need(type(subject) is dict and set(subject) == {
        "schema", "profile", "selection_kind", "implementation", "target", "source",
        "collection", "installation", "roles", "capsule", "native_identity", "identity",
        "capsule_authority", "launcher_platform", "evidence", "limits", "evidence_domain"},
        "closed declared native subject required")
    _nre_same(subject["profile"], _NRE_DECLARED_SUBJECT_PROFILE, "declared subject profile differs")
    _nre_same(subject["selection_kind"], _NRE_DECLARED_SELECTION, "declared subject selection differs")
    embedded = subject["evidence_domain"]
    _nre_need(type(embedded) is dict and set(embedded) == {"bytes", "sha256", "declaration"},
              "closed embedded declaration required")
    _nre_same({"bytes": embedded["bytes"], "sha256": embedded["sha256"]},
              _nre_bytes(domain_raw), "embedded declaration byte pin differs")
    _nre_need(_nre_encode(embedded["declaration"], lf=True) == domain_raw,
              "embedded declaration differs from independent bytes")
    _nre_same(subject["source"], declaration["source"], "subject declared source differs")
    refs = subject["evidence"]
    _nre_need(type(refs) is dict and set(refs) == set(_NRE_KEYS),
              "closed subject evidence closure required")
    for kind, row in refs.items():
        _nre_need(type(row) is dict and set(row) == {"schema", "producer", "report"},
                  "closed subject evidence reference required")
        _nre_same(row["schema"], declaration["evidence"][kind]["schema"],
                  "subject declared report schema differs")
        _nre_same(row["producer"], declaration["evidence"][kind]["producer"],
                  "subject declared producer differs")
    return {
        "name": "declared",
        "schemas": {kind: row["schema"] for kind, row in declaration["evidence"].items()},
        "profiles": {kind: row["profile"] for kind, row in declaration["evidence"].items()},
        "prefix": declaration["source_prefix"],
        "source_files": declaration["source_files"],
        "source": declaration["source"],
    }


def check_native_read_component_evidence_in_domain(subject, captured, domain_raw, expected_domain_sha256):
    """Check the complete three-report relation under independently pinned bytes.

The original finite checks, owner receipts, call budgets and false scopes are
unchanged. This pure-data result is neither provenance nor execution authority.
"""
    try:
        _nre_need(type(subject) is dict and len(_nre_encode(subject)) <= 1 << 20, "bounded frozen subject required")
        _nre_need(type(captured) is dict and set(captured) == set(_NRE_KEYS), "all three captured reports required")
        for key, expected in {"schema": "hepta.hia.worker-release-subject.v2",
                              "profile": _NRE_DECLARED_SUBJECT_PROFILE,
                              "selection_kind": _NRE_DECLARED_SELECTION,
                              "implementation": "native-hia-read", "target": "linux-x86_64-lp64"}.items():
            _nre_same(subject[key], expected, "frozen native subject " + key + " differs")
        _nre_git(subject["source"]["core"])
        _nre_need(type(subject["identity"]) is dict and set(subject["identity"]) == set(_NRE_DOMAIN_KEYS), "four native identity domains required")
        for value in subject["identity"].values():
            _nre_hex(value)
        _nre_same(subject["source"]["catalog"]["sha256"], subject["identity"]["catalog_sha256"], "subject catalog domain differs")
        _nre_same(subject["limits"], {"native_process_seconds": 3, "wall_seconds": 20, "cleanup_seconds": 3,
                  "CPU_seconds": 10, "address_bytes": 2 << 30, "stack_bytes": 8 << 20, "core_bytes": 0,
                  "file_bytes": 67_112_960, "output_bytes": 8 << 20, "stderr_bytes": 65536,
                  "request_bytes": 512 << 10, "nofile": "inherit-and-check"}, "frozen original entry limits differ")
        evidence = subject["evidence"]
        _nre_need(type(evidence) is dict and set(evidence) == set(_NRE_KEYS), "closed subject evidence closure required")
        domain = _nre_evidence_declared_domain(subject, domain_raw, expected_domain_sha256)
        reports, pins, closures = {}, {}, {}
        for kind in _NRE_KEYS:
            row = evidence[kind]
            _nre_need(type(row) is dict and set(row) == {"schema", "producer", "report"}, "closed subject evidence reference required")
            _nre_same(row["schema"], domain["schemas"][kind], "subject evidence schema differs")
            _nre_git(row["producer"])
            raw = captured[kind]
            _nre_need(type(raw) is bytes and 0 < len(raw) <= _NRE_MAX_REPORT, "bounded original report required")
            pins[kind] = _nre_bytes(raw)
            _nre_same(pins[kind], _nre_project_pin(row["report"]), "captured report bytes differ from frozen subject pin")
            reports[kind] = _nre_parse(raw)
            closures[kind] = _nre_common(reports[kind], kind, subject, domain)
        _nre_same([report["complete_core_source_files"] for report in reports.values()],
                  [reports["installation"]["complete_core_source_files"]] * 3, "component source file counts differ")
        combined = {}
        for groups in closures.values():
            for group in groups:
                for name, value in group.items():
                    if name in combined:
                        _nre_same(value, combined[name], "shared component source bytes differ")
                    combined[name] = value
        implementation = _nre_pin(combined[_NRE_OWNER_SOURCE], nonempty=True)["sha256"]
        table, identities = _nre_inventory(subject), set()
        _nre_installation(reports["installation"], subject, table, implementation, identities)
        _nre_capsule(reports["capsule"], subject, table, implementation, identities)
        _nre_ordinary(reports["ordinary_read"], subject, table, implementation, identities, reports, pins, domain)
        _nre_need(len(identities) == 21, "original 4+1+16 owner identity closure differs")
        return {kind: {**pins[kind], "schema": domain["schemas"][kind],
                       "producer": dict(evidence[kind]["producer"])} for kind in _NRE_KEYS}
    except NativeReadEvidenceRefused:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise NativeReadEvidenceRefused("native Read component evidence: malformed or missing original data") from error

