# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Plan an all-slot cover for a pinned workload. No discovery or dispatch."""
import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
EVIDENCE = "57bf63c69084ed24352a87172696ae373de2c47df88bf2cbecab68e2dbbcd71f"
KERNEL = "8a23b17a79188f8b05b73c1eec2aac266c63ec59f6379bf9bd1338bebab23d0a"
QUERY = "hepta.runtime.offline-cover-query.v1"
LIMIT = 128 << 10
POLICY = dict(offline=True, peer_identity_verified=False, installed_worker_checked=False,
              execution_authorized=False, installation_authorized=False, deployment_authorized=False,
              app_delivery_qualified=False, network_used=False)
ORDER = ("linux-x64", "linux-arm64", "android-arm64", "macos-arm64", "ios-arm64",
         "ios-simulator-arm64", "windows-x64", "windows-arm64")
SCOPE = ("recorded", "main_object_label", "audit_object_label", "runtime_result_label")
THRESHOLD = ("artifact", "target_native", "application")
AUDIT = "experiments/hia_agent_audit/"
PACK = "experiments/hia_portable_agent/"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def wire(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode()


def identity(value):
    return digest(wire(value))


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate_field")
    return obj


def decode(data):
    need(type(data) is bytes and 0 < len(data) <= LIMIT, "request_size")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    wire(doc)
    return doc


def bound(path, pin):
    need(path.is_file() and not path.is_symlink(), "missing_input")
    raw = path.read_bytes()
    need(digest(raw) == pin, "changed_input")
    return raw


def labels(source):
    # Read literal labels from the API file. Never import CLI, builders or deployment code.
    defs = [node for node in ast.parse(source).body if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "BUILD_TARGETS" for t in node.targets)]
    need(len(defs) == 1, "target_declaration")
    return list(ast.literal_eval(defs[0].value))


def validate_projection(basis, main_api=None, catalog=None):
    observed = []
    if main_api is not None:
        main = basis["hepta_main"]
        raw = bound(main_api, main["core_api_sha256"])
        need(labels(raw) == main["labels"], "main_labels")
        observed.append("hepta_main")
    if catalog is not None:
        runtime = basis["runtime"]
        tools = json.loads(bound(catalog, runtime["catalog_sha256"]))["tools"]
        need(len(tools) == 12, "unexpected_catalog_size")
        for name in ("hia_emit", "hia_verify"):
            item, = [tool for tool in tools if tool["name"] == name]
            fields = item["outputSchema"]["properties"]["result"]["properties"]
            need(fields["target_triple"]["enum"] == runtime["labels"], "runtime_labels")
        observed.append("runtime_catalog")
    return observed


def scalar_profiles(files, basis):
    report = json.loads(files[AUDIT+"hia-device-selector-observation.json"])
    refs = report["observation_sha256"]
    need(report["workload_sha256"] == basis["scalar"]["workload_sha256"]
         and report["manifest_sha256"] == basis["scalar"]["manifest_sha256"]
         and report["fixture_count"] == 11 and report["cases_per_fixture_set"] == 868
         and report["replayed_objects"] == 77, "scalar_inventory")
    history = {}
    for name, pin in refs.items():
        raw = files[AUDIT+name]
        need(digest(raw) == pin, "selector_evidence")
        history[name] = json.loads(raw)
    raw_rows = history["hia-platform-observation.json"]["common_programs"]
    workload = [{k: r[k] for k in ("name", "core_sha256", "source_sha256", "cases_sha256", "logical_calls")}
                for r in raw_rows]
    need(len(workload) == 11 and sum(r["logical_calls"] for r in workload) == 868 and
         identity(workload) == report["workload_sha256"], "scalar_workload")
    profiles = {}
    for rec in report["profiles"]:
        key, p = rec["name"], rec["profile"]
        need(key not in profiles and identity(p) == rec["profile_sha256"] and rec["objects"] == 11,
             "selector_profile")
        real = p["native_observation"]
        need(real is (key in ("linux-x64", "macos-arm64", "android-arm64")) and
             real is (rec["native_only_request"] == "matched"), "native_scope")
        surface = [SCOPE[0]]
        for label, source in zip(SCOPE[1:], ("hepta_main", "hepta_audit", "runtime"), strict=True):
            if p["target"] in basis[source]["labels"]:
                surface.append(label)
        evidence = dict(level=p["evidence_level"], target_native=real,
                        receipt_sha256=refs[p["evidence_file"]], selection_sha256=rec["selection_sha256"],
                        selector_profile_sha256=rec["profile_sha256"])
        profiles[key] = dict(target=p["target"], format=p["format"], device=p["device"],
                             evidence=evidence, labels=surface)
    need(set(profiles) == set(ORDER[:-1]), "scalar_targets")
    return profiles


def mix_profiles(files, basis, assemble):
    report = json.loads(files[PACK+"observation.json"])
    session = report["identical_session"]
    mix = basis["mix"]
    raw = files[PACK+"mix.hepta"]
    sample, = [r for r in session["renamed"] if r["bundle"] == session["mix"]]
    need(report["status"] == "PASS" and report["generated_code_executed"] is False and
         digest(raw) == sample["source"] == mix["source_sha256"] and
         assemble(raw).sha256 == sample["core"] == mix["core_sha256"] and
         sample["reference"] == mix["reference_core_sha256"] and sample["plan"] == mix["plan"] and
         session["mix"] == mix["bundle_sha256"] and session["catalog"] == mix["tool_catalog_sha256"],
         "mix_identity")
    refs = {}
    for group, path in mix["reference_reports"].items():
        need(digest(files[path]) == report["reports"][group], "reference_report")
        page = json.loads(files[path])
        row, = [r for r in page["rows"] if r["plan"] == mix["plan"] and r.get("mode", "fold") == "fold"]
        need(row["core"] == mix["reference_core_sha256"], "reference_core")
        refs[group] = row
    # Same target ordering, ABI and artifact fields as portable.py. Match
    # product_digests in trial_agent.py. Prior execution of a reference
    # function does not establish that the actual application or bundle ran.
    apple = refs["apple"]["fold"]["targets"]
    rows = (
        ("x64", "ELF64 ET_REL", refs["x64"]["fold"]["object"], "linux_native_reference"),
        ("arm", "ELF64 ET_REL", refs["arm"]["fold"]["object_sha256"], "linux_qemu_reference"),
        ("android", "ELF64 JNI ET_DYN", refs["android"]["library"]["sha256"], "ndk_and_linux_qemu"),
        *(( "apple", "Darwin ar / MH_OBJECT", apple[tag]["archive"], "cross_link_and_linux_qemu")
          for tag in ("macos", "ios", "ios-simulator")),
        *(( "windows", "Windows LIB / COFF", refs["windows"][tag]["library"], "pe_link_linux_caller")
          for tag in ("x64", "arm64")),
    )
    targets = [*basis["hepta_audit"]["labels"], "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"]
    targets[2], targets[3] = targets[3], targets[2]
    devices = (
        ("linux", "x86_64", "sysv-gnu", "host", "unversioned"),
        ("linux", "aarch64", "aapcs64-gnu", "host", "unversioned"),
        ("android", "aarch64", "arm64-v8a", "device", "ndk-reference-api-26"),
        ("macos", "arm64", "darwin-arm64", "host", "minimum-13.0"),
        ("ios", "arm64", "darwin-arm64", "device", "minimum-16.0"),
        ("ios", "arm64", "darwin-arm64", "simulator", "minimum-16.0"),
        ("windows", "x86_64", "msvc-x64", "host", "unversioned"),
        ("windows", "aarch64", "msvc-arm64", "host", "unversioned"),
    )
    fields = ("os", "arch", "abi", "environment", "target_version")
    profiles = {}
    for key, row, target, desc in zip(ORDER, rows, targets, devices, strict=True):
        family, fmt, product, auxiliary = row
        evidence = dict(level="verified_artifact_only", target_native=False,
                        reference_scope=auxiliary, reference_product_sha256=product,
                        reference_receipt_sha256=report["reports"][family],
                        receipt_sha256=digest(files[PACK+"observation.json"]))
        profiles[key] = dict(target=target, format=fmt, device=dict(zip(fields, desc, strict=True)),
                             evidence=evidence, labels=["recorded"])
    return profiles


def offer(key, workload, row):
    return dict(profile=key, target=row["target"], format=row["format"], **row["device"],
                profile_sha256=identity([workload, key, row]))


def reference(masks):
    return min((candidate for candidate in range(1, 256) if all(m & candidate for m in masks)),
               key=lambda bits: (bits.bit_count(), bits), default=0)


class Planner:
    def __init__(self, hepta):
        need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "run_python_IB")
        need(not any(k.startswith("HEPTA_") for k in os.environ), "clean_environment")
        self.basis = json.loads(bound(HERE / "evidence.json", EVIDENCE))
        current = self.basis["hepta_audit"]
        files = {name: bound(hepta / name, pin) for name, pin in current["source_sha256"].items()}
        need(labels(files["hepta/hia_core_api.py"]) == current["labels"], "development_labels")
        sys.path.insert(0, str(hepta))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_runtime import execute_program
        self.core = assemble_program(bound(HERE / "cover.hepta", KERNEL))
        self.run = execute_program
        self.ids = {"scalar": self.basis["scalar"]["workload_sha256"],
                    "mix": self.basis["mix"]["source_sha256"]}
        tables = dict(scalar=scalar_profiles(files, self.basis),
                      mix=mix_profiles(files, self.basis, assemble_program))
        self.tables = {}
        for family, table in tables.items():
            self.tables[family] = {k: dict(offer=offer(k, self.ids[family], v),
                                          evidence=v["evidence"], labels=v["labels"])
                                   for k, v in table.items()}
        self.catalog = dict(schema="hepta.runtime.offline-cover.v1", tables=self.tables,
                            workload_sha256=self.ids, evidence_sha256=EVIDENCE,
                            algorithm_sha256=KERNEL, algorithm_core_sha256=self.core.sha256,
                            mask_order=ORDER, scopes=SCOPE, thresholds=THRESHOLD, policy=POLICY)
        self.manifest = identity(self.catalog)

    def example(self, family, groups):
        peers = [dict(slot=i, offers=[self.tables[family][key]["offer"] for key in keys])
                 for i, keys in enumerate(groups, 1)]
        return json.loads(wire(dict(schema=QUERY, manifest_sha256=self.manifest, workload=family,
                                    workload_sha256=self.ids[family], scope="recorded",
                                    threshold="artifact", max_targets=8, peers=peers)))

    def describe(self):
        requests = dict(scalar=self.example("scalar", [("linux-x64",), ("macos-arm64",),
                                                       ("android-arm64",)]),
                        mix=self.example("mix", [("linux-x64", "linux-arm64"), ("linux-arm64",),
                                                  ("ios-arm64",), ("windows-arm64",)]))
        return json.loads(wire(dict(manifest_sha256=self.manifest, catalog=self.catalog, examples=requests)))

    def solve(self, masks):
        need(1 <= len(masks) <= 8 and all(type(m) is int and 0 <= m <= 255 for m in masks), "bad_mask")
        values = [*masks, *([255]*(8-len(masks)))]
        mask = self.run(self.core, "cover", values)["result"]
        need(type(mask) is int and mask == reference(masks), "cover_disagreement")
        return mask

    def plan(self, request):
        need(type(request) is dict and set(request) == {"schema", "manifest_sha256", "workload",
             "workload_sha256", "scope", "threshold", "max_targets", "peers"}, "request_fields")
        need(request["schema"] == QUERY and request["manifest_sha256"] == self.manifest, "manifest")
        family = request["workload"]
        need(type(family) is str and family in self.ids and request["workload_sha256"] == self.ids[family],
             "workload")
        scope, threshold = request["scope"], request["threshold"]
        need(scope in SCOPE and threshold in THRESHOLD, "policy")
        cap, peers = request["max_targets"], request["peers"]
        need(type(cap) is int and 1 <= cap <= 8, "target_budget")
        need(type(peers) is list and 1 <= len(peers) <= 8, "peer_count")
        table = self.tables[family]
        options = {}
        expected_fields = set(table["linux-x64"]["offer"])
        reasons = []
        masks = {}
        for peer in peers:
            need(type(peer) is dict and set(peer) == {"slot", "offers"}, "peer_fields")
            slot, claims = peer["slot"], peer["offers"]
            need(type(slot) is int and 1 <= slot <= 255 and slot not in options, "slot")
            need(type(claims) is list and 1 <= len(claims) <= 8, "offer_count")
            by_name = {}
            allowed = 0
            for claim in claims:
                need(type(claim) is dict and set(claim) == expected_fields and
                     all(type(v) is str and 1 <= len(v) <= 128 and v.isascii() and v.isprintable()
                         for v in claim.values()), "offer_fields")
                name = claim["profile"]
                need(name not in by_name, "duplicate_profile")
                by_name[name] = claim
                row = table.get(name)
                if row is None:
                    reason = "unknown_profile"
                elif wire(row["offer"]) != wire(claim):
                    reason = "profile_mismatch"
                elif scope != "recorded" and family == "mix":
                    reason = "different_artifact_family"
                elif scope not in row["labels"]:
                    reason = "absent_label"
                elif threshold == "application":
                    reason = "no_application_qualification"
                elif threshold == "target_native" and not row["evidence"]["target_native"]:
                    reason = "no_matching_native_observation"
                else:
                    allowed |= 1 << ORDER.index(name)
                    continue
                reasons.append(dict(slot=slot, offer_sha256=identity(claim), reason=reason))
            options[slot] = [by_name[k] for k in sorted(by_name)]
            masks[slot] = allowed
        canonical = dict(request, peers=[dict(slot=i, offers=options[i]) for i in sorted(options)])
        slots = sorted(masks)
        choice = self.solve([masks[i] for i in slots])
        missing = [i for i in slots if masks[i] == 0]
        minimum = choice.bit_count() if choice else None
        why = "uncovered_slots" if missing else "target_budget" if minimum > cap else None
        chosen, assignment = [], []
        if why is None:
            for index, key in enumerate(ORDER):
                if choice & (1 << index):
                    chosen.append(table[key])
            for slot in slots:
                key = next(k for i, k in enumerate(ORDER) if choice & masks[slot] & (1 << i))
                assignment.append(dict(slot=slot, profile=key, profile_sha256=table[key]["offer"]["profile_sha256"]))
        report = dict(schema="hepta.runtime.offline-cover-result.v1",
                      manifest_sha256=self.manifest, request_sha256=identity(canonical),
                      workload=family, workload_sha256=self.ids[family], scope=scope, threshold=threshold,
                      status="retain" if why else "review", reason=why, minimum_targets=minimum,
                      uncovered_slots=missing, selected=chosen, assignment=assignment,
                      exclusions=sorted(reasons, key=lambda x: (x["slot"], x["offer_sha256"])),
                      policy=POLICY, algorithm_core_sha256=self.core.sha256)
        return json.loads(wire(dict(report, report_sha256=identity(report))))

    def recheck(self, request, report):
        fresh = self.plan(request)
        need(wire(report) == wire(fresh), "report_mismatch")
        return dict(status="rechecked", report_sha256=fresh["report_sha256"], policy=dict(POLICY))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("describe", "plan", "recheck"))
    parser.add_argument("--hepta", required=True, type=Path)
    opts = parser.parse_args()
    client = Planner(opts.hepta.resolve(strict=True))
    if opts.action == "describe":
        result = client.describe()
    else:
        request = decode(sys.stdin.buffer.read(LIMIT+1))
        if opts.action == "plan":
            result = client.plan(request)
        else:
            need(type(request) is dict and set(request) == {"request", "report"}, "recheck_fields")
            result = client.recheck(request["request"], request["report"])
    print(wire(result).decode())


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, RecursionError, OverflowError):
        print(wire(dict(status="rejected", policy=POLICY)).decode())
        raise SystemExit(2)
