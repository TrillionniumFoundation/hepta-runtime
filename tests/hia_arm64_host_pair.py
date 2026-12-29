#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend the exact two-host observer with a bounded ARM64 object-only scene."""

from hashlib import sha256
import json
from pathlib import Path
import sys
import time


HEPTA = "a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b"
GATE = "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4"
PROFILE = "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"
ROLES = ("lowering", "container", "core_admission", "json_decode", "json_canonical", "packet")
GROUPS = {"six": (9,), "small": (0, 1, 2, 3, 4), "large": (5, 6, 7, 8, 10)}
TARGETS = {
    "macos": {
        "profile": "hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
        "target": "arm64-apple-macos13",
        "format": "MACHO64",
        "objects": [
            "642a72114998f6a89043618c2867fe963c7259d4909eaaadc9cb05164446bbc5",
            "f73b090a5fe8b164464910c87b166826605c571ae739f12906bc211916b52a35",
            "19c07dac71b7838ce53bc46015377e7563d8c72628f93e0c541b91a91ab478e8",
            "1195afc1b41597b898a59b5b234b4089e461b4e3136d91178477f3a9e6f17af9",
            "9af63cd641541c343f337402c4496f1af336d9c0d8bacb204dd1a294e6b7c552",
            "fc88500c164dd81c081636a916830c101a8fff3126ffc8f053044c510716210a",
            "8974eac2ab5ca869ef397d369894d1c0cec983fa49965082be27f7e3ced6cbef",
            "84127bd975df2105d8f418962de83212310e684ec05c0069f74c9f3489df8ef0",
            "4f797dac51f262decb23d80242d8bed9514d5da57b55e27cbdcd56e652bae202",
            "0b46eaf01d1bf01ce01760565c27e26231caf48c488dfe788f5ddb994bd570a7",
            "5fb168c757beed5beaae9517e81be78a61dfa7ea2ba92c7a445bb8565badbb01"
        ]
    },
    "android": {
        "profile": "hepta.hia.program.android-arm64-scalar-object-hosted.v1",
        "target": "aarch64-linux-android",
        "format": "ELF64",
        "objects": [
            "267361c4c98460d26caab2873ba11b40b0c9cbcebb1ee362790ccfcd5ff2d7ea",
            "8617598b1dbad09f212cedb8c7160be2e53d9a2a891e09e48bb6406887335685",
            "b77e7d77adb480d31504d29c9ba4f23fd09bc2ee24ba6beab36e4f32653e8b04",
            "2952ab79a95cc4c72afe5267fc3ed45ecddd1b2dfd89d3dfaf1978c31526ca56",
            "88379b793bd84eca7067acab17b90ec8ebacac5a4b876ee4fbbc7a4d0745d598",
            "2452a28f626ccae54936612f8199c3018ef70f043156e54d2312a0794c3b07d3",
            "cd1652e27281f6fb32ab80870042b5cbb80be09f7fb0e487060580783fd46ca9",
            "c70e8c9d409d1c36ca59dc470cb36a150cbe2e629740fee8d9b85fdcb77c4374",
            "2f014b8e801b66c81b775d13ffb4954f038c7de82351b9dfb85ca81513c4ea66",
            "95d7429e09e0456d4d574c440eeeb1e4ebe1e94bea7672e02fe69728b2621406",
            "796a3946a0731ffd667a26d5373cf8fcc9d0684c3e36189a1d171de6e7f8581c"
        ]
    }
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def arguments(worker):
    prefix = "hosted_scalar_object_"
    keys = ["profile", "owner_profile"] + [
        role + suffix for role in ROLES for suffix in ("_manifest", "_manifest_sha256")]
    require({k for k in worker if k.startswith(prefix)} == {prefix + k for k in keys}
            and worker[prefix + "owner_profile"] == PROFILE
            and worker[prefix + "profile"] in {v["profile"] for v in TARGETS.values()}
            and not any(k.startswith(("selfhost_", "native_helpers_", "worker_release_", "typed_"))
                        for k in worker), "six-owner profile required without additional selectors")
    return [part for k in keys for part in ("--" + (prefix + k).replace("_", "-"), worker[prefix + k])]


def scene(session, worker, group):
    from tools.qualify_hia_macos_arm64_scalar import fixtures, fixture_files
    from hepta.hia_arm64_object_format import bind_arm64_scalar_object
    arguments(worker)
    target, = (row for row in TARGETS.values() if row["profile"] == worker["hosted_scalar_object_profile"])
    profiles = session.manifest["profile_manifests"]
    backend, platform, validation, lowering = (session.read_json(profiles[k]) for k in
                                               ("backend", "target", "validation", "lowering"))
    require(backend["profile"] == target["profile"] and backend["target"] == platform["triple"] == target["target"]
            and backend["object_format"] == target["format"]
            and backend["hosted_scalar_object_owner_profile"] == validation["hosted_scalar_object_owner_profile"] == PROFILE
            and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
            and backend["native_raw_core_json_intake"] is True and backend["native_core_admission"] is True
            and backend["native_scalar_packet_from_canonical_core"] is True
            and backend["host_native_owners"] is True and backend["producer"]["native_owner_count"] == 6
            and backend["native_owner_host"] == "linux-x86_64-lp64" and backend["runtime_imports"] == []
            and validation["supported_claims"] == ["core_admission"] and validation["supported_subjects"] == ["core"]
            and validation["selected_owner_is_machine_proof"] is False
            and platform["target_hardware_observed"] is False and lowering["owner_selection_implies_execution_or_proof"] is False
            and all(backend[k] is False for k in ("machine_plans", "evaluate_supported", "adopt_supported",
                                                  "rollback_supported", "object_emission_external_tool")), "scope changed")
    inputs, workload, checked = fixture_files(), fixtures(), []
    require(len(workload) == 11 and sum(len(x["cases"]) for x in workload) == 868, "fixture coverage")
    for i in GROUPS[group]:
        fixture = workload[i]
        name = fixture["name"]
        raw = inputs[name + ".core.json"]
        objective = dict(schema="hepta.hia.agent.objective.v1", metric="artifact_bytes",
                         required_claims=["core_admission"], allow_unchanged=True, min_improvement_ratio=0.0)
        cases = [{"function": name, "arguments": r["arguments"],
                  "expected": {"status": "returned", "values": [r["expected"]]}} for r in fixture["cases"]]
        started = time.monotonic()
        session.freeze(dict(schema="hepta.hia.agent.workload.v1", cases=cases, warmup_iterations=0, repetitions=1),
                       objective=objective, budget={"max_total_wall_ms": 60000})
        source = session.artifact(raw.decode())
        imported = session.client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": source}))
        candidate = imported["candidate"]
        verified = session.verify(candidate)
        require(verified["hosted_scalar_object_owner_profile"] == PROFILE
                and verified["target_triple"] == target["target"] and verified["object_format"] == target["format"]
                and len(verified["checks"]) == 1 and verified["checks"][0]["claim"] == "core_admission"
                and verified["checks"][0]["status"] == "proved", "Core admission differs")
        emitted = session.emit(candidate, receipts=[verified["verification_receipt"]], kind="object")
        elapsed = time.monotonic() - started
        require(session.read(source) == raw, "original source differs")
        canonical = session.read(candidate)
        session.read(imported["diagnostics"])
        receipt = session.read_json(emitted["build_receipt"])
        obj = session.read(emitted["native_artifact"])
        session.read_json(verified["verification_receipt"])
        require(session.read(receipt["object_artifact"]) == obj and sha256(obj).hexdigest() == target["objects"][i],
                "object bytes differ from receipt or independent fixture")
        text = bind_arm64_scalar_object(obj, name, target["target"]).text
        actual = receipt["native_build"]["producer_receipt"]
        require(receipt["installation"] == session.manifest["installation"]
                and actual["target"] == target["target"] and actual["native_owner_count"] == 6
                and actual["compiler_sha256"] == "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
                and actual["source_snapshot_sha256"] == "a2715f9ceef9b5ab661dc1422d5c890ed73cf51e0922200ef8a476b9a6592595"
                and actual["text_sha256"] == sha256(text).hexdigest()
                and actual["core_sha256"] == sha256(canonical).hexdigest()
                and all(actual[k] is False for k in ("fallback_used", "external_assembler_used", "external_linker_used",
                         "llvm_ir_used", "target_execution_established", "backend_refinement_proved")), "receipt differs")
        owner_hashes = {}
        for role in ROLES:
            owner = actual[role + "_identity"]
            prefix = "hosted_scalar_object_" + role + "_manifest"
            require(owner["manifest_path"] == worker[prefix] and owner["manifest_sha256"] == worker[prefix + "_sha256"]
                    and owner["compiler_sha256"] == actual["compiler_sha256"], "manifest identity changed")
            owner_hashes[role] = owner["image_sha256"]
        checked.append(dict(name=name, object_sha256=sha256(obj).hexdigest(), text_sha256=sha256(text).hexdigest(),
                            core_sha256=sha256(canonical).hexdigest(), cases=len(cases), images=owner_hashes,
                            freeze_to_emission_wall_seconds=elapsed))
    return dict(group=group, checked=checked, target=target["target"], object_only=True, target_executed=False)


def launch():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use -IB")
    path = Path(__file__).resolve().with_name("hia_cross_host_lifecycle.py")
    data = path.read_bytes()
    require(sha256(data).hexdigest() == GATE, "original lifecycle observer required")
    body = data.decode()
    changes = [
        ('    argv.append("--request-json-stdin")',
         '    argv.extend(arm_args(worker))\n    argv.append("--request-json-stdin")'),
        ('    before = client_sources(hepta, args.hepta_revision)',
         '    arm_args(worker)\n    require(args.hepta_revision == ARM_REV, "exact source revision required")\n'
         '    before = client_sources(hepta, args.hepta_revision)'),
        ('            if args.mode == "default":\n                require(not worker.get("selfhost_module_profile")',
         '            if args.mode == "arm64":\n                report["scene"] = arm_scene(session, worker, args.group)\n'
         '            elif args.mode == "default":\n                require(not worker.get("selfhost_module_profile")'),
        ('    parser.add_argument("--mode", choices=("default", "m3-json-core", "scalar-leaf"), required=True)',
         '    parser.add_argument("--mode", choices=("arm64",), required=True)\n'
         '    parser.add_argument("--group", choices=("six", "small", "large"), required=True)'),
        ('    report = run(args)', '    require(not args.resume_publication, "ARM scenes require retained originals")\n'
         '    report = run(args)'),
        ('        if args.resume_after_scene:\n            recovered_calls, recovered_jobs = complete_scene_records',
         '        if args.resume_after_scene:\n'
         '            require(prior["scene"]["group"] == args.group and prior["gate_sha256"] == sha256(Path(__file__).read_bytes()).hexdigest(), "changed ARM recovery")\n'
         '            recovered_calls, recovered_jobs = complete_scene_records'),
    ]
    for old, new in changes:
        require(body.count(old) == 1, "observer source changed")
        body = body.replace(old, new)
    namespace = dict(__name__="__main__", __file__=__file__, arm_args=arguments, arm_scene=scene, ARM_REV=HEPTA)
    exec(compile(body, str(path), "exec"), namespace)


if __name__ == "__main__":
    launch()
