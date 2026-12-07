#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent transport admission for the explicit seven-stage delivery profile.

Only data and physical Git-bound bytes are read. Construction report references
are provenance within the pinned D manifest, not independently executed proof.
The original prebuild, 60-phase cold and execution-chain gates remain mandatory.
"""
from hashlib import sha1, sha256
from pathlib import Path
import json
import re
import struct

MIB = 1024 * 1024
BOOT = "native/bootstrap/linux-x86_64"
FRONT = "native/frontend/linux-x86_64"
ROOT_NAMES = ("hia-seed-assembly", "hia-seed-projector", "hia-seed-backend",
              "hia-seed-filter-pack", "hia-cold-qualification-driver",
              "hia-independent-subprocess", "hia-cold-process-owner")
ENTRY = "hia-cold-build"
DRIVER = "hia-cold-qualification-driver"
PROFILE = "source-derived-seven-stage-v1"
BOOT_FIELDS = frozenset(("schema", "target", "source", "source_manifest", "executables",
    "current_root_derivation", "historical_initial_root_source",
    "historical_initial_root_inputs", "construction"))
FRONT_FIELDS = frozenset(("schema", "target", "bootstrap", "cold_only_protocol",
    "construction", "entry_binding", "entry_protocol", "executables", "native_policy",
    "native_sha", "native_sources", "source_manifest", "subprocess_policy",
    "whole_cold_qualified", "whole_native_distribution_qualified"))
DELIVERY = {
    **{BOOT + "/bin/" + name: "100755" for name in (*ROOT_NAMES, ENTRY)},
    BOOT + "/manifest.json": "100644",
    FRONT + "/bin/hia-native-distribution": "100755",
    FRONT + "/bin/hia-subprocess-wheel": "100755",
    FRONT + "/manifest.json": "100644", FRONT + "/sources.hiasxm": "100644",
}
# These retained predecessor records are immutable history, not evidence for F.
HISTORICAL_EVIDENCE = frozenset(BOOT + "/evidence/" + name for name in ["construction-report.json","custody.json","entry-packet.hiaqbe","initial-tools-report.json","published-build-campaign.json","source-manifest.json"])

HISTORICAL_SOURCE = {
    "commit": "5622dafbcfa10ad0c6f99214994ee7dcf71523e0",
    "repository": "TrillionniumFoundation/Hepta",
    "tree": "3987d656b5baf0138abe2ad8500f798a72bd45f5"
}
HISTORICAL_ROOTS = {
    "hia-cold-process-owner": {
        "bytes": 169691,
        "sha256": "c1afe45376530e8a59b40164b85ee54a129d158fccf33fc45d0f7f91818d49c6"
    },
    "hia-cold-qualification-driver": {
        "bytes": 515477,
        "sha256": "a741e4a0bc27f7f5bd4820080913f80a999957e4fa51b49df1655c26977693de"
    },
    "hia-independent-subprocess": {
        "bytes": 155730,
        "sha256": "85d1e1a6b05351a4bc35ec210b69fa86d32ea7f63dfb629c477d93af606ee99b"
    },
    "hia-seed-assembly": {
        "bytes": 2253647,
        "sha256": "671a968198e651e79e87a17a1ca3cf2fddcfaaf37572666479b9057ff670968c"
    },
    "hia-seed-backend": {
        "bytes": 150975,
        "sha256": "d7d02d3dcd889c18e95645857df2b36871319ed11734df2ab4d9a8f42a1b66fb"
    },
    "hia-seed-filter-pack": {
        "bytes": 14373,
        "sha256": "bd9f7c5d09a044737c549f860a581bb44e9d5e007fd9dd1ce15524cafff918f0"
    },
    "hia-seed-projector": {
        "bytes": 418284,
        "sha256": "bded06c364aa15811da6f3d005b31e06342df6261705db636692d73f41e37369"
    }
}
FRONT_NATIVE_SOURCES = frozenset([
    "examples/hia_bootstrap/cold_sha256_alias_packer.hepta",
    "examples/hia_bootstrap/cold_sha256_nonalias.hepta",
    "examples/hia_bootstrap/cold_sha256_stream.hepta",
    "examples/hia_bootstrap/native_distribution_entry.hepta",
    "examples/hia_bootstrap/native_distribution_entry_bind.hepta",
    "examples/hia_bootstrap/native_distribution_entry_packer.hepta",
    "examples/hia_bootstrap/seed_backend_filter_packer.hepta",
    "examples/hia_bootstrap/seed_cold_endian_shift_backend.hepta",
    "examples/hia_bootstrap/seed_div_backend.hepta",
    "examples/hia_bootstrap/seed_word_backend.hepta",
    "examples/hia_bootstrap/selfhost.hepta",
    "examples/hia_bootstrap/source_build_packer.hepta",
    "examples/hia_bootstrap/subprocess_wheel.hepta",
    "examples/hia_bootstrap/subprocess_wheel_packer.hepta"
])
# Both are complete, separate fourteen-source construction inventories. The
# rolling schedule replaces only its named SHA source; a union, subset or
# unknown source cannot enter either transport profile.
FRONT_NATIVE_SOURCES_ROLLING = (
    FRONT_NATIVE_SOURCES - {"examples/hia_bootstrap/cold_sha256_nonalias.hepta"}
    | {"examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta"}
)
FRONT_NATIVE_SOURCE_PROFILES = {
    "nonalias-sha256-v1": FRONT_NATIVE_SOURCES,
    "rolling-nonalias-sha256-v1": FRONT_NATIVE_SOURCES_ROLLING,
}

# The normal frontend constructor intentionally uses the original
# cold-endian-shift backend for the rolling SHA fast path. The current cold
# driver instead consumes the preseed cold-direct SHA product. They are distinct
# recipes, even when their input SHA algorithm is the same.
#
# This is a complete transport profile, recorded from both independent native
# frontend constructions for F=9bd85598 / D=f021ba67. It binds the complete
# fourteen-source HIASXM01, both actual constructor files, and the complete SHA
# output. It does not import a construction receipt as execution qualification.
# Every source row, constructor byte and embedded output is physically checked
# against F or D by the caller; no file is executed by this reader.
FRONT_ROLLING_SHA_RECIPE = {
    "profile": "rolling-cold-endian-shift-sha256-v1",
    "source_profile": "rolling-nonalias-sha256-v1",
    "source_manifest": {
        "bytes": 1422,
        "sha256": "5b26cf71ea36d17d4b92beec3cc83e1d54394ff0607e6423876b75c7010222ed",
    },
    "authors": {
        "tools/construct_hia_native_distribution_frontend.py": {
            "bytes": 29474,
            "sha256": "6374c05001d52a6582c9bdb2f5fc1775a88e3abc2081bf49ecb41ede54baeb1e",
        },
        "tools/hia_native_cold_preseed.py": {
            "bytes": 13782,
            "sha256": "8c00a162c7f91b879e953944a5c0233e3ff1388e842cabbfed59391e9df34a5a",
        },
    },
    "native_sha": {
        "bytes": 98779,
        "sha256": "c3c23328a771b9449a500f0c2127cba3cf40a5af0ae127e24bfe237f2de3b203",
    },
}

COLD_CHECKS = frozenset([
    "export_manifest_matches_qualification",
    "native_hia_toolchain_only",
    "nested_full_qualification_pass",
    "nested_process_exit_zero",
    "no_ancestor_git_identity",
    "no_bytecode_cache_created",
    "fresh_home_and_tmp",
    "no_inherited_target_or_successor_images",
    "origin_hashes_preserved",
    "owned_process_tree_cleanup_confirmed",
    "source_export_hashes_preserved",
    "all_independent_references_before_B0",
    "lossless_phase_archives_verified",
    "all_19_families_both_compilers"
])

# The original v95 carrier and this reviewed source use the same profile name,
# but three complete phase rows differ.  The base and names plans each add four
# nodes; the core plan changes its digest without changing its extent.  Bind
# the new complete contract to both public endpoints, never just a larger sum.
# This is transport admission only; all original cold execution gates remain.
CURRENT_COLD_PLAN = {
    "source": {"commit": "0cff1c9db17c6c4e1caa0888946126414b21793b",
               "tree": "1772cb77becaa5a77f045919cb69ee84584741a6"},
    "distribution": {"commit": "3468b306640f490e3b673a44117db00fc349d7ae",
                     "tree": "d9b1d9b6d6fbaa40a9bf1c4bd676b39f82855598"},
    "profile": "selfhost-core-linux-x86_64-v95-bounded-recursion",
    "native_canonical_sha256": "3c8538de5c92387da3151c91e8adaeb1df30d0104672f5baccba377a5635696b",
    "nodes": 479890,
}

# Each added source/distribution pair remains a separate complete authority.
# Sharing a native compiler or a phase profile never joins two endpoints.
SERVICE_SOURCE_COLD_PLAN = {
    "source": {"commit": "47b784778cc32f35508e2f463ae6cc2259b686dc",
               "tree": "d810f5104116ca6dc257ea720d9d1d1ab95700a7"},
    "distribution": {"commit": "411a4d71180e28af61da57d07e668673f335c651",
                     "tree": "0d027632a4f016272a422d98f392b1a02e9f54bf"},
    "profile": "selfhost-core-linux-x86_64-v95-bounded-recursion",
    "native_canonical_sha256": "3c8538de5c92387da3151c91e8adaeb1df30d0104672f5baccba377a5635696b",
    "nodes": 479890,
    "native_source_authority": {
        "bytes": 115145,
        "sha256": "1f30383fb4fe89048a101bad22135d5bee8a5aeec080f05ec9911e6c3a837c48",
        "paths": 1911,
    },
}
# This third authority binds the reviewed unified installation source and its
# own derived distribution. Retained authorities and execution budgets are
# unchanged; matching compiler bytes never joins different public endpoints.
UNIFIED_INSTALLATION_COLD_PLAN = {
    "source": {"commit": "cd5411783809f55f1b850608574f9bd417e17bcd",
               "tree": "116bed2928f290526f3974799c0a9b10ea2bd61d"},
    "distribution": {"commit": '3df927b0bf519fe0088cf6f4f7685519a753c357',
                     "tree": "637d5f0e98e1420eb8dfe4b13cc4998142637bb7"},
    "profile": "selfhost-core-linux-x86_64-v95-bounded-recursion",
    "native_canonical_sha256": "3c8538de5c92387da3151c91e8adaeb1df30d0104672f5baccba377a5635696b",
    "nodes": 479890,
    "native_source_authority": {
        "bytes": 115145,
        "sha256": "1f30383fb4fe89048a101bad22135d5bee8a5aeec080f05ec9911e6c3a837c48",
        "paths": 1911,
    },
}
CURRENT_COLD_PLANS = (CURRENT_COLD_PLAN, SERVICE_SOURCE_COLD_PLAN,
                      UNIFIED_INSTALLATION_COLD_PLAN)


def require(ok, message):
    if not ok:
        raise RuntimeError("source-derived distribution: " + message)


def record(value, keys, label):
    require(type(value) is dict and set(value) == set(keys), label + " fields differ")
    return value


def frontend_source_profile(rows):
    require(type(rows) is dict, "frontend native sources fields differ")
    for profile, names in FRONT_NATIVE_SOURCE_PROFILES.items():
        if set(rows) == names:
            return profile
    require(False, "frontend native sources fields differ")


def pin(value, maximum=64 * MIB, *, fields=(), minimum=1):
    record(value, {"bytes", "sha256", *fields}, "pin")
    require(type(value["bytes"]) is int and minimum <= value["bytes"] <= maximum
            and type(value["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None
            and value["sha256"] != "0" * 64, "invalid pin extent or digest")
    return {"bytes": value["bytes"], "sha256": value["sha256"]}


def actual_pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def relative(value):
    require(type(value) is str and 1 <= len(value) <= 4095
            and re.fullmatch(r"[A-Za-z0-9_./-]+", value) is not None
            and all(x not in {"", ".", "..", ".git", "__pycache__"} for x in value.split("/")),
            "unsafe relative source path")
    return value


def origin_reference(row, suffix):
    result = pin(row, fields={"path"})
    value = row["path"]
    require(type(value) is str and value.startswith("/") and len(value) <= 4095
            and all(x not in {"", ".", ".."} for x in value[1:].split("/"))
            and value.endswith("/" + suffix), "construction origin path differs")
    return result


def git_bytes(root, name, mode, tree, custody, maximum=64 * MIB, *, empty=False):
    relative(name)
    raw = custody.ordinary_bytes(root / name, maximum, allow_empty=empty)
    identity = (mode, "blob", sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest())
    require(tree.get(name) == identity, "physical file or Git mode differs: " + name)
    physical_mode = (root / name).stat(follow_symlinks=False).st_mode & 0o7777
    require(not physical_mode & 0o6022 and (mode != "100755" or physical_mode & 0o100),
            "unsafe physical delivery/source mode: " + name)
    return raw


def source_manifest_bytes(rows):
    raw = bytearray(b"HIASXM01" + struct.pack("<3Q", len(rows), 1, 0))
    for name, row in sorted(rows.items()):
        encoded = relative(name).encode("ascii")
        pin(row, minimum=0)
        raw.extend(struct.pack("<2Q", len(encoded), row["bytes"]))
        raw.extend(bytes.fromhex(row["sha256"]))
        raw.extend(encoded)
        require(len(raw) <= MIB, "native source manifest exceeds its original capture boundary")
    return bytes(raw)


def current_cold_plan(source, distribution):
    identities = {"source": source, "distribution": distribution}
    candidates = [plan for plan in CURRENT_COLD_PLANS
        if any(type(actual) is dict and any(actual.get(key) == plan[name][key]
               for key in ("commit", "tree")) for name, actual in identities.items())]
    if not candidates:
        return None
    complete = [plan for plan in candidates
                if all(identities[name] == plan[name] for name in identities)]
    require(len(complete) == 1,
            "current cold plan requires both complete public source endpoints")
    return complete[0]


def current_source_authority(raw, sources, plan):
    if plan is None or "native_source_authority" not in plan:
        return
    expected = plan["native_source_authority"]
    require(actual_pin(raw) == {name: expected[name] for name in ("bytes", "sha256")}
            and len(sources) == expected["paths"],
            "current cold plan native source authority differs from the complete reviewed bytes")


def native_contract(contract, *, source=None, distribution=None):
    native = contract.get("native_cold_qualification")
    require(type(native) is dict and native.get("schema") == "hepta.hia.selfhost-cold-replay.v2",
            "requires the native-v2 source contract")
    for name, expected in (("qualification_wall_limit_seconds", 180), ("cleanup_wall_limit_seconds", 3)):
        require(type(native.get(name)) is int and native[name] == expected, "cold budget differs")
    require(type(native.get("checks")) is list and len(native["checks"]) == 14
            and all(type(x) is str for x in native["checks"])
            and set(native["checks"]) == COLD_CHECKS, "cold checks differ")
    phases = native.get("phase_plan_catalog")
    require(type(phases) is list and len(phases) == 60, "cold phase catalog differs")
    ids, nodes = set(), 0
    for row in phases:
        require(type(row) is dict and type(row.get("id")) is str and row["id"] not in ids
                and type(row.get("node_count")) is int and row["node_count"] > 0
                and type(row.get("plan_sha256")) is str
                and re.fullmatch(r"[0-9a-f]{64}", row["plan_sha256"]) is not None
                and row["plan_sha256"] != "0" * 64, "invalid cold phase identity")
        ids.add(row["id"])
        nodes += row["node_count"]
    current = current_cold_plan(source, distribution)
    if current is not None:
        raw = json.dumps(native, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
        require(contract.get("profile") == current["profile"]
                and nodes == current["nodes"]
                and sha256(raw).hexdigest() == current["native_canonical_sha256"],
                "current cold plan differs from the complete reviewed native contract")
    else:
        require(nodes == 479882, "cold node total differs")
    expected_scheduler = {"archive_workers": 1, "max_pending_archives": 2,
                          "max_unsealed_phases": 4, "phase_workers": 2}
    require(type(native.get("scheduler")) is dict and native["scheduler"] == expected_scheduler
            and all(type(x) is int for x in native["scheduler"].values()),
            "cold scheduler or pending bounds differ")


def check_construction(boot):
    c = record(boot["construction"], {
        "scope", "original_root_count", "bootstrap_executable_count", "additional_trust_roots",
        "eighth_entry_source_rebuilt_equal", "all_seven_current_roots_source_rebuilt_equal",
        "whole_cold_qualified", "whole_native_delivery_qualified", "reports"}, "construction")
    require(c["scope"] == "original_seven_stage_native_construction_only", "construction scope differs")
    for name, expected in (("original_root_count", 7), ("bootstrap_executable_count", 8),
                           ("additional_trust_roots", 0)):
        require(type(c[name]) is int and c[name] == expected, "construction root count differs")
    require(c["eighth_entry_source_rebuilt_equal"] is True
            and c["all_seven_current_roots_source_rebuilt_equal"] is True
            and c["whole_cold_qualified"] is False
            and c["whole_native_delivery_qualified"] is False,
            "construction flags claim a different qualification scope")
    reports = record(c["reports"], {"construction", "preparation", "preseed"}, "construction reports")
    base = None
    for name, suffix in (("construction", "build/qualification.json"),
                         ("preparation", "preparation/report.json"), ("preseed", "preseed/report.json")):
        origin_reference(reports[name], suffix)
        directory = reports[name]["path"][:-(len(suffix) + 1)]
        require(base is None or base == directory, "construction report roots differ")
        base = directory
    return base


def check_root_derivation(hepta, boot, products, source_tree, custody, source_rows, base):
    d = record(boot["current_root_derivation"], {"name", "source_path", "source", "policy",
        "sha256_flat", "native_packer", "product", "independent_reference_author",
        "independent_complete_byte_comparison", "whole_cold_qualification_claimed"}, "current root derivation")
    require(d["name"] == DRIVER and d["source_path"] == "examples/hia_bootstrap/cold_qualification_driver.hepta"
            and d["independent_complete_byte_comparison"] is True
            and d["whole_cold_qualification_claimed"] is False, "current root derivation domain differs")
    require(pin(d["source"]) == source_rows.get(d["source_path"]), "current driver source pin differs")
    require(pin(d["product"]) == actual_pin(products[DRIVER]), "current driver product differs")
    author_name = "tools/generate_hia_cold_qualification_driver.py"
    author_pin = origin_reference(d["independent_reference_author"], author_name)
    author_raw = git_bytes(hepta, author_name, "100644", source_tree, custody)
    require(actual_pin(author_raw) == author_pin, "independent current-driver author differs")
    origin_reference(d["native_packer"], "preseed/products/cold_qualification_driver_packer-v1.tool")
    require(d["native_packer"]["path"] == base + "/preseed/products/cold_qualification_driver_packer-v1.tool",
            "current-driver packer belongs to another construction")
    p, s = pin(d["policy"]), pin(d["sha256_flat"])
    raw = products[DRIVER]
    require(p["bytes"] + s["bytes"] < len(raw), "current driver tail extent differs")
    require(actual_pin(raw[-s["bytes"]:]) == s
            and actual_pin(raw[-s["bytes"]-p["bytes"]:-s["bytes"]]) == p,
            "current driver policy/SHA complete bytes differ")
    return d


def frontend_sha_recipe(source_profile, source_manifest, image, driver_image, authors):
    """Check two separate complete SHA recipe domains without executing either."""
    require(source_profile in FRONT_NATIVE_SOURCE_PROFILES,
            "frontend SHA recipe source profile differs")
    source_manifest, image, driver_image = (
        pin(source_manifest, MIB), pin(image), pin(driver_image))
    recipe = FRONT_ROLLING_SHA_RECIPE
    # Once either complete endpoint identifies the explicit new recipe, a
    # mismatched source, image or author must not fall back to the old equality.
    if source_manifest == recipe["source_manifest"] or image == recipe["native_sha"]:
        require(source_profile == recipe["source_profile"]
                and source_manifest == recipe["source_manifest"]
                and image == recipe["native_sha"],
                "frontend SHA recipe source/output tuple differs")
        record(authors, recipe["authors"], "frontend SHA recipe authors")
        for name, expected in recipe["authors"].items():
            require(pin(authors[name]) == expected,
                    "frontend SHA recipe complete author differs: " + name)
        return recipe["profile"]
    require(type(authors) is dict and not authors,
            "shared frontend SHA recipe cannot import separate authors")
    require(image == driver_image, "frontend native SHA image differs from current driver")
    return "shared-current-driver-sha256-v1"


def check_frontend(front, boot, boot_raw, delivered, sources, source_rows, custody, hepta, source_tree):
    record(front, FRONT_FIELDS, "frontend")
    require(front["schema"] == "hepta.hia.native-distribution-frontend.v1"
            and front["target"] == "linux-x86_64"
            and front["entry_protocol"] == "hepta.hia.native-distribution-build.v1"
            and front["cold_only_protocol"] == "hepta.hia.native-distribution-cold.v1"
            and front["whole_cold_qualified"] is False
            and front["whole_native_distribution_qualified"] is False, "frontend profile or scope differs")
    bootstrap = record(front["bootstrap"], {"executables", "manifest"}, "frontend bootstrap binding")
    require(pin(bootstrap["manifest"], MIB) == actual_pin(boot_raw), "frontend binds a different bootstrap manifest")
    expected_boot = {name: pin(row, MIB if name == ENTRY else 64*MIB, fields={"path"})
                     for name, row in boot["executables"].items()}
    require(type(bootstrap["executables"]) is dict and set(bootstrap["executables"]) == set(expected_boot),
            "frontend bootstrap role set differs")
    for name, row in bootstrap["executables"].items():
        require(pin(row) == expected_boot[name], "frontend bootstrap executable differs: " + name)
    executable_rows = record(front["executables"], {"hia-native-distribution", "hia-subprocess-wheel"},
                             "frontend executables")
    for name, row in executable_rows.items():
        require(pin(row, fields={"path", "mode"}) == actual_pin(delivered[FRONT + "/bin/" + name])
                and row["path"] == "bin/" + name and type(row["mode"]) is int and row["mode"] == 0o500,
                "frontend executable bytes, path or installed mode differ")
    c = record(front["construction"], {"additional_trust_roots", "bootstrap_publication_count_unchanged",
        "complete_product_bytes_equal", "independent_rebuilds", "method", "native_packer_and_binder_executed",
        "receipts", "root_count", "root_names", "source_and_inputs_unchanged",
        "target_or_successor_compiler_used_for_compilation"}, "frontend construction")
    require(c["method"] == "seven-seed-native-assembly-projector-backend-packer"
            and c["root_names"] == list(ROOT_NAMES), "frontend native construction method/roots differ")
    for name, expected in (("additional_trust_roots", 0), ("bootstrap_publication_count_unchanged", 8),
                           ("independent_rebuilds", 2), ("root_count", 7)):
        require(type(c[name]) is int and c[name] == expected, "frontend construction count differs")
    require(c["complete_product_bytes_equal"] is True and c["native_packer_and_binder_executed"] is True
            and c["source_and_inputs_unchanged"] is True
            and c["target_or_successor_compiler_used_for_compilation"] is False,
            "frontend construction flags differ")
    require(type(c["receipts"]) is list and len(c["receipts"]) == 2, "frontend requires two construction receipt pins")
    for row in c["receipts"]:
        pin(row)
    require(c["receipts"][0]["sha256"] != c["receipts"][1]["sha256"], "duplicate frontend construction receipt")
    sm = front["source_manifest"]
    require(pin(sm, MIB, fields={"path"}) == actual_pin(delivered[FRONT + "/sources.hiasxm"])
            and sm["path"] == "sources.hiasxm", "frontend native-source manifest differs")
    rows = front["native_sources"]
    source_profile = frontend_source_profile(rows)
    for name, row in rows.items():
        require(name in sources and pin(row) == source_rows[name], "frontend native source differs: " + name)
    require(custody.native_file_manifest(delivered[FRONT + "/sources.hiasxm"]) == rows,
            "frontend HIASXM01 does not bind all fourteen source rows")
    binding = record(front["entry_binding"], {"order", "sha256", "table_offset"}, "frontend entry binding")
    order = [*ROOT_NAMES, ENTRY, "hia-subprocess-wheel"]
    pins = [expected_boot[name]["sha256"] for name in (*ROOT_NAMES, ENTRY)] + [executable_rows["hia-subprocess-wheel"]["sha256"]]
    require(binding["order"] == order and binding["sha256"] == pins
            and type(binding["table_offset"]) is int and binding["table_offset"] == 832,
            "frontend entry binding order, pins or offset differ")
    entry = delivered[FRONT + "/bin/hia-native-distribution"]
    require(entry[832:832 + 32*9] == b"".join(bytes.fromhex(x) for x in pins),
            "frontend actual entry table differs from all nine bound roles")
    p, s = pin(front["native_policy"]), pin(front["native_sha"])
    source_pin = actual_pin(source_manifest_bytes(rows))
    authors = {}
    recipe = FRONT_ROLLING_SHA_RECIPE
    if source_pin == recipe["source_manifest"] or s == recipe["native_sha"]:
        authors = {
            name: actual_pin(git_bytes(hepta, name, "100644", source_tree, custody))
            for name in recipe["authors"]
        }
    sha_recipe = frontend_sha_recipe(
        source_profile, source_pin, s,
        boot["current_root_derivation"]["sha256_flat"], authors)
    require(p["bytes"] + s["bytes"] < len(entry) and actual_pin(entry[-s["bytes"]:]) == s
            and actual_pin(entry[-s["bytes"]-p["bytes"]:-s["bytes"]]) == p,
            "frontend native policy/SHA complete bytes differ")
    wheel = delivered[FRONT + "/bin/hia-subprocess-wheel"]
    w = pin(front["subprocess_policy"])
    require(w["bytes"] < len(wheel) and actual_pin(wheel[-w["bytes"]:]) == w,
            "frontend subprocess policy complete bytes differ")
    return source_profile, sha_recipe


def admit(hepta, distribution, source, published, source_tree, distribution_tree, boot_raw, boot, custody):
    record(boot, BOOT_FIELDS, "bootstrap")
    require(boot["schema"] == "hepta.hia.native-bootstrap-distribution.v1"
            and boot["target"] == "linux-x86_64"
            and boot["source"] == {"repository": "TrillionniumFoundation/Hepta", **source},
            "bootstrap does not bind exact F and target")
    # F already contains its preceding delivery. Only these thirteen paths may
    # differ in its sole child D; unchanged payloads are still read and admitted.
    prefixes = (BOOT + "/", FRONT + "/")
    expected_paths = set(DELIVERY) | HISTORICAL_EVIDENCE
    require({n for n in source_tree if n.startswith(prefixes)} == expected_paths
            and {n for n in distribution_tree if n.startswith(prefixes)} == expected_paths,
            "unexpected delivery inventory: thirteen current paths and six retained historical records required")
    require({n:r for n,r in source_tree.items() if n not in DELIVERY}
            == {n:r for n,r in distribution_tree.items() if n not in DELIVERY},
            "D changed source outside the thirteen delivery paths")
    delivered = {name: git_bytes(distribution, name, mode, distribution_tree, custody,
                     MIB if name.endswith("manifest.json") or name.endswith("sources.hiasxm") or name == BOOT + "/bin/" + ENTRY else 64*MIB)
                 for name, mode in DELIVERY.items()}
    require(delivered[BOOT + "/manifest.json"] == boot_raw, "bootstrap manifest changed during admission")
    history = {}
    for name in sorted(HISTORICAL_EVIDENCE):
        raw = git_bytes(distribution, name, "100644", distribution_tree, custody)
        original = git_bytes(hepta, name, "100644", source_tree, custody)
        require(raw == original, "retained historical record changed between F and D: " + name)
        history[name] = {**actual_pin(raw), "git_mode": "100644"}
    for directory in (BOOT, FRONT):
        names = set()
        for path in (distribution / directory).rglob("*"):
            require(not path.is_symlink(), "delivery contains a symbolic link")
            name = path.relative_to(distribution).as_posix()
            if not path.is_dir():
                names.add(name)
            else:
                require(any(n.startswith(name + "/") for n in expected_paths), "undeclared delivery directory")
        require(names == {n for n in expected_paths if n.startswith(directory + "/")}, "undeclared or missing delivery file")
    for name, mode in DELIVERY.items():
        if mode == "100755":
            raw = delivered[name]
            require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
                    and struct.unpack_from("<H", raw, 18)[0] == 62, "delivery is not the declared x86-64 ELF")
    contract, sources = custody.admit_hepta_source_contract(hepta)
    native_contract(contract, source=source, distribution=published)
    authority_raw = custody.ordinary_bytes(hepta / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", MIB)
    authority = custody.native_json(authority_raw)
    record(authority, {"schema", "paths"}, "native source authority")
    require(authority["schema"] == "hepta.hia.native-source-authority.v1"
            and type(authority["paths"]) is list and authority["paths"] == sorted(sources)
            and 1 <= len(sources) <= 4096, "native source authority differs from complete frozen contract")
    current_source_authority(authority_raw, sources, current_cold_plan(source, published))
    source_rows, total = {}, 0
    for name, digest in sorted(sources.items()):
        raw = custody.ordinary_bytes(hepta / relative(name), 64*MIB, allow_empty=True)
        require(sha256(raw).hexdigest() == digest, "native source changed: " + name)
        source_rows[name] = actual_pin(raw)
        total += len(raw)
        require(total <= 2*1024*MIB, "source export exceeds the original two-GiB boundary")
    sm = source_manifest_bytes(source_rows)
    require(pin(boot["source_manifest"], MIB) == actual_pin(sm),
            "bootstrap HIASXM01 pin differs from complete physical F source")
    roots = record(boot["executables"], {*ROOT_NAMES, ENTRY}, "bootstrap executables")
    products = {}
    for name, row in roots.items():
        require(type(row) is dict and row.get("path") == "bin/" + name, "bootstrap root path differs")
        raw = delivered[BOOT + "/bin/" + name]
        require(pin(row, MIB if name == ENTRY else 64*MIB, fields={"path"}) == actual_pin(raw),
                "bootstrap executable differs: " + name)
        products[name] = raw
    require(boot["historical_initial_root_source"] == HISTORICAL_SOURCE
            and type(boot["historical_initial_root_inputs"]) is dict
            and set(boot["historical_initial_root_inputs"]) == set(ROOT_NAMES),
            "historical initial-root origin or inventory differs")
    for name in ROOT_NAMES:
        row = pin(boot["historical_initial_root_inputs"][name])
        require(row == HISTORICAL_ROOTS[name], "historical initial-root pin differs: " + name)
        if name != DRIVER:
            require(actual_pin(products[name]) == row, "unchanged initial-root bytes differ: " + name)
    base = check_construction(boot)
    check_root_derivation(hepta, boot, products, source_tree, custody, source_rows, base)
    front_raw = delivered[FRONT + "/manifest.json"]
    front = custody.native_json(front_raw)
    frontend_profile, sha_recipe = check_frontend(
        front, boot, boot_raw, delivered, sources, source_rows, custody, hepta, source_tree)
    return {"source": source, "distribution": published, "distribution_profile": PROFILE,
        "manifest_sha256": sha256(boot_raw).hexdigest(), "manifest_bytes": len(boot_raw),
        "native_source_count": len(sources), "native_source_bytes": total,
        # Keep the existing JSON-map field's domain. The actual binary manifest
        # has a separate explicit name and was reconstructed in full above.
        "source_manifest_sha256": sha256(custody.encoded(sources)).hexdigest(),
        "native_source_manifest": actual_pin(sm), "executables": roots, "evidence": {},
        "delivered_files": {name: {**actual_pin(raw), "git_mode": DELIVERY[name]}
                            for name, raw in delivered.items()},
        "frontend_manifest": actual_pin(front_raw),
        "frontend_native_source_profile": frontend_profile,
        "frontend_native_sha_recipe": sha_recipe,
        "retained_historical_evidence": history,
        "retained_history_is_current_construction_evidence": False,
        "delivered_executable_count": 10,
        "staging_execution_authority": {"root_names": list(ROOT_NAMES), "entry": ENTRY,
            "executable_count": 8, "native_source_count": len(sources),
            "frontend_executed_by_this_admission": False},
        "construction_report_references": boot["construction"]["reports"],
        "construction_reference_files_read": False,
        "construction_references_bound_by_expected_D": True,
        "qualification_scope": "transport and source custody only; fresh native execution chain remains required",
        "fresh_native_cold_qualified": False, "whole_native_qualified": False}, sources
