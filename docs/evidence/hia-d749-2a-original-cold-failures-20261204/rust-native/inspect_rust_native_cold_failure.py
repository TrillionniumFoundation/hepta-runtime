#!/usr/bin/env python3
"""Read the original d749/2a installed campaign failure; never execute retained native images."""
from __future__ import annotations
import argparse
from hashlib import sha256, sha1
import json
from pathlib import Path, PurePosixPath
import struct
import time
import zipfile

ZIP_PIN = (338462961, "6e74c97ba0fc77e96c865c46780a1fe9516ab4e66f6b8bd866cb3100dee88715")
HEAD = "2a03549ad6e9a6bf616a182b3888d10bdb2e134b"
PREFIX = "hia-current-rust-native/native/acceptance/default-distribution/omitted/work-0/cold.native-cold/"
SOURCE_PINS = {
    "tools/generate_hia_cold_master_archive.py":
        (21211, "0e1c7d4becd82716689417959aea0e9e0c5795035c8bb20e569598a765f8c333", "991a617a949744a648a3f1def9033f0aaf2f55ea"),
    "tools/generate_hia_cold_replay_owner.py":
        (27799, "15cc60850ab6514f7123c0e3fda7fe762ca46415a0da3f026d0b8f1b00152954", "37283df71cac4ed842bd8545f56c7ee159452094"),
    "tools/hia_native_cold_construct.py":
        (13307, "a989eedf055d4c78997964caed380e4bbad8ff23f95d2a64d2fc151f99246ac8", "952e3022e13613439926a1a5dc3a9c1a9ff4321e"),
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

def stream_pin(stream, size=None):
    count, digest = 0, sha256()
    while size is None or count < size:
        data = stream.read(1048576 if size is None else min(1048576, size - count))
        if not data:
            break
        count += len(data)
        digest.update(data)
    require(size is None or count == size, "truncated complete stream")
    return {"bytes": count, "sha256": digest.hexdigest()}

def decode_owner(raw):
    require(len(raw) >= 256 and raw[:8] == b"HIACOR01", "original native owner magic")
    words = struct.unpack_from("<32Q", raw)
    event_count, tracked_count = words[16], words[18]
    require(event_count <= 16384 and tracked_count <= 4096
            and len(raw) == 256 + tracked_count * 48 + event_count * 40, "owner full extent")
    require(words[6:8] == (180, 3000000000) and words[5] == words[4] + 180000000000,
            "original 180+3 owner budget changed")
    require(words[1] == 2 and words[9] == 124 and words[10] == 1, "original timed-out cold observation")
    require(words[11:14] == (0, 1, 1) and words[14:16] == (0, 0)
            and words[17] == 0 and words[21:23] == (0, 1) and words[24] == 0,
            "actual cleanup/ECHILD observation changed")
    require(words[25:] == (4096, 16384, 65536, 1, 0, 0, 0), "owner bounds changed")
    require(words[19] >= words[5] and words[20] == words[19] + 3000000000
            and words[19] <= words[23] <= words[20], "original timeout/cleanup endpoints")
    tracked = [struct.unpack_from("<6Q", raw, 256 + i * 48) for i in range(tracked_count)]
    at = 256 + tracked_count * 48
    events = [struct.unpack_from("<5Q", raw, at + i * 40) for i in range(event_count)]
    require(all(words[4] <= event[1] <= words[23] for event in events), "original event outside owner interval")
    require(len({row[0] for row in tracked}) == tracked_count, "duplicate tracked child")
    return {**pin(raw), "raw_hex": raw.hex(), "header_words": list(words),
            "source_header_status": words[1], "qualification_pid": words[8],
            "leader_returncode": words[9], "timed_out": bool(words[10]),
            "qualification_limit_seconds": words[6], "cleanup_limit_ns": words[7],
            "origin_ns": words[4], "deadline_ns": words[5], "cleanup_started_ns": words[19],
            "work_until_cleanup_ns": words[19] - words[4],
            "timeout_observation_overshoot_ns": words[19] - words[5],
            "cleanup_finished_ns": words[23], "cleanup_elapsed_ns": words[23] - words[19],
            "final_direct_children": words[24], "observed_echild": bool(words[13]),
            "leader_reaped": bool(words[22]), "cleanup_complete": bool(words[12]),
            "event_count": event_count, "tracked_count": tracked_count,
            "tracked_children": [list(row) for row in tracked], "events": [list(row) for row in events]}

def archive_members(z, name, inventory, phase, declared):
    info = z.getinfo(name)
    if info.file_size == 0:
        return {"id": phase, "status": "empty_original_archive", **inventory[name]}
    with z.open(name) as stream:
        header = stream.read(64)
        require(len(header) == 64, "truncated phase archive header")
        magic, count, nodes, plan_bytes = struct.unpack_from("<8s3Q", header)
        require(magic == b"HIAQAR01" and 1 <= count <= 4096, "original archive format")
        require(nodes == declared["node_count"] and header[32:].hex() == declared["plan_sha256"],
                "phase archive changed its original plan")
        names, members = set(), []
        for unused in range(count):
            record = stream.read(176)
            require(len(record) == 176, "truncated archive member header")
            name_size, size = struct.unpack_from("<2Q", record)
            require(1 <= name_size <= 127 and size <= 1000000000, "original archive member bounds")
            member = record[48:48 + name_size].decode("utf-8")
            require(b"\0" not in record[48:48 + name_size] and record[48 + name_size:] == bytes(128 - name_size),
                    "archive member name padding")
            require(not PurePosixPath(member).is_absolute() and len(PurePosixPath(member).parts) == 1
                    and member not in {".", ".."} and member not in names, "archive member name")
            names.add(member)
            actual = stream_pin(stream, size)
            require(actual["sha256"] == record[16:48].hex(), "complete archive member hash")
            external = PREFIX + "cold/qualification/" + phase + "/" + member
            require(external in inventory
                    and actual == {key: inventory[external][key] for key in ("bytes", "sha256")},
                    "archive must match the actual original phase file")
            members.append({"name": member, **actual})
        require(stream.read(1) == b"", "original archive trailing bytes")
    actual_members = {n.rsplit("/", 1)[1] for n in inventory
                      if n.startswith(PREFIX + "cold/qualification/" + phase + "/")}
    require(names == actual_members and "evidence.hiaqj" in names, "complete original phase member inventory")
    return {"id": phase, "status": "complete_archive_bytes_and_plan_verified",
            **inventory[name], "members": members, "nodes": nodes, "plan_bytes": plan_bytes,
            "plan_sha256": declared["plan_sha256"],
            "native_archive_custody_or_journal_semantics_requalified": False}

def inspect(path, source_root, inventory_output):
    started = time.monotonic_ns()
    with path.open("rb") as source:
        zip_pin = stream_pin(source)
    require((zip_pin["bytes"], zip_pin["sha256"]) == ZIP_PIN, "original artifact complete ZIP pin")
    sources = {}
    for name, (size, expected, blob) in SOURCE_PINS.items():
        raw = (source_root / name).read_bytes()
        require((len(raw), sha256(raw).hexdigest()) == (size, expected), "source pin: " + name)
        require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob, "source Git blob")
        sources[name] = {**pin(raw), "git_blob": blob}
    with zipfile.ZipFile(path) as z:
        inventory = {}
        for info in z.infolist():
            name = info.filename
            require(name not in inventory and not PurePosixPath(name).is_absolute()
                    and ".." not in PurePosixPath(name).parts and not info.is_dir(), "ZIP member name")
            with z.open(info) as member:
                actual = stream_pin(member)
            require(actual["bytes"] == info.file_size, "complete ZIP member size")
            inventory[name] = {**actual, "crc32": info.CRC, "compressed_bytes": info.compress_size}
        require(len(inventory) == 2262 and sum(row["bytes"] for row in inventory.values()) == 1406747687,
                "original complete ZIP inventory")
        inventory_raw = json.dumps(inventory, sort_keys=True, indent=2).encode() + b"\n"
        with inventory_output.open("xb") as target:
            target.write(inventory_raw)
        campaign_raw = z.read("hia-current-rust-native/native/report.json")
        acceptance_raw = z.read("hia-current-rust-native/native/acceptance/report.json")
        campaign, acceptance = json.loads(campaign_raw), json.loads(acceptance_raw)
        expected_sources = {
            "hepta": {"commit": HEAD, "tree": "b18e30cf14f211b24b94ae4122ca40c3ac5132d8"},
            "runtime": {"commit": "d7498afe6257cdd4f70a0eaf382f8f442e77d526",
                        "tree": "c8adf235f449e7dee1be086ab6abdc12c145c117"},
        }
        require(campaign["sources"] == acceptance["sources"] == expected_sources
                and campaign["status"] == acceptance["status"] == "HOLD"
                and campaign["checks"] == acceptance["checks"] == {}
                and campaign["cleanup_errors"] == acceptance["cleanup_errors"] == []
                and acceptance["transport_sessions"] == []
                and len(campaign["commands"]) == len(acceptance["commands"]) == 1,
                "original same-source failed campaign boundary")
        require(campaign["candidate"]["selection"]["commit"] == HEAD
                and campaign["candidate"]["sha256"] == "3a36b428fd66e44701c9e8bc6b6156cb0c367423251ab1adb51704a60f47d135",
                "original current selector changed")
        require(campaign["catalogs"]["native"] == campaign["catalogs"]["runtime"]
                == {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"}
                and campaign["catalogs"]["deployment"]
                == {"bytes": 233059, "sha256": "227a37f5d73133b98fec398a9d6f1b46a0f9adb4c25c5664d25540bdbd3498d2"},
                "original complete catalog pins changed")
        require(campaign["commands"][0] == json.loads(z.read("hia-current-rust-native/native/acceptance.command.json"))
                and acceptance["commands"][0] == json.loads(z.read("hia-current-rust-native/native/acceptance/public-default-and-false.command.json")),
                "original complete command receipts changed")
        for command, prefix in ((campaign["commands"][0], "hia-current-rust-native/native/acceptance"),
                                (acceptance["commands"][0], "hia-current-rust-native/native/acceptance/public-default-and-false")):
            require(command["exit_code"] == 1 and command["automatic_retry"] is False
                    and command["timed_out"] is False, "original outer failure changed")
            for stream in ("stdout", "stderr"):
                require(pin(z.read(prefix + "." + stream)) == command[stream],
                        "complete original outer output mismatch")
        require(not any(name.startswith("hia-current-rust-native/native/lifecycle/") for name in inventory),
                "unrecorded lifecycle output cannot be assigned a success")
        rust_parent_raw = z.read("hia-current-rust-native/report.json")
        rust_parent = json.loads(rust_parent_raw)
        require(rust_parent["sources"] == expected_sources and rust_parent["status"] == "HOLD"
                and rust_parent["cleanup_errors"] == []
                and rust_parent["checks"] == {"complete_same_source_private_rust_release_admitted": True}
                and rust_parent["catalogs"] == campaign["catalogs"]
                and len(rust_parent["commands"]) == 1,
                "original common Rust/native parent boundary changed")
        rust_command = rust_parent["commands"][0]
        require(rust_command == json.loads(z.read("hia-current-rust-native/native.command.json"))
                and rust_command["exit_code"] == 1 and rust_command["automatic_retry"] is False
                and rust_command["timed_out"] is False,
                "original common Rust/native child command")
        for stream in ("stdout", "stderr"):
            require(pin(z.read("hia-current-rust-native/native." + stream)) == rust_command[stream],
                    "complete original common Rust/native output mismatch")
        release = rust_parent["private_rust_release"]
        require(release["source_commit"] == expected_sources["runtime"]["commit"]
                and release["source_tree"] == expected_sources["runtime"]["tree"]
                and release["archive"] == {"bytes": 11039252, "sha256":
                    "c1577dbe37b9da36b9ac3226ecf585d9fea89cff342a4b36245e8677a0743601"}
                and release["manifest"] == {"bytes": 21401, "sha256":
                    "09b124858c15d6dc037ac0a61cab0c04adffa06fc681f695c227fd4a577917dd"},
                "original fresh exact-source release admission")
        download_pins_raw = z.read("hia-rust-release-input/download-pins.json")
        require(json.loads(download_pins_raw) == {key: release[key] for key in ("archive", "manifest")},
                "original complete download pins")
        release_prefix = "hia-current-rust-native/release/"
        actual_release_names = {name[len(release_prefix):] for name in inventory if name.startswith(release_prefix)}
        require(len(release["members"]) == 117 and set(release["members"]) == actual_release_names,
                "all retained release files must be present exactly")
        retained_release = {}
        for name, original in release["members"].items():
            actual = {key: inventory[release_prefix + name][key] for key in ("bytes", "sha256")}
            require(actual == {key: original[key] for key in ("bytes", "sha256")},
                    "complete retained release bytes differ: " + name)
            retained_release[name] = actual
        manifest_raw = z.read(release_prefix + "hepta-runtime/manifest.json")
        manifest = json.loads(manifest_raw)
        require(pin(manifest_raw) == release["manifest"]
                and manifest["source_commit"] == expected_sources["runtime"]["commit"]
                and manifest["source_tree"] == expected_sources["runtime"]["tree"],
                "retained original release manifest/source binding")
        source_inventory_name = "hia-current-rust-native/complete-source-inventory.json"
        require({key: inventory[source_inventory_name][key] for key in ("bytes", "sha256")}
                == rust_parent["complete_source_inventory"],
                "complete original source inventory bytes")
        outer = json.loads(z.read("hia-current-rust-native/native/acceptance/default-distribution/omitted/work-0/cold.native-cold.observer/build.json"))
        require(outer["source_head"] == HEAD and outer["passed"] is False and len(outer["calls"]) == 1,
                "original failed current source binding")
        call = outer["calls"][0]
        require(call["label"] == "native-owner" and call["terminal"] is True
                and call["returncode"] == 74 and call["timeout_seconds"] == 756
                and call["stdout"]["bytes"] == call["stderr"]["bytes"] == 0, "original native-owner failure")
        for stream in ("stdout", "stderr"):
            require(pin(z.read("hia-current-rust-native/native/acceptance/default-distribution/omitted/work-0/cold.native-cold.observer/native-owner." + stream)) == call[stream],
                    "original complete native-owner stream")
        stages = []
        for number in range(7):
            parent = PREFIX + "toolchain/build-evidence/s" + str(number) + "/"
            receipt = z.read(parent + "driver.receipt")
            journal = inventory[parent + "evidence.hiaqj"]
            require(len(receipt) == 64 and receipt[:8] == b"HIAQOK01", "original stage success receipt")
            nodes, plan_bytes, journal_bytes = struct.unpack_from("<3Q", receipt, 8)
            require(journal_bytes == journal["bytes"] and receipt[32:].hex() == journal["sha256"],
                    "complete original stage journal binding")
            stages.append({"id": number, "nodes": nodes, "plan_bytes": plan_bytes,
                           "receipt": pin(receipt), "journal": journal})
        build = z.read(PREFIX + "toolchain/build.receipt")
        require(len(build) == 128 and build[:8] == b"HIATBOK1"
                and struct.unpack_from("<3Q", build, 8) == (1, 7, 1898), "native seven-stage source construction")
        contract_path = PREFIX + "cold/source/docs/HIA_SELFHOST_CORE_SUPPORT.json"
        contract_raw = z.read(contract_path)
        require(pin(contract_raw) == {"bytes": 371573,
                "sha256": "e689bb771b065bae1fe5c1eeeb402b0f515bb2dc1bd3cd73523c485bf523ae9e"},
                "original native-produced source contract unchanged at 2a")
        contract = json.loads(contract_raw)
        required_sources = json.loads(z.read(PREFIX + "cold/source/docs/HIA_NATIVE_SOURCE_AUTHORITY.json"))["paths"]
        actual_sources = {name[len(PREFIX + "cold/source/"):] for name in inventory
                          if name.startswith(PREFIX + "cold/source/")}
        require(len(required_sources) == len(actual_sources) == 1898 and set(required_sources) == actual_sources,
                "all original authority source members")
        pins = contract["source_identity"]["files"]
        require(len(pins) == 1897 and set(pins) | {"docs/HIA_SELFHOST_CORE_SUPPORT.json"} == actual_sources,
                "complete source contract file domain")
        require(all(inventory[PREFIX + "cold/source/" + name]["sha256"] == expected
                    for name, expected in pins.items()), "one full original source differs from contract")
        qualification = contract["native_cold_qualification"]
        phases = qualification["phase_plan_catalog"]
        require(len(phases) == 60 and sum(row["node_count"] for row in phases) == 479882
                and qualification["qualification_wall_limit_seconds"] == 180
                and qualification["cleanup_wall_limit_seconds"] == 3 and len(qualification["checks"]) == 14,
                "original qualification domain or budgets changed")
        owner = decode_owner(z.read(PREFIX + "cold/process-owner.receipt"))
        subproc = z.read(PREFIX + "01-cold.receipt")
        require(len(subproc) == 128 and subproc[:8] == b"HIASBR01", "original subprocess receipt")
        declared = {row["id"]: row for row in phases}
        archives, journals = [], []
        for phase in declared:
            n = PREFIX + "cold/qualification/" + phase + ".hiaqar"
            journal = PREFIX + "cold/qualification/" + phase + "/evidence.hiaqj"
            if journal in inventory:
                journals.append({"id": phase, **inventory[journal],
                                 "declared_nodes": declared[phase]["node_count"]})
            if n in inventory:
                archives.append(archive_members(z, n, inventory, phase, declared[phase]))
        complete = [row for row in archives if row["status"] == "complete_archive_bytes_and_plan_verified"]
        missing = sorted(set(declared) - {row["id"] for row in journals})
        bfiles = {name: inventory[PREFIX + "cold/qualification/base/" + name + ".flat"] for name in ("B1", "B2", "B3")}
        require(len({(row["bytes"], row["sha256"]) for row in bfiles.values()}) == 1, "original B1/B2/B3 differ")
    return {
        "schema": "hepta.runtime.d749-2a-rust-native-original-cold-timeout-readback.v1",
        "readback_passed": True, "original_ci_qualified": False, "original_result_changed": False,
        "source_head": HEAD, "run_id": 47305035909, "job_id": 144961241879, "artifact_id": 15827984877,
        "artifact": zip_pin, "whole_artifact_members": len(inventory),
        "whole_artifact_uncompressed_bytes": sum(row["bytes"] for row in inventory.values()),
        "whole_artifact_crc_and_sha256_read": True, "whole_inventory": pin(inventory_raw),
        "source_pins": sources, "original_outer_observer": outer,
        "original_campaign": {"pin": pin(campaign_raw), "document": campaign},
        "original_acceptance": {"pin": pin(acceptance_raw), "document": acceptance},
        "original_rust_native_parent": {"pin": pin(rust_parent_raw), "document": rust_parent},
        "retained_private_release": {
            "original_same_source_admission_reported_passed": True,
            "all_117_retained_file_bytes_match_original_admission": True,
            "retained_members": retained_release,
            "download_pins": pin(download_pins_raw),
            "original_manifest": pin(manifest_raw),
            "original_complete_source_inventory": rust_parent["complete_source_inventory"],
            "tar_archive_reconstructed_or_executed_in_this_readback": False,
            "native_or_rust_images_executed_in_this_readback": False,
        },
        "original_pair": expected_sources, "recorded_mcp_transport_sessions": [],
        "installed_mcp_or_lifecycle_qualified": False,
        "actual_seven_stage_construction": {"stages": stages, "receipt": pin(build), "source_count": 1898},
        "actual_original_source_contract": pin(contract_raw), "all_1898_source_files_present": True,
        "all_1897_contract_source_hashes_match": True,
        "original_cold_owner": owner, "original_cold_subprocess": {**pin(subproc), "raw_hex": subproc.hex()},
        "planned_phases": 60, "planned_nodes": 479882, "original_checks": 14,
        "phase_journals_present": len(journals), "phase_journals": journals,
        "complete_phase_archive_byte_inventories": len(complete),
        "complete_phase_archive_declared_nodes": sum(row["nodes"] for row in complete),
        "phase_archives": archives, "phase_journals_absent": missing,
        "original_b1_b2_b3": bfiles,
        "first_cause": "original_180_second_cold_qualification_timeout_after_successful_seven_stage_source_construction",
        "old_frozen_contract_mismatch_reproduced": False,
        "component_performance_cause_established": False,
        "no_native_images_executed": True, "no_jobs_replayed": True, "no_budgets_changed": True,
        "journal_semantics_and_native_archive_custody_requalified": False,
        "observer_elapsed_ns": time.monotonic_ns() - started,
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.artifact, args.source_root, args.inventory)
    raw = json.dumps(report, sort_keys=True, indent=2).encode() + b"\n"
    with args.output.open("xb") as output:
        output.write(raw)
    print(json.dumps({"readback_passed": report["readback_passed"], "report": pin(raw),
                      "first_cause": report["first_cause"],
                      "complete_phase_archives": report["complete_phase_archive_byte_inventories"],
                      "complete_phase_declared_nodes": report["complete_phase_archive_declared_nodes"],
                      "journals_present": report["phase_journals_present"],
                      "planned_phases": 60, "planned_nodes": 479882,
                      "elapsed_ns": report["observer_elapsed_ns"]}, sort_keys=True))

if __name__ == "__main__":
    main()

