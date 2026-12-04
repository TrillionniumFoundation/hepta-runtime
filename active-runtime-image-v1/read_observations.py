"""Read retained data only; do not execute the observed image or project source."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def pin(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def read(name):
    raw = (ROOT / name).read_bytes()
    return raw, json.loads(raw)


def content(value):
    structured = value.get("structuredContent")
    if structured is not None:
        return structured
    texts = [item["text"] for item in value["content"] if item["type"] == "text"]
    assert len(texts) == 1
    return json.loads(texts[0])


def api(name):
    _, wrapper = read(name)
    assert wrapper.get("isError") is not True
    return json.loads(wrapper["structuredContent"]["content"])


def main():
    inputs = {}
    for path in sorted(ROOT.rglob("*")):
        if path.is_file() and path.name not in ("review.json", "review.stdout"):
            inputs[str(path.relative_to(ROOT))] = pin(path.read_bytes())
    _, launch_raw = read("active-image-readonly-start.json")
    launch = content(launch_raw)
    assert launch["job"]["id"] == "1a2434b3696-e37d-be07"
    assert launch["job"]["host"] == "mac" and launch["reused"] is False
    _, status_raw = read("active-image-readonly-status.json")
    status = content(status_raw)
    assert status["job_id"] == launch["job"]["id"]
    assert status["state"] == "succeeded" and status["exit_code"] == 0
    assert not status["timed_out"] and not status["cancelled"]
    assert status["output_complete"] and status["output_durable"]
    assert status["log_truncated"] == {"stdout": False, "stderr": False}
    _, read_raw = read("active-image-readonly-read.json")
    page = content(read_raw)
    assert page["job_id"] == launch["job"]["id"]
    stdout = bytes.fromhex(page["stdout"]["bytes_hex"])
    for name in ("stdout", "stderr"):
        entry = page[name]
        raw = bytes.fromhex(entry["bytes_hex"])
        assert entry["offset"] == 0 and entry["eof"]
        assert entry["next_offset"] == entry["size"] == len(raw)
        assert raw.decode("utf-8") == entry["text"]
    assert len(stdout) == 2322 and page["stderr"]["size"] == 0
    observation = json.loads(stdout)
    assert observation["pid"] == 58237
    assert observation["process_before"] == observation["process_after"]
    assert observation["process_before"]["returncode"] == 0
    assert observation["process_before"]["stdout"] == (
        "58237 Wed Dec  2 20:26:12 2026     "
        "/Users/qianqi/.local/lib/hepta-runtime/current/hepta-runtime\n"
    )
    assert observation["current_link_before"] == observation["current_link_after"]
    image = observation["image"]
    assert image["before"] == image["after"]
    assert image["bytes"] == 17135680
    assert image["sha256"] == "ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741"
    _, independent_raw = read("physical-binary-file-info.json")
    independent = content(independent_raw)
    assert independent["sha256"] == image["sha256"]
    assert independent["size"] == image["bytes"]
    assert independent["path"] == observation["physical_image_path"]
    stamp = image["before"]
    assert independent["version"] == ":".join(str(stamp[k]) for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns"))
    assert independent["metadata"]["mode"] == stamp["mode"] & 0o7777
    assert independent["metadata"]["link_count"] == 1
    mapped = observation["text_vnodes"]
    assert mapped["returncode"] == 0 and mapped["stderr"] == ""
    records = []
    pid = None
    for line in mapped["stdout"].splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("f"):
            records.append({"f": line[1:]})
        else:
            assert records
            records[-1][line[0]] = line[1:]
    assert pid == observation["pid"]
    matches = [row for row in records if row.get("n") == independent["path"]]
    assert len(matches) == 1
    mapped_image = matches[0]
    assert mapped_image["f"] == "txt" and mapped_image["t"] == "REG"
    assert int(mapped_image["D"], 16) == stamp["dev"]
    assert int(mapped_image["i"]) == stamp["ino"]
    assert int(mapped_image["s"]) == stamp["size"]
    raw_manifest, manifest = read("release-manifest.original.json")
    assert pin(raw_manifest)["sha256"] == "bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c"
    assert manifest["schema"] == "hepta-runtime.local-successor-release.v1"
    assert manifest["artifacts"]["hepta-runtime"] == image["sha256"]
    assert len(manifest["source_sha256"]) == 521
    base = api("active-base-commit-api.json")
    assert base["sha"] == manifest["base_commit"] == "09464736e815940ee4c5bf91d36f6c84a3faee2c"
    assert base["tree"]["sha"] == manifest["base_tree"] == "47d589e794d4cba3104b477af2ee752330231753"
    main_commit = api("main-commit-api.json")
    candidate_commit = api("r10-commit-api.json")
    assert main_commit["sha"] == "0d6496483b0119bc8a55ee08779ac4e4d4ec0366"
    assert candidate_commit["sha"] == "01ab246fa19ce190db2969c1956d425c265bbbcc"
    source_comparison = {}
    for name in ("jobs_inventory_source.rs", "jobs.rs", "pty.rs"):
        before = (ROOT / "source/main" / name).read_bytes()
        after = (ROOT / "source/r10" / name).read_bytes()
        declared = manifest["source_sha256"].get("src/mcp/runtime/" + name)
        source_comparison[name] = {"main": pin(before), "candidate": pin(after),
            "installed_manifest_sha256": declared,
            "manifest_matches_main_bytes": declared == pin(before)["sha256"],
            "manifest_matches_candidate_bytes": declared == pin(after)["sha256"]}
    assert source_comparison["jobs_inventory_source.rs"]["manifest_matches_main_bytes"]
    assert not source_comparison["jobs_inventory_source.rs"]["manifest_matches_candidate_bytes"]
    main_inventory = (ROOT / "source/main/jobs_inventory_source.rs").read_text()
    candidate_inventory = (ROOT / "source/r10/jobs_inventory_source.rs").read_text()
    assert "durable inventory source entry bound exceeded" in main_inventory
    assert "durable inventory source entry bound exceeded" not in candidate_inventory
    _, live = read("initial-live-observations.json")
    first = content(live["process_list_first"])
    assert first["validation_pending"] and not first["inventory_complete"]
    continuation = live["process_list_continuation"]
    assert continuation["isError"]
    assert continuation["content"] == [{"type": "text", "text": "durable inventory source entry bound exceeded"}]
    report = {
        "schema": "runtime.active-installed-observation-independent-readback.v1",
        "scope": "COMPLETE_RETAINED_DATA_READ_NO_PROJECT_OR_IMAGE_EXECUTION",
        "source_inputs": inputs,
        "original_probe_job": launch["job"]["id"],
        "original_stdout": pin(stdout),
        "probe_terminal": status,
        "host": "mac", "pid": observation["pid"],
        "process_identity_stable_between_observations": True,
        "selector_identity_stable_between_observations": True,
        "image_descriptor_identity_stable_during_full_read": True,
        "independent_file_info_hash_and_identity_equal": True,
        "observed_text_backing_vnode_matches_complete_file_read": True,
        "observed_text_backing_file": mapped_image,
        "image": image,
        "release_manifest": pin(raw_manifest),
        "manifest_source_file_count": len(manifest["source_sha256"]),
        "manifest_base_commit": base["sha"],
        "manifest_base_tree": base["tree"]["sha"],
        "manifest_build_argv": manifest["build_argv"],
        "manifest_compiler_claim": manifest["compiler_version"],
        "manifest_build_evidence_retrieved": False,
        "manifest_complete_source_bytes_retrieved": False,
        "manifest_base_is_complete_unmodified_source_head": False,
        "all_loaded_memory_bytes_attested": False,
        "current_source_revision_independently_attested": False,
        "current_candidate_installed": False,
        "current_candidate_source": candidate_commit["sha"],
        "current_candidate_tree": candidate_commit["tree"]["sha"],
        "main_source": main_commit["sha"],
        "main_tree": main_commit["commit"]["tree"]["sha"],
        "inventory_source_comparison": source_comparison,
        "live_original_inventory_terminal": "REFUSED_SOURCE_ENTRY_BOUND",
        "candidate_source_old_entry_guard_removed": True,
        "new_product_tests_or_native_acceptance_executed": False,
        "active_service_or_binary_modified": False,
        "broad_requirements_closed": [],
    }
    destination = ROOT / "review.json"
    with destination.open("xb") as stream:
        stream.write((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
    print(json.dumps({"report": str(destination), "pin": pin(destination.read_bytes()),
        "pid": report["pid"], "image": image["sha256"],
        "mapped_backing_file_identity_equal": True,
        "base_commit": base["sha"], "candidate_installed": False}, sort_keys=True))


if __name__ == "__main__":
    main()
