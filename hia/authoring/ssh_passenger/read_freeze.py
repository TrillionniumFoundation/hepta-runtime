#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read every native byte from the three actual freeze publication orderings."""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, execution = (getattr(args, name).resolve(strict=True) for name in ("runtime", "build", "execution"))
    out = args.output.absolute(); out.mkdir(parents=True, exist_ok=False)
    report = json.loads((execution / "report.json").read_bytes())
    construction = json.loads((build / "BUILD.json").read_bytes())
    assert report["status"] == "NATIVE_PASSENGER_FREEZE_PASS" and report["original_build"] == PIN((build / "BUILD.json").read_bytes())
    assert all(PIN((root / name).read_bytes()) == identity for name, identity in report["sources"].items())
    reader = root / "authoring/ssh_passenger/read_actor.py"
    spec = importlib.util.spec_from_file_location("passenger_complete_native_reader", reader)
    native = importlib.util.module_from_spec(spec); spec.loader.exec_module(native)
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    modules, cache, cases = {}, {}, []
    for policy, label in native.LABELS.items():
        manifest = Path(construction["members"][label]["manifest_path"])
        expected = construction["members"][label]["manifest"]
        assert PIN(manifest.read_bytes()) == expected
        modules[policy] = NativeModule(manifest, manifest_sha256=expected["sha256"])
    for case in report["cases"]:
        folder = execution / case["name"]
        events = None
        for name, expected in case["files"].items():
            compressed = (folder / (name + ".gz")).read_bytes()
            assert PIN(compressed) == expected["gzip"]
            raw = gzip.decompress(compressed)
            assert PIN(raw) == expected["raw"] and raw == (folder / name).read_bytes()
            if name == "native-calls.bin":
                events = sorted((native.decode(frame) for frame in native.frames(raw)), key=lambda event: event["sequence"])
        assert events and [event["sequence"] for event in events] == list(range(1, len(events) + 1))
        counts = {label: 0 for label in native.LABELS.values()}
        for event in events:
            native.replay(modules[event["policy"]], event, cache)
            counts[native.LABELS[event["policy"]]] += 1
        value = json.loads((folder / "stdout.json").read_bytes())
        assert PIN((folder / "stdout.json").read_bytes()) == case["stdout"] and value == case["observed"]
        mode = value["ordering"]
        assert value["caller_kind"] == 1 and value["owner_join_before_unblock"] == (mode == 1)
        assert value["owner_clear_tid"] == 0 and value["allocated"] == value["freed"] == 1
        assert value["spawned"] == value["reaped"] == value["entry_calls"] == value["guard_drops"] == int(mode == 3)
        assert value["unused_entry_drops"] == int(mode != 3)
        assert bool(counts["child"]) == (mode == 3)
        cases.append(dict(name=case["name"], native_calls=len(events), policy_calls=counts,
            actual_original_ordering=value, complete_input_work_output_equal=True))
    for session in cache.values():
        session.close()
    result = dict(schema="hepta.runtime.ssh-passenger.freeze-read.v1", status="NATIVE_PASSENGER_FREEZE_READ_PASS",
        reader=PIN(Path(__file__).read_bytes()), native_reader=PIN(reader.read_bytes()),
        execution=PIN((execution / "report.json").read_bytes()), cases=cases,
        native_calls=sum(case["native_calls"] for case in cases), kernel_applications_replayed=0,
        original_actor_bytes_unchanged=True, complete_master_passenger_composition=False,
        public_async_integrated=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in ("status", "native_calls", "kernel_applications_replayed")}))


if __name__ == "__main__":
    main()
