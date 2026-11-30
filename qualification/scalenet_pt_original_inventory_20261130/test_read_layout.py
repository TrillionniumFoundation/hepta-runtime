# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the already-generated public Torch PT; no new model or tensor load."""
import dataclasses
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import time
import unittest
from unittest import mock
import zipfile

import pickle_metadata
import read_layout

FIXTURE_SHA = "05a401dafb97f97bd7a69b718cd1b2b185411f3fde078f4b8fc829e417304282"
PROFILE_SHA = "e43ad6309b60f5074823793f6335928ad2bb289ede8d4528ac3ed441aac82442"


class MetadataControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ["SCALENET_PRIOR_PUBLIC_FIXTURE"])
        cls.parent = (root / "fixture.pt").read_bytes()
        encoded = (root / "PROFILE.json").read_bytes()
        assert len(cls.parent) == 4182829 and read_layout.sha(cls.parent) == FIXTURE_SHA
        assert len(encoded) == 18021 and read_layout.sha(encoded) == PROFILE_SHA
        cls.profile = json.loads(encoded)
        cls.pin = dict(bytes=len(cls.parent), sha256=FIXTURE_SHA,
            pickle_sha256=cls.profile["pickle_sha256"])
        with zipfile.ZipFile(io.BytesIO(cls.parent)) as archive:
            cls.pickle_raw = archive.read(cls.profile["layout"]["archive_prefix"] + "/data.pkl")

    def test_actual_retained_torch_metadata_matches_all_prior_layout_pins(self):
        observed = read_layout.scan_layout(self.parent, "PUBLIC_MANUFACTURED_ONLY", self.pin)
        self.assertEqual(observed["profile_proposal"], self.profile)
        self.assertEqual(len(observed["aliases"]), 30)
        self.assertEqual(observed["unmapped_storage_members"], [])
        self.assertEqual(observed["pickle_global_functions_executed"], 0)
        for key in ("native_parser_qualified", "compiled_original_layout_installed",
                    "original_positive_trial_qualified", "mutation_authority", "parameter_values_exported"):
            self.assertIs(observed[key], False)

    def test_complete_source_hash_refused_before_any_zip_or_pickle_decode(self):
        pin = dict(self.pin, sha256="0" * 64)
        with mock.patch.object(read_layout.zipfile, "ZipFile") as zip_open:
            with self.assertRaisesRegex(ValueError, "before ZIP"):
                read_layout.scan_layout(self.parent, "PUBLIC_MANUFACTURED_ONLY", pin)
        zip_open.assert_not_called()

    def test_complete_pickle_hash_refused_before_metadata_interpreter(self):
        pin = dict(self.pin, pickle_sha256="0" * 64)
        with mock.patch.object(pickle_metadata, "parse") as parser:
            with self.assertRaisesRegex(ValueError, "pinned pickle"):
                read_layout.scan_layout(self.parent, "PUBLIC_MANUFACTURED_ONLY", pin)
        parser.assert_not_called()

    def test_actual_crc_detects_changed_payload_even_in_manufactured_pin(self):
        raw = bytearray(self.parent)
        member = next(x for x in self.profile["layout"]["members"] if "/data/" in x["name"])
        raw[member["payload_offset"]] ^= 1
        pin = dict(self.pin, sha256=read_layout.sha(raw))
        with self.assertRaisesRegex(ValueError, "CRC"):
            read_layout.scan_layout(bytes(raw), "PUBLIC_MANUFACTURED_ONLY", pin)

    def test_selected_alias_is_refused_and_cannot_supply_original_authority(self):
        mapped, count = pickle_metadata.parse(self.pickle_raw)
        mapped["head.1.weight"] = dataclasses.replace(mapped["head.1.weight"],
            storage=mapped["head.0.weight"].storage)
        with mock.patch.object(pickle_metadata, "parse", return_value=(mapped, count)):
            with self.assertRaisesRegex(ValueError, "unaliased"):
                read_layout.scan_layout(self.parent, "PUBLIC_MANUFACTURED_ONLY", self.pin)
        self.assertNotIn(FIXTURE_SHA, {x["sha256"] for x in read_layout.PINS.values()})

    def test_forbidden_pickle_global_is_never_imported_or_invoked(self):
        raw = b"\x80\x02cos\nsystem\nX\x05\x00\x00\x00false\x85R."
        with mock.patch.object(os, "system") as forbidden:
            with self.assertRaisesRegex(ValueError, "global"):
                pickle_metadata.parse(raw)
        forbidden.assert_not_called()


if __name__ == "__main__":
    start, cpu = time.monotonic(), time.process_time()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MetadataControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sources = {}
    for name in ("pickle_metadata.py", "read_layout.py", "test_read_layout.py"):
        raw = (Path(__file__).resolve().parent / name).read_bytes()
        sources[name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    usage = resource.getrusage(resource.RUSAGE_SELF)
    record = dict(schema="hepta.scalenet.metadata.inventory.controls.v1",
        all_pass=result.wasSuccessful(), controls_run=result.testsRun,
        source=sources, actual_preexisting_public_torch_fixture=True,
        fixture_sha256=FIXTURE_SHA, previous_profile_sha256=PROFILE_SHA,
        new_torch_saves=0, torch_imports=0, torch_loads=0,
        original_checkpoint_reads=0, model_forwards=0, gradient_calls=0,
        compiled_original_layout_installed=False, production_eligible=False,
        control_body_cpu_seconds=time.process_time()-cpu,
        control_body_wall_seconds=time.monotonic()-start,
        whole_test_process_cpu_seconds=usage.ru_utime+usage.ru_stime)
    output = os.environ.get("SCALENET_METADATA_CONTROL_RESULT")
    if output:
        read_layout.put(Path(output), record)
    print("SCALENET_METADATA_CONTROLS " + json.dumps(record, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
