#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete recipe metadata controls; these fixtures are not native execution."""
import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "hia_source_derived_distribution", Path(__file__).with_name("hia_source_derived_distribution.py"))
derived = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(derived)

# Complete fourteen-source tuple from both original frontend construction
# records. The original custody tests and actual F/D admission still verify
# physical Git-bound bytes; this suite only checks the new recipe relation.
SOURCE_ROWS = {
    "cold_sha256_alias_packer.hepta": (9032, "71e4d062e30c03d436ed1b7651652331b3dc5030929d02c69caeb485623274f7"),
    "cold_sha256_nonalias_rolling.hepta": (57761, "4f357a9d36c14aad381b9b35440fae48f7f656251954d576ad4487660f0fa6a0"),
    "cold_sha256_stream.hepta": (73499, "d2edf6e888abc06ae9dae60ee36f84772d5f9b49b52a40d0dc510265acbf955f"),
    "native_distribution_entry.hepta": (529039, "6e16e2efbe5827fab386d18697ec9ac7c1461236456fa3b909ed1169c5b8a74c"),
    "native_distribution_entry_bind.hepta": (58936, "c1b712cc0e2af5f591c14a89c1491ca88e38c51f0fe8cfeca5c9d23317dfebd3"),
    "native_distribution_entry_packer.hepta": (25415, "77cb46d69ea047164b08251ca54d343b968d75e2d0932000dd24023b77be0a61"),
    "seed_backend_filter_packer.hepta": (14278, "f41a8c261e8e0fee158b7c932745249f64a9190cba8f00eb2266ace0259c2633"),
    "seed_cold_endian_shift_backend.hepta": (159733, "260b905249e7f6156654444fadc4761ac9c32e7e7f0eef4ddcc32c69c00ce5ac"),
    "seed_div_backend.hepta": (122955, "c5007153e6c17394986218b804d64007a8f8d3dee492dc040c29281fd2061098"),
    "seed_word_backend.hepta": (122554, "dd4f080c48475fa10ac069b94991bf43b265a658a335039240db692c51d85329"),
    "selfhost.hepta": (474960, "4280fe2c1b14ee1345e92dd55927b5f4dc2cca35f34da02cca85832151a61359"),
    "source_build_packer.hepta": (23189, "7e57561ac5623e662b86549bdcf02c673f1192aadedebb69a7344b0f51616d69"),
    "subprocess_wheel.hepta": (127257, "57e8a6d5eb0295f37e6117ca68d05ca4da4db0633cf3c0f009c96fe49a7dc19d"),
    "subprocess_wheel_packer.hepta": (18852, "8a9c28a490af6147f14e03e3e02002597b366709be7d05b34ab40c63dd09268e"),
}
DRIVER_IMAGE = {
    "bytes": 89571,
    "sha256": "57c6739acffc0f29dd01b52db7cf38962cd2dd5cfc4359411e8c8043dcc029f6",
}


class FrontendShaRecipeTests(unittest.TestCase):
    def setUp(self):
        self.recipe = copy.deepcopy(derived.FRONT_ROLLING_SHA_RECIPE)
        self.rows = {
            "examples/hia_bootstrap/" + name: {"bytes": size, "sha256": digest}
            for name, (size, digest) in SOURCE_ROWS.items()
        }
        self.source_pin = derived.actual_pin(derived.source_manifest_bytes(self.rows))

    def check(self, **changes):
        values = {
            "source_profile": self.recipe["source_profile"],
            "source_manifest": self.source_pin,
            "image": self.recipe["native_sha"],
            "driver_image": DRIVER_IMAGE,
            "authors": self.recipe["authors"],
        }
        values.update(changes)
        return derived.frontend_sha_recipe(**values)

    def test_complete_normal_frontend_recipe_accepts_its_distinct_sha_image(self):
        self.assertEqual(len(self.rows), 14)
        self.assertEqual(derived.frontend_source_profile(self.rows), self.recipe["source_profile"])
        self.assertEqual(self.source_pin, self.recipe["source_manifest"])
        self.assertNotEqual(self.recipe["native_sha"], DRIVER_IMAGE)
        self.assertEqual(self.check(), "rolling-cold-endian-shift-sha256-v1")

    def test_each_complete_source_row_is_part_of_the_recipe(self):
        for name in self.rows:
            for field in ("bytes", "sha256"):
                with self.subTest(name=name, field=field):
                    changed = copy.deepcopy(self.rows)
                    changed[name][field] = (
                        changed[name][field] + 1 if field == "bytes" else "f" * 64)
                    changed_pin = derived.actual_pin(derived.source_manifest_bytes(changed))
                    with self.assertRaisesRegex(RuntimeError, "source/output tuple differs"):
                        self.check(source_manifest=changed_pin)

    def test_unknown_missing_and_mixed_source_inventories_are_refused(self):
        for change in ("missing", "unknown", "both", "wrong-profile"):
            with self.subTest(change=change):
                rows = copy.deepcopy(self.rows)
                name = "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta"
                if change == "missing":
                    del rows[name]
                elif change == "unknown":
                    rows["examples/hia_bootstrap/unknown.hepta"] = rows.pop(name)
                elif change == "both":
                    rows["examples/hia_bootstrap/cold_sha256_nonalias.hepta"] = rows[name]
                else:
                    with self.assertRaisesRegex(RuntimeError, "source/output tuple differs"):
                        self.check(source_profile="nonalias-sha256-v1")
                    continue
                with self.assertRaises(RuntimeError):
                    self.check(
                        source_profile=derived.frontend_source_profile(rows),
                        source_manifest=derived.actual_pin(derived.source_manifest_bytes(rows)))

    def test_each_constructor_requires_its_complete_extent_and_digest(self):
        for name in self.recipe["authors"]:
            for field in ("bytes", "sha256"):
                with self.subTest(name=name, field=field):
                    authors = copy.deepcopy(self.recipe["authors"])
                    authors[name][field] = (
                        authors[name][field] + 1 if field == "bytes" else "f" * 64)
                    with self.assertRaisesRegex(RuntimeError, "complete author differs"):
                        self.check(authors=authors)
        for change in ("missing", "unknown"):
            authors = copy.deepcopy(self.recipe["authors"])
            if change == "missing":
                authors.pop(next(iter(authors)))
            else:
                authors["tools/unreviewed_constructor.py"] = next(iter(authors.values()))
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "authors fields differ"):
                self.check(authors=authors)

    def test_current_source_cannot_fall_back_to_shared_or_unknown_images(self):
        for image in (DRIVER_IMAGE,
                      {"bytes": self.recipe["native_sha"]["bytes"] + 1,
                       "sha256": self.recipe["native_sha"]["sha256"]},
                      {"bytes": self.recipe["native_sha"]["bytes"], "sha256": "f" * 64}):
            with self.subTest(image=image), self.assertRaisesRegex(RuntimeError, "source/output tuple differs"):
                self.check(image=image)

    def test_current_image_cannot_fall_back_with_unknown_source_and_equal_driver(self):
        with self.assertRaisesRegex(RuntimeError, "source/output tuple differs"):
            self.check(
                source_manifest={"bytes": self.source_pin["bytes"], "sha256": "f" * 64},
                driver_image=self.recipe["native_sha"])

    def test_original_shared_domains_keep_their_complete_image_equality(self):
        original_source = {"bytes": 64, "sha256": "1" * 64}
        for profile in derived.FRONT_NATIVE_SOURCE_PROFILES:
            with self.subTest(profile=profile):
                self.assertEqual(self.check(
                    source_profile=profile, source_manifest=original_source,
                    image=DRIVER_IMAGE, authors={}), "shared-current-driver-sha256-v1")
                with self.assertRaisesRegex(RuntimeError, "differs from current driver"):
                    self.check(source_profile=profile, source_manifest=original_source,
                               image={"bytes": 89571, "sha256": "f" * 64}, authors={})

    def test_pin_types_and_extents_are_not_relaxed_by_recipe_selection(self):
        for field in ("source_manifest", "image", "driver_image"):
            for changed in ({"bytes": True, "sha256": "f" * 64},
                            {"bytes": 0, "sha256": "f" * 64},
                            {"bytes": 2, "sha256": "F" * 64}):
                with self.subTest(field=field, changed=changed), self.assertRaises(RuntimeError):
                    self.check(**{field: changed})


if __name__ == "__main__":
    unittest.main()
