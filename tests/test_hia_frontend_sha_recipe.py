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



# Independent literal inputs read from the actual F=19c43130 / D=f68e9336
# products and each selected F Git blob. These data controls do not execute D.
CURRENT_INPUTS = {
    "native_sources": {
        "examples/hia_bootstrap/cold_sha256_alias_packer.hepta": {
            "bytes": 9032,
            "sha256": "71e4d062e30c03d436ed1b7651652331b3dc5030929d02c69caeb485623274f7"
        },
        "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta": {
            "bytes": 57761,
            "sha256": "4f357a9d36c14aad381b9b35440fae48f7f656251954d576ad4487660f0fa6a0"
        },
        "examples/hia_bootstrap/cold_sha256_stream.hepta": {
            "bytes": 73499,
            "sha256": "d2edf6e888abc06ae9dae60ee36f84772d5f9b49b52a40d0dc510265acbf955f"
        },
        "examples/hia_bootstrap/native_distribution_entry.hepta": {
            "bytes": 529039,
            "sha256": "6e16e2efbe5827fab386d18697ec9ac7c1461236456fa3b909ed1169c5b8a74c"
        },
        "examples/hia_bootstrap/native_distribution_entry_bind.hepta": {
            "bytes": 58936,
            "sha256": "c1b712cc0e2af5f591c14a89c1491ca88e38c51f0fe8cfeca5c9d23317dfebd3"
        },
        "examples/hia_bootstrap/native_distribution_entry_packer.hepta": {
            "bytes": 25415,
            "sha256": "77cb46d69ea047164b08251ca54d343b968d75e2d0932000dd24023b77be0a61"
        },
        "examples/hia_bootstrap/seed_backend_filter_packer.hepta": {
            "bytes": 14278,
            "sha256": "f41a8c261e8e0fee158b7c932745249f64a9190cba8f00eb2266ace0259c2633"
        },
        "examples/hia_bootstrap/seed_cold_endian_shift_backend.hepta": {
            "bytes": 178161,
            "sha256": "3779169e35d69f5a4bb081fd95b0fa9a7b539ed4e2fd850f644940cbdd46b166"
        },
        "examples/hia_bootstrap/seed_div_backend.hepta": {
            "bytes": 122955,
            "sha256": "c5007153e6c17394986218b804d64007a8f8d3dee492dc040c29281fd2061098"
        },
        "examples/hia_bootstrap/seed_word_backend.hepta": {
            "bytes": 122554,
            "sha256": "dd4f080c48475fa10ac069b94991bf43b265a658a335039240db692c51d85329"
        },
        "examples/hia_bootstrap/selfhost.hepta": {
            "bytes": 474309,
            "sha256": "658c26bc76979999701c7f94d52bf65bf27d94bbb50c70c3a915c69b32b0d48e"
        },
        "examples/hia_bootstrap/source_build_packer.hepta": {
            "bytes": 23189,
            "sha256": "7e57561ac5623e662b86549bdcf02c673f1192aadedebb69a7344b0f51616d69"
        },
        "examples/hia_bootstrap/subprocess_wheel.hepta": {
            "bytes": 127257,
            "sha256": "57e8a6d5eb0295f37e6117ca68d05ca4da4db0633cf3c0f009c96fe49a7dc19d"
        },
        "examples/hia_bootstrap/subprocess_wheel_packer.hepta": {
            "bytes": 18852,
            "sha256": "8a9c28a490af6147f14e03e3e02002597b366709be7d05b34ab40c63dd09268e"
        }
    },
    "source_manifest": {
        "bytes": 1422,
        "sha256": "fac8d16394934c8e5931b5e581f9231820272ca6f4560f9ee9b88b15e06516ea"
    },
    "authors": {
        "tools/construct_hia_native_distribution_frontend.py": {
            "bytes": 26954,
            "sha256": "5de5c8ea5a93a71b6d6c070e354c484ffa2ec76cd3347ae725174fad6eb17b5b"
        },
        "tools/hia_native_cold_preseed.py": {
            "bytes": 13455,
            "sha256": "542021d6abccaf5cdaaec7bbadaf765ec016dc8f1b0ebadd53dc24f8af84015c"
        }
    },
    "native_sha": {
        "bytes": 97423,
        "sha256": "78fbaa063ef5b054e2888332242cb2538a93d4af6daa43b080bbe6ada1b3cc80"
    },
    "driver_sha": {
        "bytes": 97423,
        "sha256": "78fbaa063ef5b054e2888332242cb2538a93d4af6daa43b080bbe6ada1b3cc80"
    }
}
CURRENT_NATIVE_COLD = __import__("json").loads("{\"all_input_correctness_proved\":false,\"checks\":[\"export_manifest_matches_qualification\",\"native_hia_toolchain_only\",\"nested_full_qualification_pass\",\"nested_process_exit_zero\",\"no_ancestor_git_identity\",\"no_bytecode_cache_created\",\"fresh_home_and_tmp\",\"no_inherited_target_or_successor_images\",\"origin_hashes_preserved\",\"owned_process_tree_cleanup_confirmed\",\"source_export_hashes_preserved\",\"all_independent_references_before_B0\",\"lossless_phase_archives_verified\",\"all_19_families_both_compilers\"],\"cleanup_wall_limit_seconds\":3,\"phase_plan_catalog\":[{\"family\":\"\",\"id\":\"reference-signed\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":15953,\"plan_sha256\":\"990108a82a248317688b7bcc8a570b17d92f0497a22f2326a82ce7e3ff56b47c\"},{\"family\":\"\",\"id\":\"reference-capacity\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":501,\"plan_sha256\":\"0972e347d243175a1897e5bf1f1c6c4d30f311fccf7b2211180564ba0bcd597f\"},{\"family\":\"\",\"id\":\"reference-scalar-casts\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":19391,\"plan_sha256\":\"04971b969843665b06e34e1f01300f34a66cd1b7ec984a91506387595ec17eaf\"},{\"family\":\"\",\"id\":\"reference-keyword\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":10822,\"plan_sha256\":\"f23a4df57c392e65685fc80b767c9a1a1f31b375fc5795a2905a0b80637e1231\"},{\"family\":\"\",\"id\":\"reference-names\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":8224,\"plan_sha256\":\"cd06dfa80f9c9ff997bff091b99e91a23242d59433fb8bd95e8b36caa9e28ca0\"},{\"family\":\"\",\"id\":\"reference-multi\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":18600,\"plan_sha256\":\"c9ec7a0c5d65a0d3925d2f4dcc9289e5b17fa026ed77a5851f496f3fa4ab9015\"},{\"family\":\"\",\"id\":\"reference-cli\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":309,\"plan_sha256\":\"fff7bc260cee856127f1ee123fe6de4ac268435af507c646505a71e01375b7f8\"},{\"family\":\"\",\"id\":\"reference-exports\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":19310,\"plan_sha256\":\"3b00323bf6a9ce932fd94223f68725f89c28a5a426c2c42f9865a58667a98356\"},{\"family\":\"\",\"id\":\"reference-chain\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":5554,\"plan_sha256\":\"749f98bc1ca4e2ee2429e6083d32c8db5d89f7b8e6f38329bc37be539b2b0809\"},{\"family\":\"\",\"id\":\"reference-observers\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":3659,\"plan_sha256\":\"aced6405f3ea3030fd45fd487034e33ba3d8cbcc582de0c6c5c6ff8655ececc3\"},{\"family\":\"\",\"id\":\"reference-effects\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":12302,\"plan_sha256\":\"230570aef11b762591f38d8d59eb2e76e361aae10f2496bb33f4021c02c0bb83\"},{\"family\":\"\",\"id\":\"reference-tail\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":2807,\"plan_sha256\":\"a3cfd398aaf9eebba6831d004d92ffc0f688a4f096ce72695fafd1d93d58b0a5\"},{\"family\":\"\",\"id\":\"reference-core\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":504,\"plan_sha256\":\"c270d00e9486451cec0dcbddaaf2f9839a1818879537d449cefe82c948841125\"},{\"family\":\"\",\"id\":\"reference-cfg\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":1653,\"plan_sha256\":\"be04843b6067a8a20e9d51f6595e6d47097f61bf80bb29170e9915da54a1e204\"},{\"family\":\"\",\"id\":\"reference-bulk\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":5518,\"plan_sha256\":\"3752e9fb6b22e47053337d6cf5158a93a73c164019293fb395f94e70c22a2f91\"},{\"family\":\"\",\"id\":\"reference-allocator\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":575,\"plan_sha256\":\"bab5b2e1b56e94a8078e5ebbaba20b6db1b523ea277a7fea1c18196c75f52e33\"},{\"family\":\"\",\"id\":\"reference-loan\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":3690,\"plan_sha256\":\"a63ab5adef6dc207e1e91c5f1dbe4997bdae21fd4c4f857eee2a7f516ff34c35\"},{\"family\":\"\",\"id\":\"reference-select\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":6745,\"plan_sha256\":\"637619312ff3ee45c196322eeae37f12a208138265656aed2dd3ff156ecb363f\"},{\"family\":\"\",\"id\":\"reference-owned\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":3135,\"plan_sha256\":\"9ed659852b0a20dae08393ccc84a53196623fb0c541a5e263f5cc2a8cb6b705f\"},{\"family\":\"\",\"id\":\"reference-resource\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":832,\"plan_sha256\":\"e524c64bff9377e683c186f750dc7276d05af81217159c42fe0f187cdf66d77d\"},{\"family\":\"\",\"id\":\"reference-explicit-traps\",\"kind\":\"reference\",\"label\":\"\",\"node_count\":1368,\"plan_sha256\":\"51847cf04eae3c7f97d65ad7aa4d10969afc7187cd143a861a6d210d47bbd03c\"},{\"family\":\"\",\"id\":\"base\",\"kind\":\"base\",\"label\":\"\",\"node_count\":3398,\"plan_sha256\":\"d5c886a93065c30953f1f97632bbb3af456e15857cb369b8e337169015ef6cc7\"},{\"family\":\"signed\",\"id\":\"modified-signed\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":22544,\"plan_sha256\":\"64ad2d153e1b6decb9a471fffc3bfd8a5e77c00cf31f42266799f71d5c4d9bd6\"},{\"family\":\"signed\",\"id\":\"original-signed\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":22544,\"plan_sha256\":\"64ad2d153e1b6decb9a471fffc3bfd8a5e77c00cf31f42266799f71d5c4d9bd6\"},{\"family\":\"scalar-casts\",\"id\":\"modified-scalar-casts\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":23768,\"plan_sha256\":\"1acb4310d93a8693b9678b5857d870a41856f15e8846144adb4622d114e39a01\"},{\"family\":\"scalar-casts\",\"id\":\"original-scalar-casts\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":23768,\"plan_sha256\":\"1acb4310d93a8693b9678b5857d870a41856f15e8846144adb4622d114e39a01\"},{\"family\":\"names\",\"id\":\"modified-names\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":19314,\"plan_sha256\":\"07ab4e94a555973137aa672c6e7b6b401fa4b735b95ba0a1c7b7db2c981cecb8\"},{\"family\":\"names\",\"id\":\"original-names\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":19314,\"plan_sha256\":\"d7e56b71e3407265ba3ea05becec65bd4941d465ae551bd6dd6b0969df25b42c\"},{\"family\":\"chain\",\"id\":\"original-chain\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":21424,\"plan_sha256\":\"e978e83eb0188509e4c76e0f352a14a906d6801e4a5636dfd204a8fdf7657ded\"},{\"family\":\"chain\",\"id\":\"modified-chain\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":21424,\"plan_sha256\":\"0fb6b83e2509c8ad3c4fea8a06ecce674e3e449e2750cbe64ad35133e7609203\"},{\"family\":\"multi\",\"id\":\"original-multi\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":23937,\"plan_sha256\":\"89c62b641d1d6475e67bf08f584b30b5881ea48b9a384d8f3fae83eee33ff033\"},{\"family\":\"multi\",\"id\":\"modified-multi\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":23937,\"plan_sha256\":\"89c62b641d1d6475e67bf08f584b30b5881ea48b9a384d8f3fae83eee33ff033\"},{\"family\":\"cli\",\"id\":\"modified-cli\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":836,\"plan_sha256\":\"72440ee88e7c26cbc308cca0deee63afe70b7f9af4b9738d8b00f65ec006b4a2\"},{\"family\":\"cli\",\"id\":\"original-cli\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":988,\"plan_sha256\":\"6836d2405555723eff819ca56e6ecdd669ca82dad562845f7de93127b1428b3b\"},{\"family\":\"effects\",\"id\":\"original-effects\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":7199,\"plan_sha256\":\"16cf7617569c7b69b5b9faeffd548d7111f70e3867b5df102f7d948b8659d215\"},{\"family\":\"effects\",\"id\":\"modified-effects\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":7199,\"plan_sha256\":\"16cf7617569c7b69b5b9faeffd548d7111f70e3867b5df102f7d948b8659d215\"},{\"family\":\"owned\",\"id\":\"modified-owned\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":11089,\"plan_sha256\":\"7e901438c9380d2b91cbae054926fea5f36afef8cce77e60a4778f9f884b0b8d\"},{\"family\":\"owned\",\"id\":\"original-owned\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":11089,\"plan_sha256\":\"7e901438c9380d2b91cbae054926fea5f36afef8cce77e60a4778f9f884b0b8d\"},{\"family\":\"capacity\",\"id\":\"original-capacity\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":591,\"plan_sha256\":\"7101c34f6213173aada1f501f02afee080df336c65e905e1539e8c7ecdb5e6b1\"},{\"family\":\"capacity\",\"id\":\"modified-capacity\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":591,\"plan_sha256\":\"7101c34f6213173aada1f501f02afee080df336c65e905e1539e8c7ecdb5e6b1\"},{\"family\":\"bulk\",\"id\":\"original-bulk\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":6630,\"plan_sha256\":\"06f94cfb9af0e9b0a3937f9dd72987ab892f503113f73ebf7d3b1b5374810d1d\"},{\"family\":\"bulk\",\"id\":\"modified-bulk\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":6630,\"plan_sha256\":\"06f94cfb9af0e9b0a3937f9dd72987ab892f503113f73ebf7d3b1b5374810d1d\"},{\"family\":\"tail\",\"id\":\"modified-tail\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":4995,\"plan_sha256\":\"09765db886e1160b077f0fce54e687611c13453610ee07e687046b86674a4125\"},{\"family\":\"tail\",\"id\":\"original-tail\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":4995,\"plan_sha256\":\"09765db886e1160b077f0fce54e687611c13453610ee07e687046b86674a4125\"},{\"family\":\"select\",\"id\":\"original-select\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":6764,\"plan_sha256\":\"2b221e1ada600dfa10737e1309abbccd6d8938dd56f3b99b4f708bf6f238c2d5\"},{\"family\":\"select\",\"id\":\"modified-select\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":6764,\"plan_sha256\":\"2b221e1ada600dfa10737e1309abbccd6d8938dd56f3b99b4f708bf6f238c2d5\"},{\"family\":\"loan\",\"id\":\"modified-loan\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":4255,\"plan_sha256\":\"0815cc2c5653660de2cde9dda00a76015a3a3f3a873048bad8a8c65daabeec7c\"},{\"family\":\"loan\",\"id\":\"original-loan\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":4255,\"plan_sha256\":\"0815cc2c5653660de2cde9dda00a76015a3a3f3a873048bad8a8c65daabeec7c\"},{\"family\":\"elf\",\"id\":\"modified-elf\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":584,\"plan_sha256\":\"67ec080bab82e402bc000b3caa54a62fc734ec6f1c2dd647b741e2f27da8c39d\"},{\"family\":\"elf\",\"id\":\"original-elf\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":584,\"plan_sha256\":\"67ec080bab82e402bc000b3caa54a62fc734ec6f1c2dd647b741e2f27da8c39d\"},{\"family\":\"exports\",\"id\":\"modified-exports\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":3816,\"plan_sha256\":\"c14538188f94a5b6d984eee219359ba6b002543a8a220ab4082ccfb0d279b974\"},{\"family\":\"exports\",\"id\":\"original-exports\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":3816,\"plan_sha256\":\"c14538188f94a5b6d984eee219359ba6b002543a8a220ab4082ccfb0d279b974\"},{\"family\":\"explicit-traps\",\"id\":\"modified-explicit-traps\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":4539,\"plan_sha256\":\"1a8d986926456b775541a979d15c25e8ce8844a67e7998465e7727405b438021\"},{\"family\":\"explicit-traps\",\"id\":\"original-explicit-traps\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":4539,\"plan_sha256\":\"1a8d986926456b775541a979d15c25e8ce8844a67e7998465e7727405b438021\"},{\"family\":\"cfg\",\"id\":\"original-cfg\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":1649,\"plan_sha256\":\"d46c02a0729e2baa59e36653d74000cf1c8188488f2c3f0d6388f0998f178ad2\"},{\"family\":\"cfg\",\"id\":\"modified-cfg\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":1649,\"plan_sha256\":\"d46c02a0729e2baa59e36653d74000cf1c8188488f2c3f0d6388f0998f178ad2\"},{\"family\":\"keyword\",\"id\":\"original-keyword\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":2338,\"plan_sha256\":\"84ce2d42e01776f22dbd58dab13bde5004b3e3cb920b1c2951e952f18008bfc9\"},{\"family\":\"keyword\",\"id\":\"modified-keyword\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":2338,\"plan_sha256\":\"84ce2d42e01776f22dbd58dab13bde5004b3e3cb920b1c2951e952f18008bfc9\"},{\"family\":\"resource\",\"id\":\"modified-resource\",\"kind\":\"qualification\",\"label\":\"modified\",\"node_count\":1172,\"plan_sha256\":\"6bd89f07b3a0fe2f971e89a4cae5f5164d3f1d6048093299fddff918d5dbcbeb\"},{\"family\":\"resource\",\"id\":\"original-resource\",\"kind\":\"qualification\",\"label\":\"original\",\"node_count\":1172,\"plan_sha256\":\"6bd89f07b3a0fe2f971e89a4cae5f5164d3f1d6048093299fddff918d5dbcbeb\"}],\"qualification_wall_limit_seconds\":180,\"runtime\":\"native HIA with explicit mechanical syscall and ELF ABI capsules\",\"scheduler\":{\"archive_workers\":1,\"max_pending_archives\":2,\"max_unsealed_phases\":4,\"phase_workers\":2},\"schema\":\"hepta.hia.selfhost-cold-replay.v2\"}")


class CurrentFrontendShaRecipeTests(unittest.TestCase):
    def setUp(self):
        self.inputs = copy.deepcopy(CURRENT_INPUTS)
        self.rows = self.inputs["native_sources"]
        self.source_pin = derived.actual_pin(derived.source_manifest_bytes(self.rows))

    def check(self, **changes):
        values = {
            "source_profile": "rolling-nonalias-sha256-v1",
            "source_manifest": self.source_pin,
            "image": self.inputs["native_sha"],
            "driver_image": self.inputs["driver_sha"],
            "authors": self.inputs["authors"],
        }
        values.update(changes)
        return derived.frontend_sha_recipe(**values)

    def test_actual_current_complete_tuple_requires_both_constructor_files(self):
        self.assertEqual(len(self.rows), 14)
        self.assertEqual(derived.frontend_source_profile(self.rows), "rolling-nonalias-sha256-v1")
        self.assertEqual(self.source_pin, self.inputs["source_manifest"])
        self.assertEqual(self.inputs["native_sha"], self.inputs["driver_sha"])
        self.assertEqual(self.check(), "rolling-cold-direct-sha256-v2")
        with self.assertRaisesRegex(RuntimeError, "authors fields differ"):
            self.check(authors={})

    def test_equal_current_images_with_missing_authors_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, "authors fields differ"):
            self.check(authors={})

    def test_each_current_source_extent_and_digest_is_required(self):
        for name in self.rows:
            for field in ("bytes", "sha256"):
                rows = copy.deepcopy(self.rows)
                rows[name][field] = rows[name][field] + 1 if field == "bytes" else "e" * 64
                with self.subTest(name=name, field=field), self.assertRaisesRegex(
                        RuntimeError, "source/output tuple differs"):
                    self.check(source_manifest=derived.actual_pin(derived.source_manifest_bytes(rows)))

    def test_each_current_complete_author_extent_and_digest_is_required(self):
        for name in self.inputs["authors"]:
            for field in ("bytes", "sha256"):
                authors = copy.deepcopy(self.inputs["authors"])
                authors[name][field] = authors[name][field] + 1 if field == "bytes" else "e" * 64
                with self.subTest(name=name, field=field), self.assertRaisesRegex(
                        RuntimeError, "complete author differs"):
                    self.check(authors=authors)

    def test_missing_extra_and_predecessor_current_authors_are_refused(self):
        for change in ("missing", "extra", "predecessor"):
            authors = copy.deepcopy(self.inputs["authors"])
            if change == "missing":
                authors.pop(next(iter(authors)))
            elif change == "extra":
                authors["tools/unreviewed.py"] = next(iter(authors.values()))
            else:
                authors = copy.deepcopy(derived.FRONT_ROLLING_SHA_RECIPE["authors"])
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.check(authors=authors)

    def test_known_current_endpoint_never_uses_shared_image_fallback(self):
        unknown = {"bytes": 17, "sha256": "e" * 64}
        for changes in (
                {"image": unknown, "driver_image": unknown, "authors": {}},
                {"source_manifest": unknown, "authors": {}},
                {"source_manifest": unknown, "image": self.inputs["native_sha"],
                 "driver_image": self.inputs["native_sha"]}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    RuntimeError, "source/output tuple differs"):
                self.check(**changes)

    def test_current_recipe_requires_the_actual_driver_extent_and_digest(self):
        for field in ("bytes", "sha256"):
            driver = copy.deepcopy(self.inputs["driver_sha"])
            driver[field] = driver[field] + 1 if field == "bytes" else "e" * 64
            with self.subTest(field=field), self.assertRaisesRegex(
                    RuntimeError, "current driver differs"):
                self.check(driver_image=driver)

    def test_current_and_predecessor_source_image_endpoints_cannot_mix(self):
        old = derived.FRONT_ROLLING_SHA_RECIPE
        for changes in (
                {"source_manifest": old["source_manifest"]},
                {"image": old["native_sha"]},
                {"source_profile": "nonalias-sha256-v1"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    RuntimeError, "source/output tuple differs"):
                self.check(**changes)

    def test_current_source_inventory_cannot_add_remove_or_relabel_a_role(self):
        for change in ("missing", "unknown", "both"):
            rows = copy.deepcopy(self.rows)
            name = "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta"
            if change == "missing":
                rows.pop(name)
            elif change == "unknown":
                rows["examples/hia_bootstrap/unreviewed.hepta"] = rows.pop(name)
            else:
                rows["examples/hia_bootstrap/cold_sha256_nonalias.hepta"] = rows[name]
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.check(source_profile=derived.frontend_source_profile(rows),
                           source_manifest=derived.actual_pin(derived.source_manifest_bytes(rows)))

    def test_current_pin_types_are_checked_before_selection(self):
        for field in ("source_manifest", "image", "driver_image"):
            for changed in ({"bytes": True, "sha256": "e" * 64},
                            {"bytes": 0, "sha256": "e" * 64},
                            {"bytes": 17, "sha256": "E" * 64}):
                with self.subTest(field=field, changed=changed), self.assertRaises(RuntimeError):
                    self.check(**{field: changed})


class CurrentCompleteColdCatalogTests(unittest.TestCase):
    def check(self, native, profile="rolling-cold-direct-sha256-v2"):
        return derived.native_contract(
            {"native_cold_qualification": native}, frontend_sha_profile=profile)

    def test_actual_current_catalog_and_complete_recipe_are_admitted(self):
        native = copy.deepcopy(CURRENT_NATIVE_COLD)
        self.assertEqual(len(native["phase_plan_catalog"]), 60)
        self.assertEqual(sum(row["node_count"] for row in native["phase_plan_catalog"]), 479890)
        self.check(native)

    def test_each_phase_identity_hash_metadata_and_extent_are_bound(self):
        for index in range(60):
            for field in ("id", "plan_sha256", "family", "kind", "label", "node_count", "extra"):
                native = copy.deepcopy(CURRENT_NATIVE_COLD)
                rows = native["phase_plan_catalog"]
                if field == "node_count":
                    rows[index][field] += 1
                    rows[(index + 1) % len(rows)][field] -= 1
                elif field == "extra":
                    rows[index]["unreviewed"] = 1
                else:
                    rows[index][field] = "e" * 64 if field == "plan_sha256" else "changed-" + rows[index][field]
                with self.subTest(index=index, field=field), self.assertRaises(RuntimeError):
                    self.check(native)

    def test_phase_order_duplicate_and_missing_rows_are_refused(self):
        for change in ("order", "duplicate", "missing", "extra"):
            native = copy.deepcopy(CURRENT_NATIVE_COLD)
            rows = native["phase_plan_catalog"]
            if change == "order":
                rows[0], rows[1] = rows[1], rows[0]
            elif change == "duplicate":
                rows[1] = copy.deepcopy(rows[0])
            elif change == "missing":
                rows.pop()
            else:
                rows.append(copy.deepcopy(rows[0]))
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.check(native)

    def test_current_recipe_cannot_downgrade_to_retained_node_total(self):
        native = copy.deepcopy(CURRENT_NATIVE_COLD)
        native["phase_plan_catalog"][0]["node_count"] -= 8
        self.assertEqual(sum(row["node_count"] for row in native["phase_plan_catalog"]), 479882)
        with self.assertRaisesRegex(RuntimeError, "catalog and frontend recipe differ"):
            self.check(native)

    def test_current_catalog_cannot_borrow_another_frontend_recipe(self):
        for profile in ("rolling-cold-endian-shift-sha256-v1", "shared-current-driver-sha256-v1"):
            with self.subTest(profile=profile), self.assertRaisesRegex(
                    RuntimeError, "catalog and frontend recipe differ"):
                self.check(copy.deepcopy(CURRENT_NATIVE_COLD), profile)

    def test_current_budget_checks_scheduler_and_types_remain_original(self):
        mutations = [
            lambda n: n.update(qualification_wall_limit_seconds=181),
            lambda n: n.update(qualification_wall_limit_seconds=True),
            lambda n: n.update(cleanup_wall_limit_seconds=4),
            lambda n: n.update(cleanup_wall_limit_seconds=True),
            lambda n: n["checks"].pop(),
            lambda n: n["checks"].__setitem__(0, n["checks"][1]),
            lambda n: n["scheduler"].update(archive_workers=True),
            lambda n: n["scheduler"].update(max_unsealed_phases=5),
            lambda n: n["phase_plan_catalog"][0].update(node_count=True),
        ]
        for index, mutate in enumerate(mutations):
            native = copy.deepcopy(CURRENT_NATIVE_COLD)
            mutate(native)
            with self.subTest(index=index), self.assertRaises(RuntimeError):
                self.check(native)



# These complete report rows are provenance pins in the actual D2 manifest.
# Transport admission never reads their referenced files as execution evidence.
CURRENT_CONSTRUCTION = {
    "additional_trust_roots": 0,
    "all_seven_current_roots_source_rebuilt_equal": True,
    "bootstrap_executable_count": 8,
    "eighth_entry_source_rebuilt_equal": True,
    "original_root_count": 7,
    "reports": {
        "construction": {
            "bytes": 19200,
            "path": "/home/qq/hia-release-7be5b2c0120d/common-f-19c43130-deps-preparation-v1/derivation/build/qualification.json",
            "sha256": "bca4435557567128ff6b369c8ba3ade5308982c8e96013520cc709c260b83c9a"
        },
        "preparation": {
            "bytes": 41324,
            "path": "/home/qq/hia-release-7be5b2c0120d/common-f-19c43130-deps-preparation-v1/preparation/report.json",
            "sha256": "b50bfdda7d74d7ad4e9246626f45bc4adb645bdf2cca902f95bd2b44f1e05812"
        },
        "preseed": {
            "bytes": 55040,
            "path": "/home/qq/hia-release-7be5b2c0120d/common-f-19c43130-deps-preparation-v1/preseed/report.json",
            "sha256": "fbe17f4d2a1008be8a122093e0795f059d7699779c46d7182ac08cc04dad6691"
        }
    },
    "scope": "original_seven_stage_native_construction_only",
    "whole_cold_qualified": False,
    "whole_native_delivery_qualified": False
}
CURRENT_EXPORT_AUTHOR = {
    "bytes": 39524,
    "sha256": "12dee97f1224e3d21655b051ed55aee1cf1ff0ae159f5586a077958684b5d358"
}


class CurrentPreparedConstructionTests(unittest.TestCase):
    def check(self, construction=None, profile="rolling-cold-direct-sha256-v2", author=None):
        return derived.check_construction(
            {"construction": copy.deepcopy(CURRENT_CONSTRUCTION) if construction is None else construction},
            frontend_sha_profile=profile,
            export_author=copy.deepcopy(CURRENT_EXPORT_AUTHOR) if author is None else author)

    def test_actual_prepared_layout_returns_the_original_preseed_base(self):
        base = self.check()
        self.assertEqual(
            CURRENT_CONSTRUCTION["reports"]["preseed"]["path"],
            base + "/preseed/report.json")
        self.assertEqual(
            CURRENT_CONSTRUCTION["reports"]["preparation"]["path"],
            base + "/preparation/report.json")
        self.assertEqual(
            CURRENT_CONSTRUCTION["reports"]["construction"]["path"],
            base + "/derivation/build/qualification.json")

    def test_current_exporter_requires_its_complete_bytes_and_digest(self):
        for author in (
                {"bytes": CURRENT_EXPORT_AUTHOR["bytes"] + 1, "sha256": CURRENT_EXPORT_AUTHOR["sha256"]},
                {"bytes": CURRENT_EXPORT_AUTHOR["bytes"], "sha256": "e" * 64},
                {"bytes": True, "sha256": CURRENT_EXPORT_AUTHOR["sha256"]},
                {},
                {**CURRENT_EXPORT_AUTHOR, "extra": 1}):
            with self.subTest(author=author), self.assertRaises(RuntimeError):
                self.check(author=author)

    def test_each_actual_report_root_cannot_be_borrowed_from_another_construction(self):
        for name in CURRENT_CONSTRUCTION["reports"]:
            construction = copy.deepcopy(CURRENT_CONSTRUCTION)
            row = construction["reports"][name]
            row["path"] = "/foreign" + row["path"]
            with self.subTest(name=name), self.assertRaisesRegex(
                    RuntimeError, "report roots differ"):
                self.check(construction)

    def test_layout_prefix_siblings_and_missing_derivation_component_are_refused(self):
        for change in ("prefix", "sibling", "missing"):
            construction = copy.deepcopy(CURRENT_CONSTRUCTION)
            path = construction["reports"]["construction"]["path"]
            if change == "prefix":
                path = path.replace("/derivation/", "/derivation-other/")
            elif change == "sibling":
                path = path.replace("/derivation/", "/other/")
            else:
                path = path.replace("/derivation/", "/")
                construction["reports"]["preseed"]["path"] = "/foreign/preseed/report.json"
            construction["reports"]["construction"]["path"] = path
            with self.subTest(change=change), self.assertRaisesRegex(
                    RuntimeError, "report roots differ"):
                self.check(construction)

    def test_prepared_layout_requires_the_explicit_current_frontend_domain(self):
        for profile in (None, "rolling-cold-endian-shift-sha256-v1",
                        "shared-current-driver-sha256-v1", "unknown"):
            with self.subTest(profile=profile), self.assertRaisesRegex(
                    RuntimeError, "report roots differ"):
                self.check(profile=profile)

    def test_original_common_root_layout_is_preserved(self):
        construction = copy.deepcopy(CURRENT_CONSTRUCTION)
        construction["reports"]["construction"]["path"] = (
            construction["reports"]["construction"]["path"].replace("/derivation/", "/"))
        base = self.check(construction)
        self.assertEqual(construction["reports"]["construction"]["path"],
                         base + "/build/qualification.json")
        self.assertEqual(derived.check_construction({"construction": construction}), base)


if __name__ == "__main__":
    unittest.main()
