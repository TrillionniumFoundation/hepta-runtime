# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise explicit paged bytes through the original complete source checker."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument("--source",type=Path,default=HERE.parents[1])
parser.add_argument("--page-reader",type=Path,default=HERE/"hia_fusion_relation_pages.py")
args,unit_args=parser.parse_known_args()
SOURCE=args.source.resolve()
spec=importlib.util.spec_from_file_location("original_fusion_integration_fixtures",SOURCE/".github/scripts/test_hia_native_prepare.py")
fixtures=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixtures)
prepare=fixtures.prepare

class ExplicitPageIntegration(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.FusionProductInputControls(
            "test_complete_projection_removes_only_declared_new_files_in_private_output")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.source
        self.names=prepare.fusion_relation_members()
        self.assertEqual(self.names[0],prepare.FUSION_PRODUCT_MAP)
        self.assertGreater(len(self.names),1)

    def test_embedded_reader_is_the_complete_independently_tested_source(self):
        raw=args.page_reader.read_bytes()
        self.assertEqual(raw,prepare.FUSION_RELATION_READER_SOURCE.encode())
        self.assertEqual(prepare.pin(raw),prepare.FUSION_RELATION_READER_PIN)

    def test_every_complete_page_is_read_twice_before_any_original_replay(self):
        original_regular,original_replay=prepare.fusion_regular,prepare.fusion_replay
        counts={}
        def read(root,name):
            counts[name]=counts.get(name,0)+1
            return original_regular(root,name)
        def replay(*args,**kwargs):
            self.assertTrue(all(counts.get(name,0)>=2 for name in self.names))
            return original_replay(*args,**kwargs)
        with mock.patch.object(prepare,"fusion_regular",side_effect=read),mock.patch.object(prepare,"fusion_replay",side_effect=replay):
            inverse,receipt=prepare.fusion_projection(self.root)
        self.assertEqual(set(inverse),set(receipt["selected_original_domain"]))
        transport=receipt["relation_transport"]
        self.assertTrue(transport["all_physical_members_fully_read_twice"])
        self.assertEqual(transport["ordered_pages"],list(self.names[1:]))
        self.assertEqual(transport["logical_relation"]["files"],len(self.fixture.relation["files"]))
        self.assertEqual(transport["original_member_bound_bytes"],1<<20)
        self.assertFalse(transport["legacy_single_map_qualified"])
        self.assertFalse(transport["current_product_qualified"])

    def test_missing_page_refuses_before_original_replay(self):
        (self.root/self.names[-1]).unlink()
        with mock.patch.object(prepare,"fusion_replay",side_effect=AssertionError("partial relation reached replay")):
            with self.assertRaises((ValueError,OSError)):
                prepare.fusion_projection(self.root)

    def test_omitted_index_cannot_fall_back_while_declared_page_remains(self):
        (self.root/prepare.FUSION_PRODUCT_MAP).unlink()
        with self.assertRaisesRegex(ValueError,"without its frozen index"):
            prepare.historical_products(self.root)

    def test_self_described_page_and_index_changes_do_not_update_frozen_binding(self):
        page_path=self.root/self.names[-1]
        page=json.loads(page_path.read_bytes())
        name=next(iter(page["files"]))
        page["files"][name]["current"]["sha256"]="0"*64
        raw=(json.dumps(page,sort_keys=True,separators=(",",":"))+"\n").encode()
        page_path.write_bytes(raw)
        index_path=self.root/prepare.FUSION_PRODUCT_MAP
        index=json.loads(index_path.read_bytes())
        index["pages"][-1].update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        index_path.write_text(json.dumps(index,sort_keys=True,separators=(",",":"))+"\n")
        with self.assertRaisesRegex(ValueError,"complete frozen fusion relation changed"):
            prepare.historical_products(self.root)

    def test_additional_physical_page_is_not_ignored_or_removed(self):
        extra=(self.root/self.names[-1]).with_name("unbound.json")
        extra.write_bytes((self.root/self.names[-1]).read_bytes())
        before=extra.read_bytes()
        with self.assertRaisesRegex(ValueError,"namespace"):
            prepare.fusion_projection(self.root)
        self.assertEqual(extra.read_bytes(),before)

    def test_private_projection_keeps_exact_pages_without_external_helper_dependency(self):
        output,evidence=self.fixture.base/"private",self.fixture.base/"evidence"
        product_helper=self.root/".github/scripts/hia_fusion_relation_pages.py"
        if product_helper.exists():
            self.assertEqual(prepare.pin(product_helper.read_bytes()),prepare.FUSION_RELATION_READER_PIN)
        receipt=prepare.normalize_source(self.root,output,evidence)
        self.assertFalse((output/".github/scripts/hia_fusion_relation_pages.py").exists())
        for name in self.names:
            self.assertEqual((output/name).read_bytes(),(self.root/name).read_bytes())
        self.assertEqual(prepare.verify_source_map(self.root,output,evidence),receipt)
        _, projected=prepare.historical_products(output)
        self.assertEqual(projected["fusion_input_relation"]["relation_transport"],
                         receipt["product_input_relation"]["fusion_input_relation"]["relation_transport"])
        self.assertFalse(projected["fusion_input_relation"]["complete_forward_and_inverse_checked"])

    def test_terminal_projection_page_change_is_refused(self):
        output,evidence=self.fixture.base/"private",self.fixture.base/"evidence"
        prepare.normalize_source(self.root,output,evidence)
        path=output/self.names[-1]
        path.write_bytes(path.read_bytes()+b"\n")
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.root,output,evidence)

    def test_embedded_reader_change_is_refused_before_compile_or_replay(self):
        with mock.patch.object(prepare,"FUSION_RELATION_READER_SOURCE",
                               prepare.FUSION_RELATION_READER_SOURCE+"\n"):
            with self.assertRaisesRegex(ValueError,"embedded complete relation-page reader changed"):
                prepare.fusion_projection(self.root)

    def test_original_single_member_one_mib_bound_is_not_extended(self):
        path=self.root/"src/over-original-bound.rs"
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"x"*((1<<20)+1))
        with self.assertRaisesRegex(ValueError,"ordinary bounded fusion member"):
            prepare.fusion_regular(self.root,"src/over-original-bound.rs")

    def test_explicit_single_map_payload_retains_original_pin_and_mode_checks(self):
        raw=b'{"legacy_payload_control_only":true}\n'
        path=self.root/prepare.FUSION_PRODUCT_MAP
        path.write_bytes(raw)
        with mock.patch.multiple(prepare,
                FUSION_RELATION_FORMAT="hepta.runtime.fusion-historical-input-relation.v1",
                FUSION_PRODUCT_MAP_PIN=prepare.pin(raw)):
            self.assertEqual(prepare.fusion_relation_payload(self.root),(raw,None))
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError,"complete frozen fusion relation changed"):
                prepare.fusion_relation_payload(self.root)

    def test_unknown_profile_is_rejected_for_present_complete_relation(self):
        with mock.patch.object(prepare,"FUSION_RELATION_FORMAT","unknown"):
            with self.assertRaisesRegex(ValueError,"unknown complete fusion relation format"):
                prepare.fusion_relation_payload(self.root)

if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*unit_args])
