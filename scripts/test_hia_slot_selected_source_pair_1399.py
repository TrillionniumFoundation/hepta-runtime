#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Negative controls for the version-specific source-only diagnostic refusal."""
import importlib.util
from pathlib import Path
import unittest

PATH=Path(__file__).resolve().with_name('diagnose_hia_slot_selected_source_pair_1399.py')
SPEC=importlib.util.spec_from_file_location('slot_projection_diagnostic', PATH)
D=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)

class RefusalTests(unittest.TestCase):
    def aligned(self):
        return dict(selector=46,target_count=47,gateway_kind=12,
                    runtime_catalog=D.CORE_CATALOG,service_catalog=D.CORE_CATALOG,
                    service_bytes=9128893,fixed_copy=9128893)

    def test_each_boundary_refuses_independently_and_alignment_never_admits_owner(self):
        base=self.aligned()
        qualification='no_reviewed_matching_embedded_service_owner_qualification'
        self.assertEqual(D.owner_blockers(**base),[qualification])
        cases=(('selector',0,'selected_frontend_slot_selector_absent'),
               ('target_count',46,'selected_continuation_46_unbound'),
               ('gateway_kind',0,'selected_gateway_rejects_slot_magic'),
               ('runtime_catalog',D.RUNTIME_CATALOG,'complete_catalog_identity_mismatch'),
               ('service_bytes',10709754,'embedded_fixed_copy_extent_mismatch'))
        for field,replacement,code in cases:
            with self.subTest(field=field):
                self.assertEqual(D.owner_blockers(**{**base,field:replacement}),[code,qualification])

    def test_all_actual_mismatches_remain_reported(self):
        base={**self.aligned(),'selector':0,'target_count':46,'gateway_kind':0,
              'runtime_catalog':D.RUNTIME_CATALOG,'service_bytes':D.SERVICE['bytes']}
        self.assertEqual(len(D.owner_blockers(**base)),6)

    def test_malformed_boundary_types_refuse_not_coerce(self):
        cases=(('selector',True),('target_count',0),('gateway_kind',-1),
               ('service_bytes',False),('fixed_copy',-1),('service_bytes',9128893.0),
               ('runtime_catalog',None),('service_catalog',{'bytes':560412,'sha256':'x'}),
               ('runtime_catalog',{**D.RUNTIME_CATALOG,'extra':True}),
               ('service_catalog',{'bytes':True,'sha256':'a'*64}))
        for field,replacement in cases:
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError,'malformed'):
                    D.owner_blockers(**{**self.aligned(),field:replacement})

    def test_unbound_package_receipts_refuse_before_parse(self):
        for raw in (b'',b'{}',b' '*7973,b'{"source":{} }',b'\0'*7973):
            with self.subTest(length=len(raw)):
                with self.assertRaisesRegex(ValueError,'exact published #1418 package receipt differs'):
                    D.package_service(raw)

    def test_duplicate_and_nonfinite_json_refuse(self):
        for raw in (b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}'):
            with self.assertRaises(ValueError): D.document(raw)

if __name__=='__main__': unittest.main()
