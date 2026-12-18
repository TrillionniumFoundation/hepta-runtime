#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise actual HIA transport sources with the bounded source reader."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[2]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


AUTHOR = module("slot_transport_author", ROOT / "authoring/public_hia_slot_status_v1/author.py")
INTEGRATION = module("slot_transport_integration", ROOT / "authoring/public_hia_slot_status_v1/author_integration.py")
READER = module("slot_transport_reader", ROOT / "scripts/hia_native_compact_dispatch_registry.py")
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
         "hia_rollback", "hia_slot_status")


class SlotTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_aliases = json.loads((ROOT / AUTHOR.FRONTEND_COMPOSITION).read_bytes())["aliases"]
        cls.old_reader = READER.HiaSelector((ROOT / AUTHOR.FRONTEND).read_bytes(), cls.old_aliases["child"])
        cls.proofs = {}
        cls.readers = {}
        for label in ("frontend", "gateway"):
            stem = "public_hia_slot_" + label + "_v1"
            proof = json.loads((ROOT / "native" / (stem + "_composition.json")).read_bytes())
            cls.proofs[label] = proof
            cls.readers[label] = READER.HiaSelector((ROOT / "native" / (stem + ".hepta")).read_bytes(),
                                                   proof["aliases"]["child"])

    def select(self, raw, reader=None, aliases=None):
        reader = reader or self.readers["frontend"]
        aliases = aliases or self.proofs["frontend"]["aliases"]
        work = bytearray(512)
        work[256:256+len(raw)] = raw
        kind = reader.run(aliases["tool_kind"], [work, 256, len(raw)])
        struct.pack_into("<Q", work, 112, kind)
        magic = reader.run(aliases["binary_request_magic"], [work])
        return kind, magic, bytes(work)

    def test_complete_source_bindings_and_inverse_scope(self):
        self.assertEqual(len(AUTHOR.admit(ROOT)), 9)
        expected = {"frontend": ["f6", "f8", "f29", "f102"],
                    "gateway": ["f0", "f30", "f40", "f41"]}
        for label, old_path in (("frontend", AUTHOR.FRONTEND), ("gateway", AUTHOR.GATEWAY)):
            stem = "public_hia_slot_" + label + "_v1"
            proof = self.proofs[label]
            raw = (ROOT / "native" / (stem + ".hepta")).read_bytes()
            self.assertEqual(AUTHOR.identity(raw), proof["source"])
            self.assertEqual(AUTHOR.identity((ROOT / "native" / (stem + ".pseudo")).read_bytes()), proof["pseudo"])
            self.assertEqual(AUTHOR.identity(Path(AUTHOR.__file__).read_bytes()), proof["author"])
            self.assertEqual(proof["source"]["sha256"], AUTHOR.EXPECTED_SOURCE_SHA256[label])
            self.assertTrue(proof["whole_predecessor_policy_reproduced"])
            self.assertTrue(proof["whole_predecessor_source_inverse_exact"])
            self.assertTrue(proof["original_tool_ordinals_unchanged"])
            for flag in ("native_component_qualified", "embedded_service_owner_qualified",
                         "public_route_qualified", "default_route_enabled", "old_stack_removed"):
                self.assertIs(proof[flag], False)
            old = READER.HiaSelector((ROOT / old_path).read_bytes(), proof["aliases"]["child"])
            new = self.readers[label]
            self.assertEqual(list(old.functions), list(new.functions))
            changed = [name for name in old.functions if old.functions[name] != new.functions[name]]
            self.assertEqual(changed, expected[label])
            self.assertEqual(changed, proof["changed_functions"])

    def test_existing_136_declarations_keep_every_selector_magic_and_workspace_byte(self):
        declarations = json.loads((ROOT / READER.DECLARATION).read_bytes())
        self.assertEqual(len(declarations), 136)
        registered = 0
        for row in declarations:
            raw = row["name"].encode()
            previous = self.select(raw, self.old_reader, self.old_aliases)
            self.assertEqual(previous, self.select(raw), row["name"])
            registered += previous[0] != 0
        self.assertEqual(registered, 39)
        kind, magic, _ = self.select(AUTHOR.NAME)
        self.assertEqual((kind, magic), (46, AUTHOR.MAGIC))

    def test_4096_one_byte_substitutions_extensions_and_truncations_refuse_slot_selector(self):
        variants = []
        for i, value in enumerate(AUTHOR.NAME):
            for replacement in range(256):
                if replacement != value:
                    variants.append(AUTHOR.NAME[:i] + bytes([replacement]) + AUTHOR.NAME[i+1:])
        variants += [AUTHOR.NAME + bytes([value]) for value in range(256)]
        variants += [AUTHOR.NAME[:size] for size in range(len(AUTHOR.NAME))]
        self.assertEqual(len(variants), 4096)
        for raw in variants:
            self.assertNotEqual(self.select(raw)[0], 46, repr(raw))

    def test_keyed_arguments_enter_real_hia_continuation_without_reencoding(self):
        reader = self.readers["frontend"]
        aliases = self.proofs["frontend"]["aliases"]
        arguments = b'{ "workspace_id":"slot-workspace", "request_key":"exact-key-001", "note":"\\u96ea" }'
        work = bytearray(65536)
        capacity = ((32 + len(arguments) + 63) // 64) * 64
        struct.pack_into("<Q", work, 112, 46)
        struct.pack_into("<Q", work, 384, 4096 + capacity)
        struct.pack_into("<3Q", work, 544, 4096, capacity, 32 + len(arguments))
        struct.pack_into("<4Q", work, 4096, int.from_bytes(b"HJSVR002", "little"), 0, len(arguments), 0)
        work[4128:4128+len(arguments)] = arguments
        with self.assertRaises(READER.ChildRequest) as event:
            reader.run(aliases["after_value"], [b"", bytearray(4096), work, 32, 32+len(arguments)], stop_child=True)
        self.assertEqual(event.exception.selector, 46)
        at = reader.run(aliases["region"], [work, 0])
        expected = b"HHIQ0012" + struct.pack("<5Q", 1, len(arguments), 0, 0, 0) + arguments
        self.assertEqual(work[at:at+len(expected)], expected)

    def test_gateway_preserves_11_ordinals_and_adds_exact_twelfth_magic_and_name(self):
        reader = self.readers["gateway"]
        aliases = self.proofs["gateway"]["aliases"]
        for ordinal, name in enumerate(TOOLS, 1):
            magic = int.from_bytes(f"HHIQ{ordinal:04}".encode(), "little")
            self.assertEqual(reader.run(aliases["request_kind"], [magic]), ordinal)
            ident = ordinal + 10
            self.assertEqual(reader.run(aliases["literal_size"], [ident]), len(name))
            work = bytearray(b"\xa5" * 128)
            end = reader.run(aliases["literal"], [work, 16, ident])
            self.assertEqual(end, 16+len(name))
            self.assertEqual(work[:16], b"\xa5" * 16)
            self.assertEqual(work[16:end], name.encode())
            self.assertEqual(work[end:], b"\xa5" * (128-end))
        for raw in (b"HHIQ0000", b"HHIQ0013", b"HHIQ0112", b"XHIQ0012"):
            self.assertEqual(reader.run(aliases["request_kind"], [int.from_bytes(raw, "little")]), 0)

    def test_optional_target_map_has_two_exact_edits_and_preserves_all_existing_targets(self):
        targets = READER.frontend_targets(ROOT)
        self.assertEqual(len(targets), 46)
        self.assertEqual(targets[-4:], [142, 142, 126, 142])
        original = (b"prefix\nruntime_grow_target_frontend:\n    cmp rsi, 45\n"
                    b"runtime_grow_frontend_targets:\n    .byte 142, 142, 126, 142\nsuffix\n")
        derived, proof = INTEGRATION.derive(original)
        self.assertEqual(proof["changes"], 2)
        self.assertTrue(proof["whole_predecessor_inverse_exact"])
        self.assertIn(b"cmp rsi, 46\n", derived)
        self.assertIn(b".byte 142, 142, 126, 142, 98\n", derived)
        for bad in (derived, original.replace(b"cmp rsi, 45", b"cmp rsi, 44"), original + original):
            with self.assertRaises(ValueError):
                INTEGRATION.derive(bad)


if __name__ == "__main__":
    unittest.main()
