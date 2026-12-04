#!/usr/bin/env python3
"""Reject the observed final-adapter alias before native assembly/packing."""

import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "audit_node_layout", ROOT / "authoring/public_audit_await/node_layout.py")
LAYOUT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAYOUT)


def current_layout():
    base = (ROOT / "scripts/runtime_mcp_task_storage.S").read_text()
    definitions = "\n".join(re.findall(r"^\.equ PN_[^\n]+$", base, re.M))
    audit = "\n".join(f".equ {name},{offset}" for name, offset in LAYOUT.AUDIT_OFFSETS.items())
    extension = """
.equ PN_HIA_ACTIVE,2608
.equ PN_HIA_DESCRIPTORS,2640
.equ PN_HIA_CONTINUATIONS,2768
.equ PN_HIA_CONTEXT,2896
.equ PN_HIA_WORKMAP,2904
.equ PN_HIA_OUTMAP,2912
.equ PN_SVC_ACTIVE,2944
.equ PN_SVC_DESCRIPTORS,2976
.equ PN_SVC_CONTINUATIONS,3104
.equ PN_SVC_CONTEXT,3232
.equ PN_SVC_WORKMAP,3240
.equ PN_SVC_OUTMAP,3248
"""
    return definitions + "\n" + audit + extension


class TaskNodeLayoutTests(unittest.TestCase):
    def setUp(self):
        self.source = current_layout()

    def rejects(self, source, message):
        with self.assertRaisesRegex(ValueError, message):
            LAYOUT.validate(source)

    def test_actual_public325_extension_and_tail_are_disjoint(self):
        report = LAYOUT.validate(self.source)
        self.assertEqual((report["audit_start"], report["audit_end"]), (3888, 3920))
        self.assertEqual(report["node_bytes"], 4096)

    def test_old_public249_offsets_alias_the_final_hia_adapter(self):
        source = self.source
        for name, before in zip(LAYOUT.AUDIT_OFFSETS, (2592, 2600, 2608, 2616)):
            source = source.replace(f"{name},{LAYOUT.AUDIT_OFFSETS[name]}", f"{name},{before}")
        self.rejects(source, "overlap")

    def test_array_overlap_is_rejected_without_equal_starts(self):
        source = self.source.replace("PN_HIA_CONTINUATIONS,2768", "PN_HIA_CONTINUATIONS,3896")
        self.rejects(source, "overlap")

    def test_scope_context_extent_is_checked(self):
        source = self.source.replace("PN_S_CONTEXT,3808", "PN_S_CONTEXT,3840")
        self.rejects(source, "overlap")

    def test_repeated_declaration_is_rejected(self):
        self.rejects(self.source + ".equ PN_A_CONTEXT,3888\n", "duplicate")

    def test_new_field_requires_reviewed_width(self):
        self.rejects(self.source + ".equ PN_NEW_DESCRIPTORS,3920\n", "unreviewed")

    def test_misaligned_field_is_rejected(self):
        self.rejects(self.source.replace("PN_A_CONTEXT,3888", "PN_A_CONTEXT,3884"), "unaligned")

    def test_node_overflow_is_rejected(self):
        self.rejects(self.source.replace("PN_A_CLOSED_DROP,3912", "PN_A_CLOSED_DROP,4096"), "outside")

    def test_nonliteral_and_forward_offsets_are_rejected(self):
        self.rejects(self.source.replace("PN_A_TOKEN,3896", "PN_A_TOKEN,PN_A_CONTEXT+8"), "literal")

    def test_noncanonical_assembler_definitions_are_rejected(self):
        for declaration in (".equiv PN_NEW,3888", ".eqv PN_NEW,3888",
                            ".set PN_NEW,3888", "PN_NEW = 3888", "PN_NEW:",
                            "marker: .equ PN_NEW,3888", "nop; PN_NEW = 3888"):
            with self.subTest(declaration=declaration):
                self.rejects(self.source + declaration + "\n", "noncanonical")

    def test_incomplete_extension_is_rejected(self):
        self.rejects(self.source.replace(".equ PN_HIA_OUTMAP,2912\n", ""), "incomplete")

    def test_missing_scope_field_is_rejected(self):
        self.rejects(self.source.replace(".equ PN_S_CONTEXT,3808\n", ""), "incomplete")

    def test_comment_and_separate_session_fields_are_not_node_aliases(self):
        source = self.source + '/*\n.equ PN_BAD,3888\n*/\n.equ PM_OTHER_OBJECT,3888\n.ascii "PN_BAD = 3888 # literal"\n'
        self.assertEqual(len(LAYOUT.validate(source)["fields"]), len(LAYOUT.validate(self.source)["fields"]))

    @unittest.skipUnless(shutil.which("as") and shutil.which("objcopy"), "requires GNU binutils")
    def test_guarded_actual_assembler_preserves_instructions_and_rejects_late_alias(self):
        source = self.source + "\n.text\n.global probe\nprobe:\nmov $42,%eax\nret\n"
        guarded, _ = LAYOUT.guarded(source)
        with tempfile.TemporaryDirectory(prefix="hia-task-layout-") as temporary:
            root = Path(temporary)
            for name, body in (("base", source), ("guarded", guarded)):
                (root / f"{name}.S").write_text(body)
                subprocess.run(["as", "--64", "-o", str(root / f"{name}.o"), str(root / f"{name}.S")], check=True)
                subprocess.run(["objcopy", "-O", "binary", "--only-section=.text",
                                str(root / f"{name}.o"), str(root / f"{name}.text")], check=True)
            self.assertEqual((root / "base.text").read_bytes(), (root / "guarded.text").read_bytes())
            changed = guarded.replace("/* Exact request-node", ".set PN_A_RETRY,2608\n/* Exact request-node")
            (root / "changed.S").write_text(changed)
            result = subprocess.run(["as", "--64", "-o", str(root / "changed.o"), str(root / "changed.S")],
                                    capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"PN_A_RETRY", result.stderr)

    @unittest.skipUnless(shutil.which("as") and shutil.which("objcopy"), "requires GNU binutils")
    def test_transient_offset_reassignment_cannot_hide_before_final_assertions(self):
        unsafe = self.source + "\n.text\nPN_A_RETRY = 2608\nmovq $1,PN_A_RETRY(%rax)\nPN_A_RETRY = 3904\n"
        with tempfile.TemporaryDirectory(prefix="hia-task-layout-mutable-") as temporary:
            root = Path(temporary)
            (root / "unsafe.S").write_text(unsafe)
            subprocess.run(["as", "--64", "-o", str(root / "unsafe.o"), str(root / "unsafe.S")], check=True)
            subprocess.run(["objcopy", "-O", "binary", "--only-section=.text",
                            str(root / "unsafe.o"), str(root / "unsafe.text")], check=True)
            self.assertIn((2608).to_bytes(4, "little"), (root / "unsafe.text").read_bytes())
            self.rejects(unsafe, "noncanonical")
            safe, _ = LAYOUT.guarded(self.source)
            # A generator adding an assignment after validation still cannot
            # mutate the already frozen assembler symbol, even if it restores it.
            (root / "late.S").write_text(safe + "\n.text\nPN_A_RETRY = 2608\nmovq $1,PN_A_RETRY(%rax)\nPN_A_RETRY = 3904\n")
            result = subprocess.run(["as", "--64", "-o", str(root / "late.o"), str(root / "late.S")],
                                    capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"PN_A_RETRY", result.stderr)


if __name__ == "__main__":
    unittest.main()
