"""Adversarial controls for the explicit single-working source profile."""
import ast
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

HELPER=Path(__file__).with_name("hia_native_single_working_source.py")
spec=importlib.util.spec_from_file_location("single_working_controls",HELPER)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class SingleWorkingControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="single-working-control-")
        self.root=Path(self.tmp.name)
        self.src=m.fresh_directory(self.root/"source")
        self.out=m.fresh_directory(self.root/"working")
        self.ev=m.fresh_directory(self.root/"evidence")
        self.source=m.Tree(self.src);self.working=m.Tree(self.out);self.evidence=m.Tree(self.ev)
        self.add(self.source,"src/a.py",b"original-a",0o644)
        self.add(self.source,"src/b.py",b"original-b",0o755)
        self.add(self.source,"tests/fixture.py",b"retained-a",0o400)
        self.add(self.source,"Cargo.toml",b"[package]\n",0o644)

    def tearDown(self):
        m.ACTIVE_DEADLINE=None;m.ACTIVE_OWNER=None
        self.source.close();self.working.close();self.evidence.close()
        self.tmp.cleanup()

    def add(self,tree,name,raw,mode):
        return tree.create(name,raw,mode)

    def copied(self):
        old,new=m.clone_once(self.source,self.working)
        self.assertEqual(m.content_map(old),m.content_map(new))
        return old,new

    def relation(self,before,replacements,deleted=()):
        expected=m.content_map(before)
        for n in deleted:del expected[n]
        for n,(raw,mode) in replacements.items():expected[n]={**m.pin(raw),"mode":mode}
        return m.apply_relation(self.working,self.evidence,"test-stage",before,replacements,set(deleted),expected)

    def test_copy_has_complete_modes_bytes_and_distinct_inodes(self):
        old,new=self.copied()
        self.assertEqual(len(new),4)
        for name in old:
            self.assertNotEqual((old[name]["stat"]["dev"],old[name]["stat"]["ino"]),
                                (new[name]["stat"]["dev"],new[name]["stat"]["ino"]))
        self.assertEqual(self.source.scan(),old)

    def test_same_byte_different_mode_cannot_equal_complete_map(self):
        old,new=self.copied()
        os.chmod(self.out/"src/a.py",0o600)
        self.assertNotEqual(m.content_map(self.working.scan()),m.content_map(old))

    def test_regular_source_hardlink_refused(self):
        os.link(self.src/"src/a.py",self.root/"alias")
        with self.assertRaisesRegex(ValueError,"singly-linked"):self.source.scan()

    def test_leaf_symlink_refused(self):
        p=self.src/"src/a.py";p.unlink();p.symlink_to(self.src/"src/b.py")
        with self.assertRaises(ValueError):self.source.scan()

    def test_fifo_read_is_promptly_refused(self):
        p=self.src/"src/a.py";p.unlink();os.mkfifo(p)
        with self.assertRaises(ValueError):self.source.raw("src/a.py")

    def test_nonordinary_selected_directory_refused(self):
        os.rename(self.src/"src",self.src/"src-old")
        (self.src/"src").symlink_to(self.src/"src-old",target_is_directory=True)
        with self.assertRaises(ValueError):self.source.scan()

    def test_root_parent_symlink_is_refused(self):
        (self.root/"alias").symlink_to(self.src,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):m.Tree(self.root/"alias")

    def test_held_parent_swap_does_not_read_outside_and_is_rejected(self):
        outside=m.fresh_directory(self.root/"outside")
        (outside/"a.py").write_bytes(b"evil")
        original_open=os.open;fired=False;outside_opened=False
        olddir=self.src/"src-moved"
        def patched(name,flags,*args,**kwargs):
            nonlocal fired,outside_opened
            if name=="a.py" and kwargs.get("dir_fd") is not None and not fired:
                fired=True;os.rename(self.src/"src",olddir)
                (self.src/"src").symlink_to(outside,target_is_directory=True)
            fd=original_open(name,flags,*args,**kwargs)
            if name=="a.py":
                outside_opened=os.fstat(fd).st_ino==os.stat(outside/"a.py").st_ino
            return fd
        with mock.patch.object(m.os,"open",side_effect=patched):
            with self.assertRaises(ValueError):self.source.raw("src/a.py")
        self.assertTrue(fired);self.assertFalse(outside_opened)
        (self.src/"src").unlink();os.rename(olddir,self.src/"src")

    def test_fifo_swap_after_lstat_is_nonblocking_and_refused(self):
        original_open=os.open;fired=False
        def patched(name,flags,*args,**kwargs):
            nonlocal fired
            if name=="a.py" and kwargs.get("dir_fd") is not None and not fired:
                fired=True;(self.src/"src/a.py").unlink();os.mkfifo(self.src/"src/a.py")
            return original_open(name,flags,*args,**kwargs)
        with mock.patch.object(m.os,"open",side_effect=patched):
            with self.assertRaises(ValueError):self.source.raw("src/a.py")
        self.assertTrue(fired)

    def test_complete_regular_replacement_and_deletion(self):
        old,before=self.copied()
        result,receipt=self.relation(before,{"src/a.py":(b"retained-a",0o644)},["src/b.py"])
        self.assertEqual(result["src/a.py"]["sha256"],m.pin(b"retained-a")["sha256"])
        self.assertNotIn("src/b.py",result)
        self.assertEqual(self.source.scan(),old)
        self.assertFalse(json.loads(__import__("gzip").decompress(Path(receipt["path"]).read_bytes()))["original_copy_project_or_verify_called"])

    def test_bad_preimage_rejected_before_any_replacement(self):
        _,before=self.copied()
        (self.out/"src/a.py").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"preimage changed"):
            self.relation(before,{"src/a.py":(b"retained",0o644)})
        self.assertEqual((self.out/"src/a.py").read_bytes(),b"tampered")

    def test_retained_fixture_capture_requires_full_snapshot_identity(self):
        _,before=self.copied()
        p=self.out/"tests/fixture.py";p.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"fixture changed"):
            m.capture_replacement(self.working,before,"src/a.py","tests/fixture.py",m.pin(b"retained-a"))

    def test_late_unrelated_edit_rejected_even_same_length(self):
        _,before=self.copied()
        (self.out/"src/b.py").write_bytes(b"tampered-b")
        with self.assertRaisesRegex(ValueError,"postimage"):
            self.relation(before,{"src/a.py":(b"retained-a",0o644)})

    def test_same_bytes_rewrite_is_rejected_by_eight_field_identity(self):
        _,before=self.copied()
        p=self.out/"src/b.py";raw=p.read_bytes()
        p.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,"physical input"):
            self.relation(before,{"src/a.py":(b"retained-a",0o644)})

    def test_undeclared_output_added_is_rejected(self):
        _,before=self.copied()
        self.working.create("src/extra.py",b"extra",0o644)
        with self.assertRaisesRegex(ValueError,"postimage"):
            self.relation(before,{"src/a.py":(b"retained-a",0o644)})

    def test_omitted_exclusion_cannot_match_complete_relation(self):
        _,before=self.copied()
        expected=m.content_map(before);del expected["src/b.py"]
        with self.assertRaisesRegex(ValueError,"omits"):
            m.apply_relation(self.working,self.evidence,"bad",before,{},set(),expected)

    def test_current_selected_drops_both_complete_old_domains(self):
        self.add(self.source,"asm/nested/a.S",b"asm",0o644)
        self.add(self.source,"qualification/sub/test.py",b"qual",0o644)
        _,before=self.copied()
        selected={n for n in before if m.is_selected(n,m.CURRENT_DIRECTORIES)}
        deleted=set(before)-selected
        self.assertEqual(deleted,{"asm/nested/a.S","qualification/sub/test.py"})
        after,_=self.relation(before,{},deleted)
        self.assertEqual(set(after),selected)

    def test_current_drop_missing_one_file_is_rejected(self):
        self.add(self.source,"asm/a.S",b"asm",0o644)
        self.add(self.source,"qualification/a.py",b"qual",0o644)
        _,before=self.copied()
        expected={n:r for n,r in m.content_map(before).items() if m.is_selected(n,m.CURRENT_DIRECTORIES)}
        with self.assertRaisesRegex(ValueError,"omits"):
            m.apply_relation(self.working,self.evidence,"bad",before,{},{"asm/a.S"},expected)

    def test_replace_parent_redirection_refused_without_touching_alias_target(self):
        _,before=self.copied()
        outside=m.fresh_directory(self.root/"outside")
        (outside/"a.py").write_bytes(b"outside")
        os.rename(self.out/"src",self.out/"old-src")
        (self.out/"src").symlink_to(outside,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):
            self.working.replace("src/a.py",b"retained",0o644,before["src/a.py"])
        self.assertEqual((outside/"a.py").read_bytes(),b"outside")
        (self.out/"src").unlink();os.rename(self.out/"old-src",self.out/"src")

    def test_replacement_unrelated_mode_preserved(self):
        _,before=self.copied()
        after,_=self.relation(before,{"src/a.py":(b"retained",0o400)})
        self.assertEqual(after["src/a.py"]["mode"],0o400)
        self.assertEqual(after["src/b.py"],before["src/b.py"])

    def test_complete_pin_rejects_wrong_sha(self):
        with self.assertRaisesRegex(ValueError,"pin differs"):
            self.source.raw("src/a.py",{"sha256":"0"*64})

    def test_fresh_destination_cannot_reuse_existing_root(self):
        with self.assertRaises(FileExistsError):m.fresh_directory(self.out)

    def test_path_traversal_and_noncanonical_names_refused(self):
        for name in ("../escape","/abs","src//a","src/./a","src/../a","src\\a","src/a/"):
            with self.subTest(name=name),self.assertRaises(ValueError):m.parts(name)

    def test_deadline_is_one_fixed_900_boundary(self):
        m.ACTIVE_DEADLINE=10.0
        with mock.patch.object(m.time,"monotonic",return_value=10.0):
            with self.assertRaises(TimeoutError):self.source.scan()
        self.assertEqual(m.WORK_SECONDS,900)

    def test_source_after_checks_detect_complete_copy_mutation(self):
        old,_=self.copied()
        (self.src/"src/b.py").write_bytes(b"original-b")
        self.assertNotEqual(self.source.scan(),old)

    def test_original_owner_helpers_are_exact_ast(self):
        original=Path(sys.argv_original_prepare).read_text() if hasattr(sys,"argv_original_prepare") else None
        if original is None:self.skipTest("full source owner comparison is performed by the A/B observer")
        before=ast.parse(original);after=ast.parse(HELPER.read_text())
        for name in ("proc_table","Owner"):
            x=next(n for n in before.body if getattr(n,"name",None)==name)
            y=next(n for n in after.body if getattr(n,"name",None)==name)
            self.assertEqual(ast.dump(x,include_attributes=False),ast.dump(y,include_attributes=False))

if __name__=="__main__":
    if "--original-prepare" in sys.argv:
        i=sys.argv.index("--original-prepare")
        sys.argv_original_prepare=sys.argv[i+1];del sys.argv[i:i+2]
    unittest.main(verbosity=2)
