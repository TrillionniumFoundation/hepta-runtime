import importlib.util,os,pathlib,stat,tempfile,unittest
from unittest import mock
here=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location("cargo_image_capture",here/"cargo_image_capture.py")
capture=importlib.util.module_from_spec(spec);spec.loader.exec_module(capture)
class CargoImageCaptureControls(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.t.name);self.debug=self.root/"debug";self.debug.mkdir(mode=0o700);(self.debug/"deps").mkdir(mode=0o700)
  self.image=self.debug/"codex-maintenance-inspect";self.image.write_bytes(b"public compiler-output fixture\n");self.image.chmod(0o700)
  self.alias=self.debug/"deps/codex_maintenance_inspect-0123456789abcdef"
 def tearDown(self):self.t.cleanup()
 def read(self):return capture.capture(self.image,self.debug)
 def test_one_original_cache_name_is_captured(self):
  raw,record=self.read();self.assertEqual(raw,b"public compiler-output fixture\n");self.assertEqual(len(record["aliases"]),1)
 def test_both_normal_cargo_names_are_captured(self):
  os.link(self.image,self.alias);raw,record=self.read();self.assertEqual(raw,self.image.read_bytes());self.assertEqual(len(record["aliases"]),2);self.assertEqual(self.image.stat().st_nlink,2)
 def test_third_link_is_refused(self):
  os.link(self.image,self.alias);os.link(self.image,self.root/"third")
  with self.assertRaises(ValueError):self.read()
 def test_replaced_external_link_is_refused(self):
  os.link(self.image,self.root/"external")
  with self.assertRaises(ValueError):self.read()
 def test_wrong_dependency_basename_is_refused(self):
  os.link(self.image,self.debug/"deps/not-the-compiler-image")
  with self.assertRaises(ValueError):self.read()
 def test_symlink_image_is_refused(self):
  target=self.root/"another";self.image.rename(target);self.image.symlink_to(target)
  with self.assertRaises((ValueError,OSError)):self.read()
 def test_group_writable_image_is_refused(self):
  self.image.chmod(0o720)
  with self.assertRaises(ValueError):self.read()
 def test_changed_identity_during_full_read_is_refused(self):
  original_read=os.read;changed=False
  def read_then_change(fd,count):
   nonlocal changed
   raw=original_read(fd,count)
   if not changed:
    changed=True;self.image.chmod(0o500)
   return raw
  with mock.patch.object(capture.os,"read",side_effect=read_then_change):
   with self.assertRaises(ValueError):self.read()
 def test_frozen_copy_has_independent_inode_and_one_link(self):
  os.link(self.image,self.alias);raw,record=self.read();frozen=self.root/"frozen";frozen.write_bytes(raw);frozen.chmod(0o500)
  self.assertEqual(frozen.read_bytes(),raw);self.assertNotEqual(frozen.stat().st_ino,self.image.stat().st_ino);self.assertEqual(frozen.stat().st_nlink,1);self.assertEqual(stat.S_IMODE(frozen.stat().st_mode),0o500)
if __name__=="__main__":unittest.main(verbosity=2)
