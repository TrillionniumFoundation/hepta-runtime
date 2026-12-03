"""Refuse drifting original recipe boundaries; no runtime pass is inferred."""
from pathlib import Path
from unittest import mock
import importlib.util,json,shutil,tempfile,types,unittest

ROOT=Path(__file__).resolve().parents[2]
PATH=ROOT/'tests/hia_native/historical_public58/materialize.py'
spec=importlib.util.spec_from_file_location('recipe_materializer',PATH)
materialize=importlib.util.module_from_spec(spec);spec.loader.exec_module(materialize)
recipe,reader=materialize.load_recipe_reader(ROOT)

class OriginalRecipeAuthorityTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(prefix='hia-original-recipe-controls-');self.addCleanup(self.temp.cleanup)
  self.root=Path(self.temp.name)/'root';self.root.mkdir();self.profile=json.loads((ROOT/recipe.PROFILE).read_bytes())
  names=[recipe.PROFILE.as_posix(),self.profile['shell_metadata_authority']['path'],*(row['fixture'] for row in self.profile['restore'].values())]
  for name in names:
   destination=self.root/name;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,destination)

 def test_both_original_metadata_files_preserve_the_complete_original_authority(self):
  value=recipe.authority(self.root,reader)
  self.assertEqual(set(value['restore']),recipe.VENDOR_PATHS)
  self.assertEqual(len(value['complete_original_shell_metadata_inputs']),71)
  self.assertFalse(value['whole_runtime_replaced'])

 def test_every_complete_original_fixture_is_checked(self):
  for row in self.profile['restore'].values():
   path=self.root/row['fixture'];raw=path.read_bytes()
   try:
    with self.subTest(path=row['fixture']):
     path.write_bytes(raw+b'\x00')
     with self.assertRaisesRegex(ValueError,'original recipe bytes changed'):recipe.authority(self.root,reader)
   finally:path.write_bytes(raw)

 def test_missing_and_additional_fixture_files_are_both_refused(self):
  path=self.root/next(iter(self.profile['restore'].values()))['fixture'];raw=path.read_bytes();path.unlink()
  with self.assertRaisesRegex(ValueError,'fixture inventory changed'):recipe.authority(self.root,reader)
  path.write_bytes(raw);extra=self.root/recipe.PREFIX/'recipe_source/unexpected.hepta';extra.write_bytes(b'unregistered')
  with self.assertRaisesRegex(ValueError,'fixture inventory changed'):recipe.authority(self.root,reader)

 def test_source_cannot_rebind_its_recipe_authority(self):
  path=self.root/recipe.PROFILE;value=json.loads(path.read_bytes());value['original_shell_commit']='0'*40;path.write_text(json.dumps(value))
  with self.assertRaisesRegex(ValueError,'recipe authority changed'):recipe.authority(self.root,reader)

 def test_whole_shell_metadata_authority_is_pinned(self):
  path=self.root/self.profile['shell_metadata_authority']['path'];path.write_bytes(path.read_bytes()+b'\n')
  with self.assertRaisesRegex(ValueError,'shell metadata authority changed'):recipe.authority(self.root,reader)

 def test_a_symlink_cannot_supply_an_original_source(self):
  path=self.root/next(iter(self.profile['restore'].values()))['fixture'];raw=path.read_bytes();target=self.root/'outside-source';target.write_bytes(raw);path.unlink();path.symlink_to(target)
  with self.assertRaises(AssertionError):recipe.authority(self.root,reader)

 def test_original_authorities_are_reread_after_capture(self):
  name=next(iter(self.profile['restore'].values()))['fixture'];path=self.root/name;raw=path.read_bytes();calls=0
  def drift(root,relative):
   nonlocal calls
   if str(relative)==name:
    calls+=1
    if calls==2:path.write_bytes(raw+b'\x00')
   return materialize.read(root,relative)
  replacement=types.SimpleNamespace(**vars(reader));replacement.read=drift
  with self.assertRaisesRegex(ValueError,'terminal readback'):recipe.authority(self.root,replacement)
  self.assertEqual(calls,2)

 def test_every_original_materializer_function_remains_exact(self):
  import ast,copy
  original=(ROOT/recipe.PREFIX/'projection_source/materialize_original.py').read_bytes()
  before={n.name:n for n in ast.parse(original).body if isinstance(n,ast.FunctionDef)}
  after={n.name:n for n in ast.parse(PATH.read_bytes()).body if isinstance(n,ast.FunctionDef)}
  after['main']=copy.deepcopy(after['historical_main']);after['main'].name='main'
  for name,node in before.items():self.assertEqual(ast.dump(node,include_attributes=False),ast.dump(after[name],include_attributes=False),name)

if __name__=='__main__':unittest.main()
