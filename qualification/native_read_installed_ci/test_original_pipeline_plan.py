"""Check the real pipeline guard against this checkout's complete frozen plan."""
import argparse,ast,copy,json,sys,types,unittest
from pathlib import Path
parser=argparse.ArgumentParser(allow_abbrev=False,add_help=False)
parser.add_argument("--pipeline",type=Path,default=Path(__file__).with_name("run_original_pipeline.py"))
parser.add_argument("--plan",type=Path,default=Path(__file__).with_name("originals-r2")/"PIPELINE_PLAN.json")
selected,unittest_args=parser.parse_known_args()
sys.argv=[sys.argv[0],*unittest_args]
source=selected.pipeline.read_text()
plan=json.loads(selected.plan.read_bytes())
tree=ast.parse(source)
cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=="Pipeline")
init=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=="__init__")
guards=[n for n in ast.walk(init)if isinstance(n,ast.Call)and len(n.args)==2 and isinstance(n.args[1],ast.Constant)and n.args[1].value=="original complete pipeline plan"]
assert len(guards)==1
code=compile(ast.fix_missing_locations(ast.Expression(guards[0].args[0])),"actual-plan-guard","eval")
def accepted(p):return eval(code,{"self":types.SimpleNamespace(plan=p)})
class ActualPlanContract(unittest.TestCase):
    def test_current_inline_plan_is_accepted(self):
        self.assertEqual(plan["schema"],"hepta.audit.native-read-word-inline-fresh-pipeline-plan.v1")
        self.assertEqual(plan["source_controls"]["all_methods"],234)
        self.assertEqual(plan["source_controls"]["all_modules"],17)
        self.assertTrue(accepted(copy.deepcopy(plan)))
    def test_obsolete_cache_schema_is_refused(self):
        p=copy.deepcopy(plan);p["schema"]="hepta.audit.native-read-word-cache-fresh-pipeline-plan.v1"
        self.assertFalse(accepted(p))
    def test_old_229_method_count_is_refused(self):
        p=copy.deepcopy(plan);p["source_controls"]["all_methods"]=229
        self.assertFalse(accepted(p))
    def test_extra_method_is_refused(self):
        p=copy.deepcopy(plan);p["source_controls"]["all_methods"]=235
        self.assertFalse(accepted(p))
    def test_missing_module_is_refused(self):
        p=copy.deepcopy(plan);p["source_controls"]["all_modules"]=16
        self.assertFalse(accepted(p))
    def test_extra_module_is_refused(self):
        p=copy.deepcopy(plan);p["source_controls"]["all_modules"]=18
        self.assertFalse(accepted(p))
    def test_missing_schema_is_refused(self):
        p=copy.deepcopy(plan);del p["schema"]
        with self.assertRaises(KeyError):accepted(p)
unittest.main(verbosity=2)
