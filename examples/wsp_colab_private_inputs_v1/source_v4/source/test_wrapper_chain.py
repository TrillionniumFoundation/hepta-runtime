# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Narrow real override-body and static bootstrap qualification, no adoption imports."""
import ast, copy, json, pathlib, unittest
import test_colab_integration as prior
import hepta_compute_base as base
class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.IntegrationTests("test_01_colab_plan_envelope_binds_original")
        self.f.setUp()
        source=pathlib.Path(base.__file__).with_name("hepta_compute_adoption.py").read_text()
        node=next(x for x in ast.parse(source).body if isinstance(x,ast.ClassDef) and x.name=="Router")
        method=next(x for x in node.body if isinstance(x,ast.FunctionDef) and x.name=="plan")
        cls=ast.parse("class ActualOverride(LocalRoute):" + chr(10) + "    pass" + chr(10)).body[0]
        cls.body=[copy.deepcopy(method)]
        module=ast.fix_missing_locations(ast.Module(body=[cls],type_ignores=[]))
        scope={"LocalRoute":prior.LocalRoute,"base":base}
        exec(compile(module,"actual-wrapper-plan-isolated","exec"),scope)
        self.route=scope["ActualOverride"](home=self.f.base,state=self.f.base/"wrapper-router",
                                         launcher=self.f.launcher)
    def tearDown(self):self.f.tearDown()
    def test_01_real_wrapper_forwards_explicit_colab(self):
        x=self.f
        r=self.route.plan("fixture-task",str(x.source),provider="colab",account="fixture",
            accelerator="cpu",wall_seconds=120,private_input_manifest=str(x.manifest),
            colab_job_release="research-inputs")
        self.assertEqual(r["intent"]["colab_job_release"],"research-inputs")
        self.assertIn("execution-colab-inputs.py",r["execution_source"]["path"])
        self.assertNotIn("adoption",r)
        self.assertEqual(x.launcher.calls,[])
    def test_02_actual_base_rejects_adoption_scope(self):
        with self.assertRaises(base.RouterError):
            self.route.plan("fixture-task",str(self.f.source),provider="kaggle",
                account="tomas",private_input_manifest=str(self.f.manifest),
                colab_job_release="research-inputs")
        self.assertEqual(self.f.launcher.calls,[])
    def test_03_wrapper_cli_parse_and_forward_fields_present(self):
        s=pathlib.Path(base.__file__).with_name("hepta_compute_adoption.py").read_text()
        t=ast.parse(s);functions={x.name:x for x in t.body if isinstance(x,ast.FunctionDef)}
        opts=[n for n in ast.walk(functions["parser"]) if isinstance(n,ast.Call)
              and n.args and isinstance(n.args[0],ast.Constant)
              and n.args[0].value=="--colab-job-release"]
        self.assertEqual(len(opts),1)
        calls=[n for n in ast.walk(functions["main"]) if isinstance(n,ast.Call)
               and isinstance(n.func,ast.Attribute) and n.func.attr=="plan"]
        self.assertEqual(len(calls),1)
        self.assertEqual(sum(k.arg=="colab_job_release" for k in calls[0].keywords),1)
    def test_04_bootstrap_keeps_all_old_authority_files(self):
        p=pathlib.Path(base.__file__).with_name("bootstrap_fixed.py")
        t=ast.parse(p.read_text())
        sets=[n.value for n in ast.walk(t) if isinstance(n,ast.Assign)
              and any(isinstance(a,ast.Name) and a.id=="required" for a in n.targets)]
        self.assertEqual(len(sets),1);names=ast.literal_eval(sets[0])
        self.assertEqual(len(names),18)
        self.assertTrue({"adoption_security.py","adoption_controller.py",
            "hepta_kaggle_adoption.py","register_mac_authority.py",
            "reservation_retirement.py","colab_input_stage.py",
            "colab_input_router.py","colab_input_guard.py"}<=names)
        self.assertIn("wsp-colab-private-inputs-20261215-5177-v1",p.read_text())
