#!/usr/bin/env python3
# Source-only recovery; native qualification and publication are separate.
from __future__ import annotations
import argparse, ast, base64, copy, hashlib, json, os, re, shlex, stat
import subprocess, sys, time, traceback, types, zipfile
from pathlib import Path
BASE = "07017c8578e863e016431debe4cc2fb9c3916233"
BASE_TREE = "1c0744d12c64a59c91d6e995fb05b629862fd2ab"
BASE_PARENT = "837d0b1b78c1230b6953dcc6a35a738799961df7"
OLD_CORE = "1419c7764ec2dbcb469ed55aa0055104289b3b2a"
CORE = "d3757d05fe4fb4b55ecf696f0463f4e6d3d4f6b5"
CORE_TREE = "48bb3816793fa534fde71a66e4230ce7fa72fe05"
INPUT_TREE = "7edb94eefba618e33963bf5e799c4c8607977116"
BRANCH = "audit/runtime-pair-recovery-20270101-3d277954"
HISTORY = "8dadd4d2a2beb46cbe730bfeca941320ffdcf712"
HISTORY_TREE = "1f0a999685fd85e853d28cb5774e5f025bd49c38"
AUTHOR = ".github/scripts/hia_cloud_source_pair.py"
REGISTRY_AUTHOR = "hia/authoring/current_registry_source_v2/integrate_source.py"
PAIR = "config/hia-source-pair.json"
RELEASE = "deploy/contracts/hia-release-pair.json"
FORMAL = "deploy/contracts/hia-release-formal.json"
ANCESTRY = "config/hia-product-ancestry.json"
DIAGNOSTIC = (".github/workflows/hia-pair-recovery-3d277954.yml",
              ".github/scripts/hia_pair_recovery_3d277954.py")
FORMAL_INPUTS = {
 "scripts/hia_release_formal.py": {"bytes":44957,"sha256":"a395722614270c465b185b42cca67971ec622f86d328e8e0aa9830dfb688f6cb"},
 "tests/test_hia_release_formal.py": {"bytes":45946,"sha256":"571cd568e8708de373640ef246c7e6b9b8a6df354628945b43c47de3e0c70d4a"}}
ANCESTRY_OUTPUT = {"bytes":175718,"sha256":"3c87774e1990ce1b6b94caf2de7dc3e8fe3e2a606a9325fdc886bb4e05f5f891"}
COMPILER_SOURCE = {"bytes":468872,"sha256":"30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"}
CATALOG = {"bytes":460430,"sha256":"c48472aa177ddc81914cc59b10ed7a53d80d64a7aac122ad6ece1b97de0931fb"}
FALSE_SCOPE = {"source_generation_only":True,"native_or_mcp_qualified":False,
 "installed_service_qualified":False,"whole_release_qualified":False,
 "production_activated":False,"full_language_formally_proved":False,
 "receipt_authorizes_execution":False,"historical_qualification_transferred":False}

ALLOWED = [".github/workflows/hia-arm64-retained-subjects.yml",".github/workflows/hia-ubuntu2204-source-pair.yml",".github/workflows/hia-worker-connected-v2.yml",".github/workflows/hia-worker-installed-manager.yml",".github/workflows/hia-worker-terminal-native.yml","config/hia-product-ancestry.json","config/hia-source-pair.json","deploy/contracts/hia-release-formal.json","deploy/contracts/hia-release-pair.json","hia/.github/scripts/hia_native_prepare.py","hia/.github/scripts/hia_runtime_public_source_relation.json","hia/authoring/current_registry_source_v2/INPUTS.json","hia/authoring/current_registry_source_v2/SOURCE_RELATION.json","hia/authoring/current_registry_source_v2/integrate_source.py","hia/authoring/current_registry_source_v2/source_controls.py","hia/authoring/worker_terminal_failure_v1/source_profiles.py","hia/native/runtime_mcp_sources.json","hia/scripts/hia_native_public_source.py","scripts/hia_release_formal.py","src/mcp/hia_core_language_registry.json","tests/hia_arm64_github_qualification.py","tests/hia_arm64_subject_export.py","tests/test_hia_release_formal.py"]
CONTROL_COMMANDS = [["source-pair-controls",["scripts/test_hia_source_pair.py","-v"],8],["catalog-controls",["-m","unittest","discover","-s","scripts","-p","test_sync_hia_catalog.py","-v"],29],["module-registry-controls",["tests/test_hia_module_source_registry.py","-v"],28],["explicit-product-controls",["tests/test_hia_explicit_product_integration.py","-v"],53],["formal-full-controls",["tests/test_hia_release_formal.py","-v"],37],["native-helper-controls",["tests/test_hia_native_helper_mcp_integration.py","-v"],134],["scalar-ancestry-controls",["tests/test_hia_scalar_call_mcp_integration.py","-v"],70],["original-ancestry-controls",[".github/scripts/test_hia_cloud_source_pair_ancestry.py","-v"],3],["current-registration-controls",["scripts/test_hia_current_source_registry.py","-v"],20],["arm-source-qualification-controls",["tests/test_hia_arm64_github_qualification.py","-v"],48],["arm-exporter-controls",["tests/test_hia_arm64_subject_export.py","-v"],109]]
WORKER_TRANSITION = "from pathlib import Path\nimport argparse,ast,copy,hashlib,importlib.util,json,os,subprocess,sys,time\nparser=argparse.ArgumentParser()\nparser.add_argument('--runtime',required=True,type=Path)\nparser.add_argument('--evidence',required=True,type=Path)\nparser.add_argument('--expected-core',required=True)\nparser.add_argument('--expected-runtime',required=True)\nargs=parser.parse_args()\nr=args.runtime.resolve(strict=True);e=args.evidence.resolve(strict=True)\nassert sys.flags.optimize == 0\nbase='07017c8578e863e016431debe4cc2fb9c3916233'\nold_core='1419c7764ec2dbcb469ed55aa0055104289b3b2a'\nnew_core=args.expected_core\nassert len(new_core)==40 and all(c in '0123456789abcdef' for c in new_core)\nh=r/'hia';here='authoring/current_registry_source_v2/'\nprofile='authoring/worker_terminal_failure_v1/source_profiles.py'\nassert subprocess.check_output(['git','rev-parse','HEAD'],cwd=r,text=True).strip()==args.expected_runtime\nassert subprocess.check_output(['git','show','-s','--format=%P','HEAD'],cwd=r,text=True).strip()==base\nassert new_core in (r/'config/hia-source-pair.json').read_text()\ndef original(name):return subprocess.check_output(['git','show',base+':'+name],cwd=r)\ndef load(path,name):\n spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value\nauthor=load(h/here/'integrate_source.py','pair_prior_author')\napi=author.api_at(h);pin=author.pin\nold_author=original('hia/'+here+'integrate_source.py')\nold_inputs=original('hia/'+here+'INPUTS.json')\nold_profile=original('hia/'+profile)\nold_controls=original('hia/'+here+'source_controls.py')\nassert (h/here/'integrate_source.py').read_bytes()==old_author\nassert (h/here/'INPUTS.json').read_bytes()==old_inputs\nassert (h/profile).read_bytes()==old_profile\nassert pin(old_inputs)==author.INPUTS_PIN\nassert old_profile.count(old_core.encode())==1 and new_core.encode() not in old_profile\nnew_profile=old_profile.replace(old_core.encode(),new_core.encode(),1)\nreviewed=api.decode(old_inputs)\nold_row=copy.deepcopy(reviewed['files'][profile])\nassert old_row==api.record(old_profile,0o644)\n(h/profile).write_bytes(new_profile)\ncapture=author.Capture(h,api)\nnew_row=capture.record(profile)\nassert new_row==api.record(new_profile,0o644)\nreviewed['files'][profile]=new_row\nnew_inputs=api.encode(reviewed)\nassert {k:v for k,v in api.decode(old_inputs).items() if k!='files'}=={k:v for k,v in reviewed.items() if k!='files'}\nremaining=copy.deepcopy(reviewed);remaining['files'][profile]=old_row\nassert api.encode(remaining)==old_inputs\nold_decl='INPUTS_PIN = '+repr(pin(old_inputs))\nnew_decl='INPUTS_PIN = '+repr(pin(new_inputs))\nassert old_author.decode().count(old_decl)==1\nnew_author=old_author.decode().replace(old_decl,new_decl,1).encode()\nassert new_author.decode().replace(new_decl,old_decl,1).encode()==old_author\n(h/here/'INPUTS.json').write_bytes(new_inputs)\n(h/here/'integrate_source.py').write_bytes(new_author)\nworkflows={\n'.github/workflows/hia-arm64-retained-subjects.yml':1,\n'.github/workflows/hia-worker-connected-v2.yml':1,\n'.github/workflows/hia-worker-terminal-native.yml':2,\n'.github/workflows/hia-worker-installed-manager.yml':2,\n'.github/workflows/hia-ubuntu2204-source-pair.yml':1,\n}\nfor name,count in workflows.items():\n raw=original(name)\n assert raw.count(old_core.encode())==count,(name,raw.count(old_core.encode()))\n updated=raw.replace(old_core.encode(),new_core.encode())\n (r/name).write_bytes(updated)\nhelper=r'''def inverse_worker_source_pair_author(source, testcase, reviewed_inputs, worker_profile):\n    \"\"\"Restore the complete reviewed Worker selection and unchanged prior author.\"\"\"\n    testcase.assertIs(type(reviewed_inputs), bytes)\n    testcase.assertIs(type(worker_profile), bytes)\n    identity = lambda raw: {\"bytes\": len(raw), \"sha256\": hashlib.sha256(raw).hexdigest()}\n    testcase.assertEqual(identity(reviewed_inputs), __NEW_INPUT_PIN__)\n    testcase.assertEqual(identity(worker_profile), __NEW_PROFILE_PIN__)\n    current = json.loads(reviewed_inputs)\n    name = \"authoring/worker_terminal_failure_v1/source_profiles.py\"\n    testcase.assertEqual(current[\"files\"][name], __NEW_ROW__)\n    testcase.assertEqual((current[\"source_file_count\"], current[\"added_source_count\"],\n                          current[\"current_source_count\"]), (508, 486, 3841))\n    before, after = __OLD_CORE_BYTES__, __NEW_CORE_BYTES__\n    testcase.assertEqual(worker_profile.count(after), 1)\n    testcase.assertNotIn(before, worker_profile)\n    prior_profile = worker_profile.replace(after, before, 1)\n    testcase.assertEqual(identity(prior_profile), __OLD_PROFILE_PIN__)\n    prior = copy.deepcopy(current)\n    prior[\"files\"][name] = __OLD_ROW__\n    prior_raw = (json.dumps(prior, sort_keys=True, indent=2, allow_nan=False) + \"\\n\").encode()\n    testcase.assertEqual(identity(prior_raw), __OLD_INPUT_PIN__)\n    declarations = []\n    for node in ast.parse(source).body:\n        targets = node.targets if isinstance(node, ast.Assign) else (\n            [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])\n        if any(isinstance(target, ast.Name) and target.id == \"INPUTS_PIN\"\n               for target in targets):\n            declarations.append(node)\n    testcase.assertEqual(len(declarations), 1)\n    testcase.assertIsInstance(declarations[0], ast.Assign)\n    testcase.assertEqual(len(declarations[0].targets), 1)\n    declaration = ast.get_source_segment(source, declarations[0])\n    testcase.assertEqual(declaration, __NEW_DECL__)\n    testcase.assertEqual(source.count(declaration), 1)\n    restored = source.replace(declaration, __OLD_DECL__, 1)\n    testcase.assertEqual(identity(restored.encode()), __OLD_AUTHOR_PIN__)\n    return restored, prior_raw\n\n\n'''\nvalues={\n'__NEW_INPUT_PIN__':pin(new_inputs),'__NEW_PROFILE_PIN__':pin(new_profile),\n'__NEW_ROW__':new_row,'__OLD_CORE_BYTES__':old_core.encode(),'__NEW_CORE_BYTES__':new_core.encode(),\n'__OLD_PROFILE_PIN__':pin(old_profile),'__OLD_ROW__':old_row,'__OLD_INPUT_PIN__':pin(old_inputs),\n'__NEW_DECL__':new_decl,'__OLD_DECL__':old_decl,'__OLD_AUTHOR_PIN__':pin(old_author)}\nfor key,value in values.items():\n assert helper.count(key)>=1,key\n helper=helper.replace(key,repr(value))\nassert '__NEW_' not in helper and '__OLD_' not in helper\nanchor='def inverse_frozen_read_author(source, testcase, reviewed_inputs):\\n'\ntext=old_controls.decode()\nassert text.count(anchor)==1\ntext=text.replace(anchor,helper+anchor,1)\nanchor='        admitted_source = current\\n        current, frozen_prior_inputs = inverse_frozen_read_author(current, self, reviewed_inputs)\\n'\nreplacement='        current, reviewed_inputs = inverse_worker_source_pair_author(\\n            current, self, reviewed_inputs,\\n            (self.source / \"authoring/worker_terminal_failure_v1/source_profiles.py\").read_bytes())\\n'+anchor\nassert text.count(anchor)==1\ntext=text.replace(anchor,replacement,1)\ntests=r'''    def test_worker_source_pair_inverse_is_exact_and_closed(self):\n        source = (self.source / self.author.SELF).read_text()\n        inputs = (self.source / self.author.INPUTS).read_bytes()\n        profile_name = \"authoring/worker_terminal_failure_v1/source_profiles.py\"\n        profile = (self.source / profile_name).read_bytes()\n        restored, prior_inputs = inverse_worker_source_pair_author(source, self, inputs, profile)\n        self.assertEqual(self.author.pin(restored.encode()), __OLD_AUTHOR_PIN__)\n        self.assertEqual(self.author.pin(prior_inputs), __OLD_INPUT_PIN__)\n        before, after = json.loads(prior_inputs), json.loads(inputs)\n        self.assertEqual(set(before), set(after))\n        for name in before:\n            if name != \"files\":\n                self.assertEqual(before[name], after[name])\n        self.assertEqual(set(before[\"files\"]), set(after[\"files\"]))\n        self.assertEqual([name for name in before[\"files\"]\n                          if before[\"files\"][name] != after[\"files\"][name]], [profile_name])\n        changed_inputs = []\n        for label, mutate in (\n                (\"profile mode\", lambda value: value[\"files\"][profile_name].update(mode=0o755)),\n                (\"profile size\", lambda value: value[\"files\"][profile_name].update(bytes=1)),\n                (\"missing profile\", lambda value: value[\"files\"].pop(profile_name)),\n                (\"count\", lambda value: value.update(current_source_count=3840)),\n                (\"qualification\", lambda value: value.update(native_qualified=True)),\n                (\"extra field\", lambda value: value.update(unreviewed=True))):\n            changed = copy.deepcopy(after)\n            mutate(changed)\n            changed_inputs.append((label, self.api.encode(changed)))\n        for label, changed in changed_inputs + [(\"trailing bytes\", inputs + b\"\\n\")]:\n            with self.subTest(worker_input_inverse=label):\n                with self.assertRaises((AssertionError, ValueError, SyntaxError)):\n                    inverse_worker_source_pair_author(source, self, changed, profile)\n        for changed in (\n                profile + b\"\\n\",\n                profile.replace(__NEW_CORE_BYTES__, __OLD_CORE_BYTES__, 1),\n                profile.replace(b'\"compiler_image_bytes\": 628108', b'\"compiler_image_bytes\": 628109', 1),\n                profile.replace(b'e8135d70116bd9894dd738e5cf7aca4a6b6cdca9', b'0' * 40, 1)):\n            self.assertNotEqual(changed, profile)\n            with self.subTest(worker_profile_inverse=hashlib.sha256(changed).hexdigest()):\n                with self.assertRaises((AssertionError, ValueError, SyntaxError)):\n                    inverse_worker_source_pair_author(source, self, inputs, changed)\n        for changed in (\n                source.replace(\"INPUTS_PIN = \", \"INPUTS_PIN = {} # \", 1),\n                source + \"\\nINPUTS_PIN = {}\\n\",\n                source.replace(\"def inputs(\", \"def other_inputs(\", 1),\n                source.replace(\"and all(value.get(name) is False for name in FALSE_FLAGS)\",\n                               \"and True\", 1)):\n            self.assertNotEqual(changed, source)\n            with self.subTest(worker_author_inverse=hashlib.sha256(changed.encode()).hexdigest()):\n                with self.assertRaises((AssertionError, ValueError, SyntaxError)):\n                    inverse_worker_source_pair_author(changed, self, inputs, profile)\n        for mode in (0o600, 0o755):\n            with self.subTest(worker_profile_mode=mode), self.changed(profile_name, mode=mode):\n                self.rejects()\n\n'''\nfor key in ('__OLD_AUTHOR_PIN__','__OLD_INPUT_PIN__','__NEW_CORE_BYTES__','__OLD_CORE_BYTES__'):\n assert tests.count(key)>=1\n tests=tests.replace(key,repr(values[key]))\nanchor='    def test_author_function_bodies_preserve_original_checks(self):\\n'\nassert text.count(anchor)==1\ntext=text.replace(anchor,tests+anchor,1)\nold_completion='    complete = expected == 18 and result.testsRun == expected\\n'\nnew_completion='    complete = expected == 19 and result.testsRun == expected\\n'\nassert text.count(old_completion)==1\ntext=text.replace(old_completion,new_completion,1)\nchain='        admitted_source = current\\n        current, frozen_prior_inputs = inverse_frozen_read_author(current, self, reviewed_inputs)\\n'\nassert text.count(helper)==1 and text.count(tests)==1 and text.count(replacement)==1\nrestored_controls=text.replace(helper,'',1).replace(tests,'',1).replace(replacement,chain,1)\nrestored_controls=restored_controls.replace(new_completion,old_completion,1)\nassert restored_controls.encode()==old_controls\ndef control_methods(raw):\n tree=ast.parse(raw)\n node,=[node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='CurrentServiceSourceControls']\n return [item.name for item in node.body if isinstance(item,ast.FunctionDef) and item.name.startswith('test_')]\nold_control_names=control_methods(old_controls)\nnew_control_names=control_methods(text)\nassert len(old_control_names)==18 and len(new_control_names)==19\nassert [name for name in new_control_names if name not in old_control_names]==['test_worker_source_pair_inverse_is_exact_and_closed']\nassert [name for name in new_control_names if name in old_control_names]==old_control_names\nast.parse(text)\n(h/here/'source_controls.py').write_text(text)\nassert new_author.decode().replace(new_decl,old_decl,1).encode()==old_author\ncapture.recheck()\ndetails={'base':base,'old_core':old_core,'candidate_core':new_core,'candidate_is_final':False,\n 'profile_path':profile,'original_profile':old_row,'candidate_profile':new_row,\n 'original_inputs':pin(old_inputs),'candidate_inputs':pin(new_inputs),\n 'original_author':pin(old_author),'candidate_author':pin(new_author),\n 'author_algorithm_unchanged':True,'only_reviewed_input_changed':profile,\n 'source_counts':[508,486,3841],'original_workflow_occurrences':workflows,\n 'historical_and_qualification_fields_unchanged':True,\n 'source_controls_original':pin(old_controls),'source_controls_candidate':pin(text.encode()),\n 'source_control_methods_original':old_control_names,'source_control_methods_candidate':new_control_names,\n 'source_controls_full_inverse_verified':True}\n(e/'worker-source-transition.json').write_text(json.dumps(details,sort_keys=True,indent=2)+'\\n')\nprint(json.dumps(details,sort_keys=True,indent=2))\n"
ARM_TRANSITION = "from pathlib import Path\nimport argparse, ast, hashlib, json, subprocess, types\nparser=argparse.ArgumentParser()\nparser.add_argument('--runtime',required=True,type=Path)\nparser.add_argument('--evidence',required=True,type=Path)\nparser.add_argument('--expected-core',required=True)\nparser.add_argument('--expected-runtime',required=True)\nargs=parser.parse_args()\nr=args.runtime.resolve(strict=True);e=args.evidence.resolve(strict=True)\nbase='07017c8578e863e016431debe4cc2fb9c3916233'\nassert subprocess.check_output(['git','-C',str(r),'rev-parse','HEAD'],text=True).strip()==args.expected_runtime\nassert subprocess.check_output(['git','-C',str(r),'show','-s','--format=%P','HEAD'],text=True).strip()==base\nnew_core=args.expected_core\nassert len(new_core)==40 and all(c in '0123456789abcdef' for c in new_core)\nassert json.loads((r/'config/hia-source-pair.json').read_bytes())['hepta_source_sha']==new_core\nauthor_name='.github/scripts/hia_cloud_source_pair.py'\nexporter_name='tests/hia_arm64_subject_export.py'\nqualifier_name='tests/hia_arm64_github_qualification.py'\ndef original(name):\n return subprocess.check_output(['git','-C',str(r),'show',base+':'+name])\ndef pin(raw):\n return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}\nauthor_raw=original(author_name)\nexporter_raw=original(exporter_name)\nqualifier_raw=original(qualifier_name)\nassert (r/author_name).read_bytes()==author_raw\nassert (r/exporter_name).read_bytes()==exporter_raw\nassert (r/qualifier_name).read_bytes()==qualifier_raw\nassert pin(exporter_raw)=={'bytes':106164,'sha256':'d4c8f78fcdea34c1a2a4c5fa686be9aab30d3af53cb9c96718bcdc6ab32b218a'}\nassert pin(qualifier_raw)=={'bytes':36414,'sha256':'c8acfbfe2cd2f10e83b26dc16a211fa5ba69417fd81468935a2fe55f7a6a04ac'}\nmodule=types.ModuleType('_reviewed_arm_source_projection')\nmodule.__file__=str(r/author_name)\nexec(compile(author_raw,str(r/author_name),'exec',dont_inherit=True),module.__dict__)\nold_bindings={'CORE':module.CORE,'ARM_EXPORTER_PIN':module.ARM_EXPORTER_PIN,'ARM_QUALIFICATION_PIN':module.ARM_QUALIFICATION_PIN}\nmodule.CORE=new_core\nmodule.ARM_EXPORTER_PIN=pin(exporter_raw)\nmodule.ARM_QUALIFICATION_PIN=pin(qualifier_raw)\nprojected_exporter=module.project_arm_sources(exporter_raw)\nprojected_qualifier=module.project_arm_qualification(qualifier_raw,exporter_raw,projected_exporter)\ndef sources(raw):\n tree=ast.parse(raw)\n node,=[n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1\n  and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='HEPTA_SOURCES']\n assert isinstance(node.value,ast.Call) and len(node.value.args)==1 and not node.value.keywords\n return ast.literal_eval(node.value.args[0])\nold_sources=sources(exporter_raw);new_sources=sources(projected_exporter)\nassert len(old_sources)==39 and len(new_sources)==40\nassert new_core not in old_sources and new_sources==old_sources|{new_core}\nanchor=b'HEPTA_SOURCES = frozenset({\\n'\nentry=('    \"'+new_core+'\",\\n').encode()\nassert projected_exporter.replace(anchor+entry,anchor,1)==exporter_raw\nold_digest=pin(exporter_raw)['sha256'];new_digest=pin(projected_exporter)['sha256']\nassert projected_qualifier.count(new_digest.encode())==1\nassert projected_qualifier.replace(new_digest.encode(),old_digest.encode(),1)==qualifier_raw\nfor name,raw in ((exporter_name,projected_exporter),(qualifier_name,projected_qualifier)):\n (r/name).write_bytes(raw)\n assert (r/name).stat().st_mode&0o777==0o644\nassert (r/author_name).read_bytes()==author_raw\nrecord={'schema':'hia.reviewed-arm-source-projection.v1','base':base,'selected_core':new_core,\n 'author':{'path':author_name,**pin(author_raw),'functions':['project_arm_sources','project_arm_qualification'],'function_bodies_unchanged':True},\n 'original_author_bindings':old_bindings,\n 'explicit_reviewed_input_bindings':{'CORE':new_core,'ARM_EXPORTER_PIN':pin(exporter_raw),'ARM_QUALIFICATION_PIN':pin(qualifier_raw)},\n 'files':{exporter_name:{'original':pin(exporter_raw),'candidate':pin(projected_exporter)},\n          qualifier_name:{'original':pin(qualifier_raw),'candidate':pin(projected_qualifier)}},\n 'historical_sources':sorted(old_sources),'only_added_source':new_core,\n 'full_byte_inverses_verified':True,'original_algorithms_and_budgets_unchanged':True,\n 'historical_qualification_transferred':False,'native_qualified':False,'production_activated':False}\n(e/'arm-source-transition.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\\n')\nprint(json.dumps(record,sort_keys=True,indent=2))\n"
ENVIRONMENT_TRANSITION = "from pathlib import Path\nimport argparse,hashlib,importlib.util,json,re,subprocess,sys,tempfile,time,unittest\np=argparse.ArgumentParser()\nfor n in ('runtime','evidence','expected-core','expected-runtime'):p.add_argument('--'+n,required=True)\na=p.parse_args();r=Path(a.runtime).resolve(strict=True);e=Path(a.evidence).resolve(strict=True)\nbase='07017c8578e863e016431debe4cc2fb9c3916233'\ndef original(n):return subprocess.check_output(['git','--no-replace-objects','-C',str(r),'show',base+':'+n])\ndef pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}\nassert sys.flags.optimize==0\nassert subprocess.check_output(['git','-C',str(r),'rev-parse','HEAD'],text=True).strip()==a.expected_runtime\nname='.github/scripts/test_hia_cloud_source_pair_env.py'\nraw=(r/name).read_bytes();assert raw==original(name)\nauthor='.github/scripts/hia_cloud_source_pair.py'\nauthor_raw=(r/author).read_bytes();assert author_raw==original(author)\nexporter=(r/'tests/hia_arm64_subject_export.py').read_bytes()\nqualifier=(r/'tests/hia_arm64_github_qualification.py').read_bytes()\nassert pin(exporter)=={'bytes':106164,'sha256':'d4c8f78fcdea34c1a2a4c5fa686be9aab30d3af53cb9c96718bcdc6ab32b218a'}\nassert pin(qualifier)=={'bytes':36414,'sha256':'c8acfbfe2cd2f10e83b26dc16a211fa5ba69417fd81468935a2fe55f7a6a04ac'}\nassert len(a.expected_core)==40 and all(c in '0123456789abcdef' for c in a.expected_core)\nwith tempfile.TemporaryDirectory(prefix='hia-pair-original-env-controls-') as cache:\n sys.pycache_prefix=cache\n spec=importlib.util.spec_from_file_location('_original_pair_environment_controls',r/name)\n tests=importlib.util.module_from_spec(spec)\n exec(compile(raw,str(r/name),'exec',dont_inherit=True),tests.__dict__)\n prior={n:getattr(tests.driver,n) for n in ('CORE','ARM_EXPORTER_PIN','ARM_QUALIFICATION_PIN')}\n assert prior['CORE']=='1419c7764ec2dbcb469ed55aa0055104289b3b2a'\n failed=False\n try:\n  tests.driver.run_command([sys.executable,'-I','-B',str(r/name)],r,e,\n                           'environment-original-baseline',time.monotonic()+45,45)\n except RuntimeError as error:\n  assert str(error)=='official command failed: environment-original-baseline'\n  failed=True\n assert failed,'the original fixed07017 baseline unexpectedly passed'\n baseline_dir=e/'commands/environment-original-baseline'\n baseline=json.loads((baseline_dir/'COMMAND.json').read_bytes())\n text=(baseline_dir/'stderr').read_text()\n assert baseline['returncode']==1 and baseline['timed_out'] is False\n assert re.findall(r'(?m)^Ran ([0-9]+) tests? in ',text)==['7']\n assert re.search(r'(?m)^FAILED \\(errors=2\\)$',text)\n assert len(re.findall(r'(?m)^test_.* \\.\\.\\. ok$',text))==5\n assert text.count('RuntimeError: ARM exporter full preimage differs')==2\n assert re.findall(r'(?m)^ERROR: ([a-z_]+) \\(',text)==[\n  'test_arm_source_projection_preserves_complete_original_code',\n  'test_arm_source_projection_refuses_mutated_preimages']\n prefix=b'HEPTA_SOURCES = frozenset({\\n'\n entry=('    \"'+prior['CORE']+'\",\\n').encode()\n assert len(entry)==48 and exporter.count(prefix+entry)==1\n historical_exporter=exporter.replace(prefix+entry,prefix,1)\n assert pin(historical_exporter)==prior['ARM_EXPORTER_PIN']\n assert prior['ARM_EXPORTER_PIN']=={'bytes':106116,'sha256':'f2242c52f14e3640196613a332a51da5cd9d2d2d2b42fc43d8048f397bc86da5'}\n assert historical_exporter.replace(prefix,prefix+entry,1)==exporter\n assert tests.driver.project_arm_sources(historical_exporter)==exporter\n before_digest=pin(historical_exporter)['sha256'];current_digest=pin(exporter)['sha256']\n assert qualifier.count(current_digest.encode())==1\n historical_qualifier=qualifier.replace(current_digest.encode(),before_digest.encode(),1)\n assert pin(historical_qualifier)==prior['ARM_QUALIFICATION_PIN']\n assert historical_qualifier.replace(before_digest.encode(),current_digest.encode(),1)==qualifier\n assert tests.driver.project_arm_qualification(historical_qualifier,historical_exporter,exporter)==qualifier\n bindings={'CORE':a.expected_core,'ARM_EXPORTER_PIN':pin(exporter),'ARM_QUALIFICATION_PIN':pin(qualifier)}\n for n,v in bindings.items():setattr(tests.driver,n,v)\n suite=unittest.defaultTestLoader.loadTestsFromModule(tests)\n assert suite.countTestCases()==7\n result=unittest.TextTestRunner(verbosity=2).run(suite)\n assert result.testsRun==7 and result.wasSuccessful()\n assert not(result.errors or result.failures or result.skipped or result.expectedFailures or result.unexpectedSuccesses)\nassert (r/name).read_bytes()==raw and (r/author).read_bytes()==author_raw\nrecord={'schema':'hia.original-environment-controls-current-input-projection.v1',\n 'test_source':pin(raw),'original_test_methods':7,'original_method_bodies_and_assertions_unchanged':True,\n 'baseline':{'fixture':'actual fixed07017 exporter with original frozen projector bindings',\n  'observed':{'tests_run':7,'passed':5,'errors':2,'failures':0},\n  'command_record':pin((baseline_dir/'COMMAND.json').read_bytes()),\n  'stdout':pin((baseline_dir/'stdout').read_bytes()),'stderr':pin((baseline_dir/'stderr').read_bytes())},\n 'complete_historical_inverse':{'only_exporter_insertion_bytes':48,\n  'historical_exporter':pin(historical_exporter),'current_exporter':pin(exporter),\n  'historical_qualifier':pin(historical_qualifier),'current_qualifier':pin(qualifier),\n  'original_forward_functions_reproduce_complete_current_bytes':True},\n 'prior_bindings':prior,'projected_original_controls':{'explicit_current_input_bindings':bindings,\n  'all_seven_original_methods_passed':True,'original_historical_fixture_claimed':False},\n 'historical_qualification_transferred':False,'native_or_mcp_qualified':False}\n(e/'environment-controls-baseline-and-projection.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\\n')\n"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def module(name, path):
    value=types.ModuleType(name);value.__file__=str(path);sys.modules[name]=value
    exec(compile(path.read_bytes(),str(path),"exec",dont_inherit=True),value.__dict__)
    return value
def official(root):
    path=root/AUTHOR;value=module("_pair_original_source_owner",path)
    require(path.read_bytes()==value.git(root,"show",BASE+":"+AUTHOR),
            "original source owner/projection author changed")
    return value
def git_text(owner, root, *args):
    return owner.git(root,*args).decode("utf-8").strip()
def tracked_domain(owner, root, commit):
    rows={}
    for item in owner.git(root,"ls-tree","-r","-z","--full-tree",commit).split(b"\0"):
        if not item:continue
        meta,name=item.split(b"\t",1);mode,kind,oid=meta.decode("ascii").split()
        require(mode in ("100644","100755") and kind=="blob","ordinary tracked source required")
        path=name.decode("utf-8")
        require(path not in rows,"duplicate tracked source")
        rows[path]={"mode":mode,"git_blob":oid}
    require(rows,"empty tracked source")
    return rows
def normal_git(owner, root, expected):
    require(git_text(owner,root,"rev-parse","HEAD")==expected,"checkout commit differs")
    config=owner.git(root,"config","--local","--null","--list").lower()
    require(b"promisor" not in config and b"partialclone" not in config,
            "normal Git required; promisor configuration refused")
    gitdir=Path(git_text(owner,root,"rev-parse","--absolute-git-dir"))
    require(not (gitdir/"objects/info/alternates").exists(),"object alternates refused")
    require(not owner.git(root,"for-each-ref","refs/replace"),"replacement refs refused")
    require(not (gitdir/"info/grafts").exists(),"Git grafts refused")
def command(owner, root, output, label, args, deadline, maximum=45, cwd=None):
    return owner.run_command([sys.executable,"-I","-B",*map(str,args)],
                             cwd or root,output,label,deadline,maximum)
def controls(owner, root, output, label, args, count, deadline, nested=None):
    command(owner,root,output,label,args,deadline,180)
    text=(output/"commands"/label/"stderr").read_text()
    counts=[int(x) for x in re.findall(r"(?m)^Ran ([0-9]+) tests? in ",text)]
    expected=[count] if nested is None else [nested,count]
    require(counts==expected and len(re.findall(r"(?m)^OK\s*$",text))==len(expected),
            "complete original test denominators differ: "+label)
    require(not re.search(r"(?m)^FAILED\b|^OK \(|\.\.\. (skipped|expected failure|unexpected success)\b",text),
            "skip, expected failure or partial result refused: "+label)
    return {"name":label,"test_counts":counts,"returncode":0,"maximum_seconds":180}

def source_pair_metadata(owner, root, core, output, deadline):
    sync=module("_pair_catalog_author",root/"scripts/sync_hia_catalog.py")
    require((root/"scripts/sync_hia_catalog.py").read_bytes()==owner.git(root,"show",BASE+":scripts/sync_hia_catalog.py"),
            "catalog author changed")
    sync.check_source_revision(core,CORE)
    require(git_text(owner,core,"rev-parse","HEAD^{tree}")==CORE_TREE,"Core tree differs")
    originals={name:owner.git(root,"show",BASE+":"+name) for name in (PAIR,RELEASE,FORMAL)}
    require(all((root/name).read_bytes()==raw for name,raw in originals.items()),"metadata preimage differs")
    raw=owner.run_command([sys.executable,"-B","-E","-s","-m","hepta.hia_agent_worker","--installation-manifest"],
                         core,output,"actual-default-worker",deadline,45)
    require(len(raw)<=65536,"original Worker observation bound exceeded")
    worker=json.loads(raw,object_pairs_hook=sync._unique_object,parse_constant=sync._invalid_constant)
    require(type(worker) is dict and set(worker)=={"worker_sha256","backend_sha256","catalog_sha256"}
            and all(type(x) is str and re.fullmatch("[0-9a-f]{64}",x) for x in worker.values()),
            "ordinary Worker manifest shape differs")
    require(pin((core/"examples/hia_bootstrap/selfhost.hepta").read_bytes())==COMPILER_SOURCE,
            "fixed Worker compiler source changed; new image relation needs review")
    catalog=(core/sync.SOURCE_CATALOG).read_bytes()
    registry=(core/"docs/HIA_LANGUAGE_REGISTRY.json").read_bytes()
    support=(core/"docs/HIA_SELFHOST_CORE_SUPPORT.json").read_bytes()
    require(pin(catalog)==CATALOG and worker["catalog_sha256"]==CATALOG["sha256"],
            "catalog authority changed beyond this migration")
    old_registry=json.loads(owner.git(root,"show",BASE+":src/mcp/hia_core_language_registry.json"))
    require(json.loads(registry)["module_build_profiles"]==old_registry["module_build_profiles"],
            "module build declarations changed beyond source selection")
    old_pair,old_release,old_formal=[json.loads(originals[name]) for name in (PAIR,RELEASE,FORMAL)]
    require(old_pair["hepta_source_sha"]==old_release["core"]["commit"]==old_formal["core_commit"]==OLD_CORE,
            "original pair pins disagree")
    require(old_pair["production_activated"] is False and old_formal["receipt_authorizes_execution"] is False
            and old_formal["full_language_formally_proved"] is False,"original false scope differs")
    pair,release,formal=map(copy.deepcopy,(old_pair,old_release,old_formal))
    pair.update(hepta_source_sha=CORE,catalog_bytes=len(catalog),catalog_sha256=pin(catalog)["sha256"],
                language_registry_sha256=pin(registry)["sha256"],selfhost_support_sha256=pin(support)["sha256"],
                default_worker_installation=worker)
    release["core"].update(commit=CORE,tree=CORE_TREE)
    formal["core_commit"]=CORE
    formal["workflow"].update(pin((core/formal["workflow"]["path"]).read_bytes()))

    inverse=copy.deepcopy(pair)
    for name in ("hepta_source_sha","catalog_bytes","catalog_sha256","language_registry_sha256",
                 "selfhost_support_sha256","default_worker_installation"):
        inverse[name]=old_pair[name]
    require(encoded(inverse)==originals[PAIR],"pair inverse changed another field")
    inverse=copy.deepcopy(release)
    inverse["core"]["commit"],inverse["core"]["tree"]=old_release["core"]["commit"],old_release["core"]["tree"]
    require(encoded(inverse)==originals[RELEASE],"release budgets/authority changed")
    inverse=copy.deepcopy(formal)
    inverse["core_commit"],inverse["workflow"]=old_formal["core_commit"],old_formal["workflow"]
    require(encoded(inverse)==originals[FORMAL],"formal profiles/budgets/authority changed")
    mutations={PAIR:encoded(pair),RELEASE:encoded(release),FORMAL:encoded(formal)}
    for name,payload in mutations.items():
        sync._replace_if_different(root/name,payload)
    owner.create(output/"metadata-transition.json",encoded({
        "base":BASE,"core_commit":CORE,"core_tree":CORE_TREE,"full_byte_inverses_verified":True,
        "files":{name:{"before":pin(originals[name]),"after":pin(raw)} for name,raw in mutations.items()},
        **FALSE_SCOPE}))
    return sync

def generate_ancestry(owner, root, ancestry, output, deadline):
    normal_git(owner,ancestry,BASE)
    require(git_text(owner,ancestry,"show","-s","--format=%P","HEAD")==BASE_PARENT,
            "ancestry author must capture the actual07017 parent chain")
    author="scripts/generate_hia_product_ancestry.py"
    driver="tests/hia_scalar_call_mcp_integration.py"
    for name in (author,driver,ANCESTRY):
        require((ancestry/name).read_bytes()==owner.git(root,"show",BASE+":"+name),
                "ancestry checkout preimage differs: "+name)
    before=(ancestry/ANCESTRY).read_bytes()
    for mode in ("--write","--check"):
        command(owner,root,output,"ancestry-"+mode[2:],
                [ancestry/author,"--runtime-source",ancestry,mode],deadline,20,cwd=ancestry)
    after=(ancestry/ANCESTRY).read_bytes()
    require(pin(after)==ANCESTRY_OUTPUT,"original ancestry author did not reproduce the recorded161-row capsule")
    old,new=json.loads(before),json.loads(after)
    require(old["anchor_commit"]=="55c2c2fc653f72af45b253344da1680a4ac28a7a"
            and len(old["commits"])==159 and new["anchor_commit"]==BASE and len(new["commits"])==161,
            "bounded ancestry chain lengths differ")
    require(new["commits"][2:]==old["commits"] and
            [x["oid"] for x in new["commits"][:2]]==[BASE,BASE_PARENT],
            "historical159-row suffix or real two-parent prefix changed")
    require(git_text(owner,ancestry,"diff","--name-only")==ANCESTRY,
            "ancestry author changed other files")
    require(not owner.git(ancestry,"ls-files","--others","--exclude-standard","-z"),
            "untracked ancestry source appeared")
    require((root/ANCESTRY).read_bytes()==before,"candidate ancestry preimage differs")
    (root/ANCESTRY).write_bytes(after)
    owner.create(output/"ancestry-transition-fresh.json",encoded({
        "status":"ORIGINAL_AUTHOR_REPRODUCED","anchor_commit":BASE,"future_runtime_parent":BASE,
        "original_rows":159,"current_rows":161,"historical_suffix_unchanged":True,
        "before":pin(before),"after":pin(after),"author":pin((ancestry/author).read_bytes()),
        "git_objects_written":False,"network_fetches_inside_author":False,**FALSE_SCOPE}))

def child_generate(root, core, ancestry, historical, output, expected_runtime, deadline):
    owner=official(root)
    command(owner,root,output,"environment-transition",
            [output/"adapters/environment-transition.py","--runtime",root,"--evidence",output,
             "--expected-core",CORE,"--expected-runtime",expected_runtime],deadline,45)
    sync=source_pair_metadata(owner,root,core,output,deadline)
    for name in ("worker","arm"):
        script=output/"adapters"/(name+"-transition.py")
        command(owner,root,output,name+"-transition",
                [script,"--runtime",root,"--evidence",output,"--expected-core",CORE,
                 "--expected-runtime",expected_runtime],deadline,45)
    for action in ("--write","--check"):
        command(owner,root,output,"current-source-"+action[2:],
                [REGISTRY_AUTHOR,"--source","hia",action],deadline,45)
    for label,mode in (("default",None),("macos",sync.MACOS_SCALAR_MODE),("linux-owned",sync.LINUX_OWNED_MODE)):
        for action in ("--write","--check"):
            args=["scripts/sync_hia_catalog.py",action,"--hepta-root",core,"--expected-hepta-sha",CORE]
            if mode is not None:args+=["--execution-mode",mode]
            command(owner,root,output,"catalog-"+label+"-"+action[2:],args,deadline,45)
    for action in ("--write","--check"):
        command(owner,root,output,"module-source-"+action[2:],
                ["scripts/sync_hia_module_sources.py",action,"--hepta-root",core,"--expected-hepta-sha",CORE],
                deadline,45)
    frozen_catalogs=[getattr(sync,key) for key in
        ("RUNTIME_CATALOG","DEPLOY_CONTRACT","MACOS_RUNTIME_CATALOG","MACOS_DEPLOY_CONTRACT",
         "LINUX_OWNED_RUNTIME_CATALOG","LINUX_OWNED_DEPLOY_CONTRACT")]
    for name in [*frozen_catalogs,*sync.CURRENT_WORKER_EXAMPLES]:
        require((root/name).read_bytes()==owner.git(root,"show",BASE+":"+str(name)),
                "catalog/example authority changed beyond the reviewed migration: "+str(name))
    command(owner,root,output,"actual-complete-source-pair",
            ["scripts/check_hia_source_pair.py","--hepta-root",core,"--observe-default-worker"],deadline,45)
    generate_ancestry(owner,root,ancestry,output,deadline)
    for script,label in (("tools/generate_hia_language_registry.py","core-language-registry"),
                         ("tools/generate_hia_selfhost_contract.py","core-selfhost-support")):
        command(owner,root,output,label,[script,"--check"],deadline,45,cwd=core)
    qualifier=module("_pair_arm_consumer_pins",root/"tests/hia_arm64_github_qualification.py")
    observed={}
    for domain,base in (("runtime",root),("hepta",core)):
        observed[domain]={}
        for name,expected in qualifier.PINS[domain].items():
            raw=(base/name).read_bytes()
            require(pin(raw)["sha256"]==expected,"unchanged ARM consumer dependency differs: "+name)
            observed[domain][name]=pin(raw)
    owner.create(output/"arm-consumer-source-closure.json",encoded({"observed":observed,**FALSE_SCOPE}))
    formal=module("_pair_actual_formal_loader",root/"scripts/hia_release_formal.py")
    plan=formal.load_plan(root,core)
    owner.create(output/"actual-formal-selection.json",encoded({
        "workflow":pin(plan["workflow_raw"]),"contract":pin(plan["contract_raw"]),
        "profiles":{name:{"run_steps":len(p["steps"]),"timeout_minutes":p["timeout_minutes"]}
                    for name,p in plan["profiles"].items()},"proof_steps_executed":False,**FALSE_SCOPE}))
    owner.create(output/"GENERATION.json",encoded({"status":"SOURCE_GENERATION_COMPLETED",
        "base":BASE,"core_commit":CORE,"core_tree":CORE_TREE,**FALSE_SCOPE}))

def child_controls(root, core, ancestry, historical, output, expected_runtime, deadline):
    owner=official(root);rows=[]
    for label,args,count in CONTROL_COMMANDS[:8]:
        rows.append(controls(owner,root,output,label,args,count,deadline))
    command(owner,root,output,"compact-dispatch-registry",
            ["hia/scripts/hia_native_compact_dispatch_registry.py","--source","hia"],deadline,45)
    for label,args,count in CONTROL_COMMANDS[8:]:
        rows.append(controls(owner,root,output,label,args,count,deadline))
    owner.create(output/"CONTROLS.json",encoded({
        "status":"ALL_SELECTED_SOURCE_CONTROLS_COMPLETED","commands":rows,**FALSE_SCOPE}))

def child_source_controls(root, core, ancestry, historical, output, expected_runtime, deadline):
    owner=official(root)
    prior_raw=(output/"CONTROLS.json").read_bytes()
    prior=json.loads(prior_raw)
    expected=[{"name":label,"test_counts":[count],"returncode":0,"maximum_seconds":180}
              for label,args,count in CONTROL_COMMANDS]
    require(prior_raw==encoded({"status":"ALL_SELECTED_SOURCE_CONTROLS_COMPLETED",
                                "commands":expected,**FALSE_SCOPE}),
            "complete original owner2 control record differs")
    normal_git(owner,historical,HISTORY)
    require(git_text(owner,historical,"rev-parse","HEAD^{tree}")==HISTORY_TREE,
            "actual original historical Git tree differs")
    fixture=output.parent/"historical-source-fixture-3d277954"
    require(not fixture.exists(),"fresh task-private historical fixture required")
    command(owner,root,output,"original-historical-source-preparation",
            [REGISTRY_AUTHOR,"--source",root/"hia","--prepare-historical-fixture",fixture,
             "--historical-git-root",historical],deadline,90)
    reviewed=controls(owner,root,output,"reviewed-source-refusal-controls",
                      ["hia/authoring/current_registry_source_v2/source_controls.py",
                       "--historical-fixture",fixture/"MANIFEST.json"],19,deadline,nested=16)
    rows=[prior["commands"][8],reviewed,prior["commands"][9],prior["commands"][10]]
    owner.create(output/"SOURCE_CONTROLS.json",encoded({
        "schema":"hia.runtime.source-controls-with-owned-references.v1",
        "status":"COMPLETE_REVIEWED_SOURCE_AND_PREDECESSOR_CONTROLS_COMPLETED",
        "original_outer_controls":18,"current_outer_controls":19,"original_predecessor_controls":16,
        "commands":rows,"command_owner_indices":[2,3,2,2],
        "owner2_completion_record":{"path":"CONTROLS.json",**pin(prior_raw),
                                    "owner_index":2,"command_indices":[8,9,10]},
        "private_fixture_uploaded":False,**FALSE_SCOPE}))

SAME_BYTES_AUTHOR_OUTPUT = "hia/native/README.md"
SAME_BYTES_AUTHOR_PIN = {
    "actual_git_blob":"54b4f3b5d7643f05071e373e50d8bb3f36992bab",
    "bytes":20336,"git_blob":"54b4f3b5d7643f05071e373e50d8bb3f36992bab",
    "mode":"100644","sha256":"b72d12cc19dcc42914dbc0594033844ca4a5a378021b02722c28acdc49c54aaa",
}

def admit_generation_boundary(before, current):
    require(set(current)==set(before),"source member domain changed")
    changed={name for name in before if current[name]!=before[name]}
    require(changed<=set(ALLOWED)|{SAME_BYTES_AUTHOR_OUTPUT},
            "generation changed unreviewed source paths")
    previous,observed=before[SAME_BYTES_AUTHOR_OUTPUT],current[SAME_BYTES_AUTHOR_OUTPUT]
    for row in (previous,observed):
        require({k:v for k,v in row.items() if k!="native9"}==SAME_BYTES_AUTHOR_PIN,
                "same-byte author output differs from exact07017 source")
        stamp=row.get("native9")
        require(type(stamp) is list and len(stamp)==9 and
                all(type(x) is int and x>=0 for x in stamp),"complete native9 identity required")
    require(previous["native9"][:7]==observed["native9"][:7],
            "same-byte author output changed more than its two write timestamps")
    return {
        "path":SAME_BYTES_AUTHOR_OUTPUT,
        "author":"hia/authoring/current_registry_source_v2/integrate_source.py",
        "operation":"original publish(write_bytes/chmod) during generation only",
        "before":previous,"after":observed,
        "only_permitted_changed_fields":["native9.st_mtime_ns","native9.st_ctime_ns"],
        "after_generation_requires_complete_frozen_identity":True,
        "product_patch_member":False,
    }

def outer(args):
    started=time.monotonic();deadline=started+570
    root,core,ancestry,historical,parent=[Path(x).resolve(strict=True) for x in
        (args.runtime,args.core,args.ancestry,args.historical,args.output_parent)]
    require(len({root,core,ancestry,historical,parent})==5,"independent checkout/evidence roots required")
    require(all(not p.is_relative_to(root) for p in (core,ancestry,historical,parent)),
            "dependency and evidence directories must remain outside candidate source")
    output=parent/"runtime-pair-recovery-3d277954"
    require(not output.exists(),"fresh recovery evidence required")
    output.mkdir(mode=0o700)
    for name in ("steps","logs","adapters"):(output/name).mkdir(mode=0o700)
    report={"schema":"hia.runtime.source-pair-recovery.v1","status":"FAIL",
            "input_runtime":args.expected_runtime,"future_runtime_parent":BASE,
            "core_commit":CORE,"core_tree":CORE_TREE,"owner_seconds":180,"cleanup_seconds":3,
            "whole_seconds":570,"owners":[],"closure":[],"error":None,**FALSE_SCOPE}
    owner=official(root);before=core_before=frozen=None
    original_head=original_core_head=None;boundary=None;files=[]
    try:
        require(sys.version_info[:3]==(3,14,10) and sys.flags.optimize==0 and
                sys.platform=="linux" and os.uname().machine=="x86_64","fixed Python3.14.10 Linuxx86_64 required")
        require(os.environ.get("GITHUB_REPOSITORY")=="TrillionniumFoundation/hepta-runtime" and
                os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH,"diagnostic repository/branch differs")
        require(all(re.fullmatch("[0-9a-f]{40}",s or "") for s in
                    (args.expected_runtime,CORE,CORE_TREE,INPUT_TREE)),"all immutable source bindings required")
        require(os.environ.get("GITHUB_SHA")==args.expected_runtime,"event source differs")
        normal_git(owner,root,args.expected_runtime);normal_git(owner,core,CORE)
        normal_git(owner,ancestry,BASE);normal_git(owner,historical,HISTORY)
        require(git_text(owner,root,"show","-s","--format=%P","HEAD")==BASE,
                "diagnostic commit must have exact07017 as its only parent")
        require(git_text(owner,root,"rev-parse",BASE+"^{tree}")==BASE_TREE,"Runtime base tree differs")
        require(git_text(owner,core,"rev-parse","HEAD^{tree}")==CORE_TREE,"Core tree differs")
        original_head=args.expected_runtime;original_core_head=CORE
        changed=set(git_text(owner,root,"diff","--name-only",BASE,"HEAD").splitlines())
        require(changed==set(DIAGNOSTIC)|set(FORMAL_INPUTS),"diagnostic input changed unreviewed paths")
        for name,expected in FORMAL_INPUTS.items():
            require(pin((root/name).read_bytes())==expected,"reviewed formal input differs: "+name)
        report["runtime_source_before"]=owner.original_source_check(root,root/"scripts")
        report["core_source_before"]=owner.original_source_check(core,root/"scripts")
        report["ancestry_source_before"]=owner.original_source_check(ancestry,ancestry/"scripts")
        source=Path(__file__).resolve(strict=True)
        require(source==root/DIAGNOSTIC[1],"run the original tracked diagnostic controller")
        controller=parent/"runtime-pair-controller-3d277954.py"
        owner.create(controller,source.read_bytes())
        owner.create(output/"adapters/environment-transition.py",ENVIRONMENT_TRANSITION.encode())
        owner.create(output/"adapters/worker-transition.py",WORKER_TRANSITION.encode())
        owner.create(output/"adapters/arm-transition.py",ARM_TRANSITION.encode())
        owner.git(root,"rm","--",*DIAGNOSTIC)
        require(git_text(owner,root,"write-tree")==INPUT_TREE,"reviewed two-file product input tree differs")
        base_domain=tracked_domain(owner,root,BASE)
        require(set(owner.tracked(root))==set(base_domain),"product source domain differs from07017")
        sys.path.insert(0,str(root/"scripts"))
        import source_byte_boundary as boundary
        before=owner.snapshot(root,boundary,deadline);core_before=owner.snapshot(core,boundary,deadline)
        owner.create(output/"RUNTIME_BEFORE.json",encoded(before))
        owner.create(output/"CORE_BEFORE.json",encoded(core_before))
        formal=module("_pair_original_process_owner_caller",root/"scripts/hia_release_formal.py")

        for index,action in enumerate(("generate","controls","source-controls"),1):
            limit=min(time.monotonic()+180,deadline)
            argv=[sys.executable,"-I","-B",str(controller),"--child",action,
                  "--runtime",str(root),"--core",str(core),"--ancestry",str(ancestry),
                  "--historical",str(historical),"--output-parent",str(output),
                  "--expected-runtime",args.expected_runtime,"--deadline-ns",str(int(limit*1e9))]
            step={"index":index,"name":"Source recovery "+action,
                  "run":"set -euo pipefail\n"+shlex.join(argv)+"\n","env":{}}
            row=formal.execute_step(step,root,output,os.environ.copy(),CORE,output,
                                    os.environ.get("GITHUB_RUN_ATTEMPT","1"),limit)
            report["owners"].append(row)
            require(row["returncode"]==0 and row["error"] is None and not row["interrupted"] and
                    row["leader_reaped"] and row["observed_echild"] and row["group_remaining"] is False,
                    "original bounded owner failed: "+action)
            current=owner.snapshot(root,boundary,deadline)
            require(set(current)==set(before),"source member domain changed")
            if action=="generate":
                report["same_bytes_author_output"]=admit_generation_boundary(before,current)
                frozen=current
                owner.create(output/"RUNTIME_GENERATED.json",encoded(frozen))
            else:
                require(current==frozen,"read-only controls changed candidate bytes or physical identity")
        report["status"]="SOURCE_GENERATION_AND_ALL_CONTROLS_COMPLETED"
    except BaseException as error:
        report["error"]=type(error).__name__+": "+str(error)
        owner.create(output/"ERROR.txt",traceback.format_exc().encode())
    finally:
        if before is not None:
            try:
                after=owner.snapshot(root,boundary,deadline)
                owner.create(output/"RUNTIME_AFTER.json",encoded(after))
                require(set(after)==set(before),"final Runtime source domain differs")
                immutable=frozen if frozen is not None else before
                require(all(after[n]==immutable[n] for n in before if n not in ALLOWED),
                        "immutable Runtime bytes or physical identity changed")
                if frozen is not None:require(after==frozen,"generated Runtime tail closure differs")
                require(not owner.git(root,"ls-files","--others","--exclude-standard","-z"),
                        "untracked Runtime source appeared")
                require(git_text(owner,root,"rev-parse","HEAD")==original_head,"Runtime HEAD changed")
            except BaseException as error:report["closure"].append("runtime: "+str(error))
        if core_before is not None:
            try:
                report["core_source_after"]=owner.original_source_check(core,root/"scripts")
                core_after=owner.snapshot(core,boundary,deadline)
                owner.create(output/"CORE_AFTER.json",encoded(core_after))
                require(core_after==core_before,"complete immutable Core source closure differs")
                require(git_text(owner,core,"rev-parse","HEAD")==original_core_head,"Core HEAD changed")
            except BaseException as error:report["closure"].append("core: "+str(error))
        if report["closure"] or time.monotonic()>deadline:report["status"]="FAIL"

    if report["status"]=="SOURCE_GENERATION_AND_ALL_CONTROLS_COMPLETED":
        try:
            owner.remaining(deadline,30)
            require(len(set(ALLOWED))==len(ALLOWED)==23,"closed23-path migration required")
            owner.git(root,"add","--",*ALLOWED)
            require(not owner.git(root,"ls-files","--others","--exclude-standard","-z"),
                    "untracked source before publication")
            index=owner.snapshot(root,boundary,deadline)
            require(set(index)==set(base_domain),"final complete source domain differs")
            for name,row in index.items():
                require(row["mode"]==base_domain[name]["mode"],"source mode changed: "+name)
                require(row["git_blob"]==row["actual_git_blob"],"index bytes differ: "+name)
                require(all(row[k]==frozen[name][k] for k in
                            ("bytes","sha256","actual_git_blob","native9")),
                        "frozen source changed during publication: "+name)
            changed=set(git_text(owner,root,"diff","--cached","--name-only",BASE).splitlines())
            require(changed==set(ALLOWED),"actual product diff is not the reviewed23-path set")
            require(not set(DIAGNOSTIC)&set(index),"diagnostic files entered product tree")
            tree=git_text(owner,root,"write-tree")
            for name in sorted(changed):
                raw,mode=boundary.read_indexed_file(root,name.encode())
                original=owner.git(root,"show",BASE+":"+name)
                files.append({"path":name,"mode":base_domain[name]["mode"],
                    "before":{**pin(original),"git_blob":base_domain[name]["git_blob"]},
                    "after":{**pin(raw),"git_blob":owner.blob(raw)}})
            patch=owner.git(root,"diff","--cached","--binary","--full-index",BASE)
            owner.create(output/"PUBLICATION.patch",patch)
            manifest={"schema":"hia.runtime.exact-pair-publication-input.v1",
                "diagnostic_input_commit":args.expected_runtime,"runtime_parent":BASE,
                "runtime_parent_tree":BASE_TREE,"reviewed_input_tree":INPUT_TREE,
                "candidate_product_tree":tree,"core_commit":CORE,"core_tree":CORE_TREE,
                "source_file_count":len(index),"changed_file_count":len(files),"files":files,
                "patch":pin(patch),
                "same_bytes_author_output":report["same_bytes_author_output"],
                "environment_baseline_and_projected_controls":json.loads((output/"environment-controls-baseline-and-projection.json").read_bytes()),
                "source_controls":json.loads((output/"SOURCE_CONTROLS.json").read_bytes()),
                "selected_controls":json.loads((output/"CONTROLS.json").read_bytes()),
                "fresh_ancestry_transition":json.loads((output/"ancestry-transition-fresh.json").read_bytes()),
                "owners":[{"index":r["index"],"returncode":r["returncode"],
                    "leader_reaped":r["leader_reaped"],"observed_echild":r["observed_echild"],
                    "group_remaining":r["group_remaining"],"interrupted":r["interrupted"]}
                    for r in report["owners"]],**FALSE_SCOPE}
            owner.create(output/"PUBLICATION.json",encoded(manifest))
            archive=output/"PUBLICATION_PAYLOAD.zip"
            with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as writer:
                writer.writestr("PUBLICATION.json",encoded(manifest))
                writer.writestr("PUBLICATION.patch",patch)
                for row in files:
                    raw,mode=boundary.read_indexed_file(root,row["path"].encode())
                    require(pin(raw)=={k:row["after"][k] for k in ("bytes","sha256")} and
                            owner.blob(raw)==row["after"]["git_blob"],"publication payload changed")
                    writer.writestr("payload/"+row["path"],raw)
            with zipfile.ZipFile(archive) as reader:
                require(reader.testzip() is None,"publication archive integrity differs")
            report["publication"]={"tree":tree,"changed_file_count":len(files),
                                   "patch":pin(patch),"archive":pin(archive.read_bytes())}
            owner.remaining(deadline,30)
            for name in ("PUBLICATION.patch","PUBLICATION.json"):
                emit_file(output/name,name,deadline)
            report["status"]="PASS_SOURCE_ONLY_PAIR_CANDIDATE"
        except BaseException as error:
            report["status"]="FAIL";report["closure"].append("publication: "+str(error))
            owner.create(output/"PUBLICATION_ERROR.txt",traceback.format_exc().encode())
    report["elapsed_seconds"]=time.monotonic()-started
    if report["elapsed_seconds"]>570:
        report["status"]="FAIL";report["closure"].append("original whole570 deadline exhausted")
    owner.create(output/"REPORT.json",encoded(report))
    print("HIA_RUNTIME_PAIR_TERMINAL "+json.dumps({
        "status":report["status"],"runtime_parent":BASE,"input_runtime":args.expected_runtime,
        "core_commit":CORE,"core_tree":CORE_TREE,"report":pin(encoded(report)),
        "publication":report.get("publication"),"elapsed_seconds":report["elapsed_seconds"],
        "complete_original_logs_in_artifact":True,**FALSE_SCOPE},sort_keys=True),flush=True)
    return 0 if report["status"]=="PASS_SOURCE_ONLY_PAIR_CANDIDATE" else 1

def emit_file(path, name, deadline):
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and
            before.st_nlink==1 and before.st_uid==os.geteuid() and not before.st_mode&0o022 and
            before.st_size<=1<<20,"bounded complete console payload required")
    identity=lambda s:tuple(getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_nlink",
                            "st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns"))
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        require(identity(os.fstat(descriptor))==identity(before),"payload descriptor changed")
        chunks=[];size=0
        while True:
            part=os.read(descriptor,65536)
            if not part:break
            chunks.append(part);size+=len(part)
            require(size<=before.st_size,"payload grew during transport read")
        raw=b"".join(chunks)
        require(len(raw)==before.st_size and identity(os.fstat(descriptor))==
                identity(path.lstat())==identity(before),"payload changed before console transport")
    finally:
        os.close(descriptor)
    data=base64.b64encode(raw).decode("ascii")
    chunks=[data[i:i+4096] for i in range(0,len(data),4096)]
    record={"path":name,**pin(raw),"chunks":len(chunks)}
    print("HIA_RUNTIME_PAIR_META "+json.dumps(record,sort_keys=True),flush=True)
    for i,part in enumerate(chunks,1):
        require(time.monotonic()<deadline,"whole570 exhausted during original payload transport")
        print("HIA_RUNTIME_PAIR_CHUNK "+name+" "+str(i)+"/"+str(len(chunks))+" "+part,flush=True)
    print("HIA_RUNTIME_PAIR_END "+json.dumps(record,sort_keys=True),flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","core","ancestry","historical","output-parent","expected-runtime"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--child",choices=("generate","controls","source-controls"))
    parser.add_argument("--deadline-ns",type=int)
    args=parser.parse_args()
    if args.child:
        require(args.deadline_ns is not None,"original owner deadline required")
        deadline=args.deadline_ns/1e9
        require(0<deadline-time.monotonic()<=180,"original180-second owner bound required")
        root,core,ancestry,historical,output=[Path(x).resolve(strict=True) for x in
            (args.runtime,args.core,args.ancestry,args.historical,args.output_parent)]
        {"generate":child_generate,"controls":child_controls,"source-controls":child_source_controls
        }[args.child](root,core,ancestry,historical,output,args.expected_runtime,deadline)
        return 0
    return outer(args)
if __name__=="__main__":
    raise SystemExit(main())
