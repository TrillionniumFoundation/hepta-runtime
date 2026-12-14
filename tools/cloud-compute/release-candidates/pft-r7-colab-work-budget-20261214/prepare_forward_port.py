"""Prepare a reviewable forward port onto exact observed source; never install."""
from pathlib import Path
import ast
import difflib
import hashlib
import json

ROOT = Path(__file__).resolve().parent
LIVE = ROOT / "live_sources"
OUT = ROOT / "forward_port_candidate"
PIN = {
    "hepta_compute_base.py": "c718f2d067d634e6aa930d93ecf136fe3c93c601945487aae9eaaf134e559b2b",
    "hepta_compute_adoption.py": "b4251002dccb3721c02baed34bf8308fe78b8bb88e8fb594ca2ea0ca619d86e3",
    "manage_colab.py": "ca81998906d230e083c1829f87416b3870491476849aa0123282d4bbc4bfac55",
}
for name, expected in PIN.items():
    if hashlib.sha256((LIVE/name).read_bytes()).hexdigest() != expected:
        raise ValueError("Observed source changed: "+name)

def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Not one exact reviewed location: "+repr(old[:100]))
    return text.replace(old, new, 1)

approved = (ROOT.parent/"runtime_workfile_patch/candidate/tools/cloud-compute/router/hepta_compute.py").read_text()
approved_ast = ast.parse(approved)
def approved_function(name):
    node = next(n for n in approved_ast.body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(approved, node)
helpers = approved_function("colab_resource_contract")+"\n\n\n"+approved_function("verify_colab_resources")+"\n\n\n"
constants = approved[approved.index("COLAB_LEGACY_RESOURCE ="):approved.index("\n\n\nclass RouterError")]

base = (LIVE/"hepta_compute_base.py").read_text()
base = replace_once(base, 'VERSION = "0.1.6-live-capacity+private-inputs-review-v2+exact-mount-layout-v1"',
    'VERSION = "0.1.6-live-capacity+private-inputs-review-v2+exact-mount-layout-v1+colab-work-file-v2"')
base = replace_once(base, "\n\nclass RouterError", "\n"+constants+"\n\n\nclass RouterError")
base = replace_once(base, "def validate_provider_intent(provider, intent, payload):",helpers+"def validate_provider_intent(provider, intent, payload):")
base = replace_once(base, '        if not 1 <= intent["timeout"] <= 600:',
    '        limits = colab_resource_contract(intent.get("colab_resource_profile", COLAB_LEGACY_RESOURCE))["limits"]\n'
    '        if type(intent["timeout"]) is not int or not 1 <= intent["timeout"] <= limits["max_wall_seconds"]:')
base = replace_once(base, '               "allocation_reconciliation", "allocation_absence_observations",',
    '               "allocation_reconciliation", "allocation_absence_observations",\n'
    '               "resource_contract", "bound_resource_contract_sha256",')
base = replace_once(base, '                readiness = self.launcher.call(provider, account, ["manage", "readiness"])',
    '                readiness = self.launcher.call(provider, account, ["manage", "readiness"])\n'
    '                supported = readiness.get("resource_profiles", [])\n'
    '                result["resource_profiles"] = supported if type(supported) is list else []')
base = replace_once(base, '             private_input_manifest=None):\n        if not SAFE_ID.fullmatch(request_id):',
    '             private_input_manifest=None, colab_resource_profile=COLAB_LEGACY_RESOURCE):\n'
    '        colab_resource_contract(colab_resource_profile)\n'
    '        if colab_resource_profile != COLAB_LEGACY_RESOURCE and provider != "colab":\n'
    '            raise RouterError("COLAB_RESOURCE_PROFILE_REQUIRES_EXPLICIT_PROVIDER")\n'
    '        if not SAFE_ID.fullmatch(request_id):')
base = replace_once(base, '        # Omit empty new fields so old default intents retain their exact digest.',
    '        if colab_resource_profile != COLAB_LEGACY_RESOURCE:\n'
    '            intent["colab_resource_profile"] = colab_resource_profile\n'
    '        # Omit empty new fields so old default intents retain their exact digest.')
base = replace_once(base, '                    validate_provider_intent(candidate["provider"], intent, payload)',
    '                    validate_provider_intent(candidate["provider"], intent, payload)\n'
    '                    if (colab_resource_profile != COLAB_LEGACY_RESOURCE\n'
    '                            and colab_resource_profile not in candidate.get("resource_profiles", [])):\n'
    '                        raise RouterError("COLAB_RESOURCE_PROFILE_UNAVAILABLE")')
base = replace_once(base,
    '                        allocation = self.effect(record, "allocate", ["manage", "create", "--key", record["provision_key"],\n'
    '                            "--kind", "cpu" if model == "NONE" else "gpu", "--accelerator", model, "--shape", "standard"], timeout=150)',
    '                        create_args = ["manage", "create", "--key", record["provision_key"],\n'
    '                            "--kind", "cpu" if model == "NONE" else "gpu", "--accelerator", model, "--shape", "standard"]\n'
    '                        if "colab_resource_profile" in intent:\n'
    '                            create_args.extend(["--resource-profile", intent["colab_resource_profile"]])\n'
    '                        allocation = self.effect(record, "allocate", create_args, timeout=150)\n'
    '                        verify_colab_resources(record, allocation)')
base = replace_once(base, '                        if bound.get("phase") != "bound":',
    '                        verify_colab_resources(record, bound, bound=True)\n'
    '                        if bound.get("phase") != "bound":')
base = replace_once(base, '            command.add_argument("--artifact", action="append", default=[])',
    '            command.add_argument("--artifact", action="append", default=[])\n'
    '            command.add_argument("--colab-resource-profile", choices=tuple(COLAB_RESOURCE_LIMITS), default=COLAB_LEGACY_RESOURCE)')
base = replace_once(base, '                              private_input_manifest=args.private_input_manifest)',
    '                              private_input_manifest=args.private_input_manifest,\n'
    '                              colab_resource_profile=args.colab_resource_profile)')

adoption = (LIVE/"hepta_compute_adoption.py").read_text()
adoption = replace_once(adoption, '             model_sources=(), competition_sources=(), private_input_manifest=None):',
    '             model_sources=(), competition_sources=(), private_input_manifest=None,\n'
    '             colab_resource_profile=base.COLAB_LEGACY_RESOURCE):\n'
    '        base.colab_resource_contract(colab_resource_profile)\n'
    '        if colab_resource_profile != base.COLAB_LEGACY_RESOURCE and provider != "colab":\n'
    '            raise base.RouterError("COLAB_RESOURCE_PROFILE_REQUIRES_EXPLICIT_PROVIDER")')
adoption = replace_once(adoption,
    '        for kind, values in zip(base.INPUT_REFERENCE_KINDS, (dataset_sources, kernel_sources, model_sources, competition_sources)):',
    '        if colab_resource_profile != base.COLAB_LEGACY_RESOURCE:\n'
    '            intent["colab_resource_profile"] = colab_resource_profile\n'
    '        for kind, values in zip(base.INPUT_REFERENCE_KINDS, (dataset_sources, kernel_sources, model_sources, competition_sources)):')
adoption = replace_once(adoption, '                    base.validate_provider_intent(candidate["provider"], intent, payload)',
    '                    base.validate_provider_intent(candidate["provider"], intent, payload)\n'
    '                    if (colab_resource_profile != base.COLAB_LEGACY_RESOURCE\n'
    '                            and colab_resource_profile not in candidate.get("resource_profiles", [])):\n'
    '                        raise base.RouterError("COLAB_RESOURCE_PROFILE_UNAVAILABLE")')
adoption = replace_once(adoption, '            command.add_argument("--artifact", action="append", default=[])',
    '            command.add_argument("--artifact", action="append", default=[])\n'
    '            command.add_argument("--colab-resource-profile", choices=tuple(base.COLAB_RESOURCE_LIMITS), default=base.COLAB_LEGACY_RESOURCE)')
adoption = replace_once(adoption, '                private_input_manifest=args.private_input_manifest)',
    '                private_input_manifest=args.private_input_manifest,\n'
    '                colab_resource_profile=args.colab_resource_profile)')

manager = (LIVE/"manage_colab.py").read_text()
manager = replace_once(manager, "from dataclasses import asdict\n", "")
manager = replace_once(manager, "private_write(path, asdict(profile), no_clobber=True)",
                       "private_write(path, profile.to_dict(), no_clobber=True)")
allowed = {
    "hepta_compute_base.py": {"colab_resource_contract", "verify_colab_resources", "validate_provider_intent", "safe_receipt", "Router.probe", "Router.plan", "Router.execute", "parser", "main"},
    "hepta_compute_adoption.py": {"Router.plan", "parser", "main"},
    "manage_colab.py": {"Manager.bind"},
}
def functions(text):
    tree=ast.parse(text)
    out={}
    for node in tree.body:
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            out[node.name]=ast.dump(node, include_attributes=False)
        elif isinstance(node,ast.ClassDef):
            for member in node.body:
                if isinstance(member,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    out[node.name+"."+member.name]=ast.dump(member,include_attributes=False)
    return out

OUT.mkdir(exist_ok=True)
report={"schema":"pft.r7.live-forward-port-preparation.v1",
        "approved_profile_source_commit":"d5be552929fbb9ddda63ab69c304a4c6596992f8",
        "installed_release_changed":False, "tested":False,
        "files":[], "limitations":["Not yet a deployed or qualified release.", "The original request being used must pass its own dispatcher and ownership gates; unrelated unmapped historical jobs remain unchanged independent debt."]}
patch=[]
for name,text in [("hepta_compute_base.py",base),("hepta_compute_adoption.py",adoption),("manage_colab.py",manager)]:
    before=(LIVE/name).read_text()
    old,new=functions(before),functions(text)
    changed=sorted(k for k in set(old)|set(new) if old.get(k)!=new.get(k))
    if not set(changed)<=allowed[name]:
        raise AssertionError((name,changed,allowed[name]))
    (OUT/name).write_text(text)
    patch.extend(difflib.unified_diff(before.splitlines(True),text.splitlines(True),fromfile="a/"+name,tofile="b/"+name))
    report["files"].append({"path":name,"baseline_sha256":PIN[name],
        "candidate_sha256":hashlib.sha256(text.encode()).hexdigest(),
        "changed_functions":changed,
        "all_other_function_asts_identical":True})
body="".join(patch)
(ROOT/"live-forward-port.patch").write_text(body)
report["patch_sha256"]=hashlib.sha256(body.encode()).hexdigest()
(ROOT/"forward_port_preparation.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))
