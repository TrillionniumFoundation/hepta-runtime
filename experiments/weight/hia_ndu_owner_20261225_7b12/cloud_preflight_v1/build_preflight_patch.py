"""Build exact prospective patches from the two immutable installed source pins."""
from __future__ import annotations
import argparse
import ast
import difflib
import hashlib
import json
from pathlib import Path
import textwrap

HERE = Path(__file__).resolve().parent
PINS = {
    "manage_colab.py": "1d7154e7efc6c751945e911ec458d2b972b4291be9280e489b278fe9696a3ae1",
    "hepta_compute_base.py": "930cb45c210cf6c2e88babb6805861bb0cd70a56600d1f611192004c7a6697a0",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def replace_once(source, old, new):
    assert source.count(old) == 1, (old[:140], source.count(old))
    return source.replace(old, new, 1)


def definitions(path):
    source = path.read_text()
    lines = source.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}


def change_method(source, class_name, name, new):
    tree = ast.parse(source)
    cls, = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name]
    method, = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == name]
    lines = source.splitlines(keepends=True)
    lines[method.lineno - 1:method.end_lineno] = [textwrap.indent(new.rstrip() + "\n", "    ")]
    return "".join(lines)


def insert_methods(source, class_name, methods):
    cls, = [node for node in ast.parse(source).body if isinstance(node, ast.ClassDef) and node.name == class_name]
    lines = source.splitlines(keepends=True)
    offset = cls.body[0].lineno - 1
    lines[offset:offset] = [textwrap.indent("\n\n".join(x.rstrip() for x in methods) + "\n\n", "    ")]
    return "".join(lines)


def build(output):
    output.mkdir(exist_ok=False)
    originals = {}
    for name, expected in PINS.items():
        raw = (HERE / name).read_bytes()
        assert sha(raw) == expected, name
        originals[name] = raw.decode()
    contract = (HERE / "preflight_contract.py").read_text()
    embedded = ("\n# BEGIN exact allocation-preflight-v1 shared contract\n" + contract +
                "\n# END exact allocation-preflight-v1 shared contract\n\n")
    methods = definitions(HERE / "manager_preflight_methods.py.in")
    manager = originals["manage_colab.py"]
    manager = replace_once(manager, "\ndef public_record(record):", embedded + "\ndef public_record(record):")
    manager = insert_methods(manager, "Journal", [methods["provision_owner"]])
    manager = insert_methods(manager, "Manager", [methods[name] for name in
        ("_preflight_identity", "_validate_preflight_record", "_preflight_event")])
    for name in ("readiness", "create"):
        manager = change_method(manager, "Manager", name, methods[name])
    manager = replace_once(manager,
        '        resources.from_record(record)\n        if record.get("phase") == stage_absence.PHASE:',
        '        resources.from_record(record)\n        self._validate_preflight_record(record)\n'
        '        if record.get("phase") == stage_absence.PHASE:')
    manager = replace_once(manager,
        '    def _reconcile(self, record):\n        if record.get("phase") == stage_absence.PHASE:',
        '    def _reconcile(self, record):\n'
        '        if record.get("phase") in PREFLIGHT_PHASES:\n'
        '            self._validate_preflight_record(record)\n'
        '            return public_record(record)\n'
        '        if record.get("phase") == stage_absence.PHASE:')
    manager = replace_once(manager,
        '    keys = ("key", "phase", "account_email", "notebook_hash", "endpoint", "requested_spec",',
        '    keys = ("allocation_preflight", "allocation_evidence", "account_identity_sha256",\n'
        '            "key", "phase", "account_email", "notebook_hash", "endpoint", "requested_spec",')
    manager = replace_once(manager,
        '            command.add_argument("--key", required=True)\n'
        '            command.add_argument("--resource-profile", choices=resources.NAMES, default=resources.LEGACY)',
        '            command.add_argument("--key", required=True)\n'
        '            command.add_argument("--preflight-owner-sha256")\n'
        '            command.add_argument("--resource-profile", choices=resources.NAMES, default=resources.LEGACY)')
    manager = replace_once(manager,
        'result = manager.create(args.key, args.kind, args.accelerator, args.shape, args.resource_profile)',
        'result = manager.create(args.key, args.kind, args.accelerator, args.shape, args.resource_profile,\n'
        '                                                preflight_owner_sha256=args.preflight_owner_sha256)')

    methods = definitions(HERE / "router_preflight_methods.py.in")
    router = originals["hepta_compute_base.py"]
    router = replace_once(router, 'VERSION = "0.1.11-private-owned-encoder-v1"',
                          'VERSION = "0.1.11-private-owned-encoder-v1+preflight-owner-v1"')
    router = replace_once(router, "\nEVIDENCE_BODY_LIMIT = 65536", embedded + "\nEVIDENCE_BODY_LIMIT = 65536")
    router = replace_once(router, '"ASSIGNMENT_RESULT", "OWNERSHIP_VERIFY"})',
                          '"ASSIGNMENT_RESULT", "OWNERSHIP_VERIFY",\n'
                          '                             "PREFLIGHT_INVENTORY", "PREFLIGHT_SELECTION"})')
    router = replace_once(router, "\ndef task_owned_colab_allocation(record, receipt):",
                          "\n" + methods["colab_preflight_arguments"] +
                          "\n\ndef task_owned_colab_allocation(record, receipt):")
    router = insert_methods(router, "Router", [methods["retire_preflight_not_dispatched"]])
    router = replace_once(router, '    out.update(resources.safe_receipt_fields(data))',
        '    out.update(resources.safe_receipt_fields(data))\n'
        '    preflight = public_allocation_preflight(data.get("allocation_preflight"))\n'
        '    if preflight is not None:\n'
        '        out["allocation_preflight"] = preflight\n'
        '        if type(data.get("created_at")) is str and PREFLIGHT_TIME.fullmatch(data["created_at"]):\n'
        '            out["created_at"] = data["created_at"]\n'
        '        contract = data.get("resource_contract")\n'
        '        if type(contract) is dict and contract.get("name") in resources.NAMES:\n'
        '            expected = resources.contract(contract["name"])\n'
        '            if contract == expected and preflight["resource_contract_sha256"] == expected["sha256"]:\n'
        '                out["resource_contract"] = expected')
    router = replace_once(router,
        '                readiness = self.launcher.call(provider, account, ["manage", "readiness"])\n'
        '                result["profile_binding_ready"] = readiness.get("job_profile_supported") is True',
        '                readiness = self.launcher.call(provider, account, ["manage", "readiness"])\n'
        '                identity = readiness.get("allocation_preflight_identity")\n'
        '                if identity is not None:\n'
        '                    if (public_preflight_identity(identity) is None\n'
        '                            or identity["account_identity_sha256"] != result["account_identity_sha256"]):\n'
        '                        raise RouterError("PREFLIGHT_OWNER_BINDING_INVALID")\n'
        '                    result["allocation_preflight_identity"] = identity\n'
        '                result["profile_binding_ready"] = readiness.get("job_profile_supported") is True')
    router = replace_once(router,
        '                if input_manifest_bytes is not None:\n'
        '                    record["private_input_manifest"] = str(directory / "private-input-manifest.json")',
        '                if selected.get("allocation_preflight_identity") is not None:\n'
        '                    record["allocation_preflight_identity"] = selected["allocation_preflight_identity"]\n'
        '                if input_manifest_bytes is not None:\n'
        '                    record["private_input_manifest"] = str(directory / "private-input-manifest.json")')
    router = replace_once(router,
        '                    verify_colab_resource_receipt(record, receipt, "allocate")\n'
        '                    if receipt.get("phase") in COLAB_READY_PHASES:',
        '                    verify_colab_resource_receipt(record, receipt, "allocate")\n'
        '                    if self.retire_preflight_not_dispatched(record, receipt):\n'
        '                        return record\n'
        '                    if receipt.get("phase") in COLAB_READY_PHASES:')
    router = replace_once(router,
        '                            *colab_allocation_arguments(intent)], timeout=150)\n'
        '                        if allocation.get("phase") not in COLAB_READY_PHASES:',
        '                            *colab_allocation_arguments(intent), *colab_preflight_arguments(record)], timeout=150)\n'
        '                        if self.retire_preflight_not_dispatched(record, allocation):\n'
        '                            return record\n'
        '                        if allocation.get("phase") not in COLAB_READY_PHASES:')
    receipt = {"schema": "wsp-colab-preflight-prospective-patch-v1", "deployed": False,
               "original_cloud_key_modified": False, "new_protocol_only": True,
               "shared_contract_sha256": sha(contract.encode()), "files": {}}
    for name, source in (("manage_colab.py", manager), ("hepta_compute_base.py", router)):
        ast.parse(source)
        compile(source, str(output / name), "exec", dont_inherit=True)
        raw = source.encode()
        (output / name).write_bytes(raw)
        diff = "".join(difflib.unified_diff(originals[name].splitlines(keepends=True),
                                          source.splitlines(keepends=True),
                                          fromfile="original/" + name, tofile="prospective/" + name))
        (output / (name + ".diff")).write_text(diff)
        receipt["files"][name] = {"original_sha256": PINS[name], "bytes": len(raw), "sha256": sha(raw),
                                 "diff_bytes": len(diff.encode()), "diff_sha256": sha(diff.encode())}
    (output / "BUILD_RECEIPT.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=HERE / "patch_v1")
    build(parser.parse_args().output)
