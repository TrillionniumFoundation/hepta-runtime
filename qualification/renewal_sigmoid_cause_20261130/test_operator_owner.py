# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original APIs and actual retained worker, using only manufactured operator rows."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import numpy as np
import operator_owner as owner

HERE = Path(__file__).resolve().parent
NAMES = ("operator_owner.py", "operator_entry.py", "operator_artifacts.py", "run_operator.py",
         "operator_io.py", "operator_inputs.py", "operator_trace.py",
         "vendor/state_compare.py", "vendor/numeric.py", "vendor/owned_process.py")


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, value):
    raw = encoded(value); path.write_bytes(raw)
    return dict(bytes=len(raw), sha256=digest(raw))


def pin(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=digest(raw))


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


@unittest.skipUnless(sys.platform == "linux", "reviewed original Linux process APIs")
class OriginalOperatorOwnerAPI(unittest.TestCase):
    @contextlib.contextmanager
    def case(self, label):
        output = os.environ.get("WSP_OPERATOR_CONTROL_OUTPUT")
        if output:
            parent = Path(output) / "cases"; parent.mkdir(exist_ok=True)
            root = parent / label; root.mkdir()
        else:
            root = Path(tempfile.mkdtemp(prefix="hepta-sigmoid-control-"+label+"-"))
        # Preserve the complete manufactured prefix even if an assertion fails.
        yield root

    def call(self, root, argv, timeout=70):
        try:
            completed = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            (root / "CONTROL_OWNER_STDOUT.log").write_bytes(exc.stdout or b"")
            (root / "CONTROL_OWNER_STDERR.log").write_bytes(exc.stderr or b"")
            put(root / "CONTROL_OWNER_TIMEOUT.json", dict(timeout_seconds=timeout,
                complete_group_cleanup="UNKNOWN", no_followup_controls_authorized=True))
            raise
        (root / "CONTROL_OWNER_STDOUT.log").write_bytes(completed.stdout)
        (root / "CONTROL_OWNER_STDERR.log").write_bytes(completed.stderr)
        put(root / "CONTROL_OWNER_EXIT.json", dict(exit_code=completed.returncode))
        return completed

    def prepare(self, root, bad_reference=False):
        source = root / "source"; (source / "vendor").mkdir(parents=True)
        for name in NAMES:
            shutil.copyfile(HERE / name, source / name)
        self.assertEqual(pin(source / "vendor/owned_process.py")["sha256"], owner.PROCESS_SHA)
        self.assertEqual(pin(source / "vendor/numeric.py")["sha256"],
            "96520388e7712c8a8e52626e4493147f24f0f6e3f0bbc8c930728ba56151c759")
        worker = Path(os.environ["WSP_OPERATOR_WORKER_INPUT"])
        native = worker / "hepta-renewal-sigmoid-trace"
        self.assertEqual(pin(native), dict(bytes=465232,
            sha256="6171e2036f7fb9133499e8d2c2ced2e03e5c4fc7aaa9764d5d63234bce4d9193"))
        reader = Path(os.environ["WSP_OPERATOR_CONTROL_READER"])
        numeric = module(source / "vendor/numeric.py", "_operator_control_numeric")
        old_affinity = os.sched_getaffinity(0)
        try:
            os.sched_setaffinity(0, {min(old_affinity)})
            capsule = numeric.runtime_record(reader, pin(reader)["sha256"])
        finally:
            os.sched_setaffinity(0, old_affinity)
        profile = root / "PROFILE.json"
        profile_pin = put(profile, dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                       numeric_capsule=capsule, scope="MANUFACTURED_OWNER_API_CONTROL"))
        state_api = module(source / "vendor/state_compare.py", "_operator_control_states")
        states = [dict(tick=0, budget=5, pending=None, broken=False, last_symbol=-1,
            last_reliability=0., history=[], elapsed=0., charges=float(i), terminal=False, submitted=None)
            for i in range(437)]
        keys = [state_api.state_bytes(state) for state in states]
        graph = dict(states=states, state_order_sha256=digest(b"".join(keys)))
        originals = root / "originals"; originals.mkdir()
        graph_file = originals / "MANUFACTURED.graph.json.gz"
        graph_file.write_bytes(gzip.compress(encoded(graph), mtime=0))
        selected = dict(graph=dict(path=graph_file.name, sha256=pin(graph_file)["sha256"]),
                        state_order_sha256=graph["state_order_sha256"], world_index=0)
        original_protocol = originals / "ORIGINAL_PROTOCOL.json"
        original_pin = put(original_protocol, dict(fit_ids=[11, 23, 37, 53, 71],
                        fits={"11":dict(graphs=[selected for _ in range(32)])}))
        # Public constants only: retained affine rows are all zero. Their exact
        # sigmoid is1/2, so complete reference six words are +0 without exp calls.
        reference_sha = digest(b"\0" * (437 * 6 * 8))
        committed_reference = "0" * 64 if bad_reference else reference_sha
        first = 206
        nodes = []
        for index in reversed(range(437)):
            six = [0.] * 6
            if index == first:
                six[4], six[5] = .25, -.25
            nodes.append(dict(state=states[index], state_bits_sha256=digest(keys[index]),
                              raw_logits=[0.] * 4, network_scores=six))
        native_body = encoded(dict(schema="hepta.renewal.private-fma-graph-probe.v1",
                                   graph=dict(nodes=nodes)))
        comparison = dict(fit=11, gen_list_index=0, graph_sha256=pin(graph_file)["sha256"], world_index=0,
            native_output_sha256=digest(native_body), score_sha256=committed_reference,
            bank_score_sha256=committed_reference,
            parity=dict(full_state_set_equal=True, raw_logits=dict(bit_equal=True, compared_words=1748),
                original_total_states=437, native_states=437,
                six_scores=dict(mismatched_words=2, first_mismatch=dict(state_sha256=digest(keys[first]),
                    column=4, reference_f64_le_hex=struct.pack("<d",0.).hex(),
                    native_f64_le_hex=struct.pack("<d",.25).hex()))))
        comparison_body = encoded(comparison)
        result_body = encoded(dict(complete=True, cleanup_certain=True, records=[comparison]))
        members = {"11/NATIVE.json":native_body, "11/COMPARISON.json":comparison_body, "RESULT.json":result_body}
        for i in range(34):
            members["manufactured/%02d.txt" % i] = b"public empty scientific fixture\n"
        manifest = encoded([dict(path=name, bytes=len(raw), sha256=digest(raw)) for name,raw in members.items()])
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in members.items():
                archive.writestr(name, raw)
            archive.writestr("ARTIFACT_MEMBERS.json", manifest)
        archive_file = root / "MANUFACTURED_FMA.zip"; archive_file.write_bytes(buffer.getvalue())
        spec = dict(fma_archive=pin(archive_file), manifest=dict(bytes=len(manifest),sha256=digest(manifest)),
            original_result=dict(bytes=len(result_body),sha256=digest(result_body)), original_protocol=original_pin,
            native_member=dict(bytes=len(native_body),sha256=digest(native_body)),
            comparison_member=dict(bytes=len(comparison_body),sha256=digest(comparison_body)),
            original_python_six_sha256=committed_reference, bank_six_sha256=committed_reference,
            first_state_sha256=digest(keys[first]), rows=437, numpy_extension=pin(Path(np._core._multiarray_umath.__file__)))
        science_names = ("operator_trace.py","operator_inputs.py","operator_io.py","run_operator.py",
                         "vendor/state_compare.py","vendor/numeric.py")
        study = dict(status="SEALED_FOR_ONE_ORIGINAL_OPERATOR",scope="MANUFACTURED_OWNER_API_CONTROL",
            semantic_identity="manufactured-operator-owner-"+("bad-reference" if bad_reference else "complete-negative"),
            source_sha256={name:pin(source/name)["sha256"] for name in science_names},
            input_commitments=spec, native_elf=pin(native), native_dynsym=pin(worker/"NATIVE_DYNSYM.txt"),
            native_dynamic=pin(worker/"NATIVE_DYNAMIC.txt"), profile=profile_pin, numeric_reader=pin(reader))
        study_path=source/"STUDY_PROTOCOL.json"; study_pin=put(study_path,study)
        paths=dict(process=source/"vendor/owned_process.py",program=source/"run_operator.py",protocol=study_path,
            profile=profile,numeric_reader=reader,native=native,
            native_dynsym=worker/"NATIVE_DYNSYM.txt",native_dynamic=worker/"NATIVE_DYNAMIC.txt")
        request_pins={name:dict(path=str(path),sha256=pin(path)["sha256"]) for name,path in paths.items()}
        local=("operator_owner.py","operator_entry.py","operator_artifacts.py")
        owner_protocol=dict(status="SEALED_FOR_ONE_OPERATOR_DIAGNOSTIC",scope="MANUFACTURED_OWNER_API_CONTROL",
            local_sources={name:pin(source/name)["sha256"] for name in local},
            pins={name:value["sha256"] for name,value in request_pins.items()})
        owner_pin=put(source/"OPERATOR_OWNER_PROTOCOL.json",owner_protocol)
        request=dict(schema="hepta.sigmoid.owned-request.v1",owned_root=str(root/"owner"),
                     original_root=str(originals),fma_archive=str(archive_file),**request_pins)
        request_path=root/"REQUEST.json"; request_pin=put(request_path,request)
        argv=[sys.executable,"-B",str(source/"operator_owner.py"),str(request_path),
              request_pin["sha256"],owner_pin["sha256"]]
        return argv,request,request_path

    def retain(self, root, label):
        destination=os.environ.get("WSP_OPERATOR_CONTROL_OUTPUT")
        if destination:
            output=Path(destination)/label;output.mkdir()
            saved={}
            for name in ("OPERATOR_OWNER_FINAL.json","PROCESS_RESULT.json","SUMMARY.json","OPERATOR_RESULTS.zip","ENTRY.json"):
                body=(root/"owner"/name).read_bytes();(output/name).write_bytes(body)
                saved[name]=dict(bytes=len(body),sha256=digest(body))
            print("SIGMOID_OWNER_CONTROL_ARTIFACTS "+json.dumps(dict(label=label,files=saved),sort_keys=True))

    def test_actual_original_apis_retained_native_and_false_cause(self):
        with self.case("complete_negative") as root:
            argv,_,_=self.prepare(root)
            completed=self.call(root,argv)
            self.assertEqual(completed.returncode,0,completed.stderr.decode())
            final=json.loads((root/"owner/OPERATOR_OWNER_FINAL.json").read_bytes())
            result=json.loads((root/"owner/attempt/RESULT.json").read_bytes())
            self.assertTrue(final["owned_diagnostic_qualified"])
            self.assertFalse(final["arithmetic_cause_qualified"])
            self.assertFalse(final["original_operator_cause_qualified"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            self.assertEqual(final["archive_crosscheck"]["complete_member_count"],22)
            self.assertTrue(result["complete_diagnostic"])
            self.assertTrue(all(result["source_and_numeric_gates"].values()))
            self.assertEqual(result["work"]["native_exp_completed_words"],437)
            self.assertFalse(result["causal_gates"]["complete_native_six_equals_old_native_words"])
            self.assertEqual(result["native_child_launch_attempts"],1)
            self.assertLessEqual(final["whole_cost"]["cpu_seconds"],20)
            self.retain(root,"complete_negative")
            print("SIGMOID_ORIGINAL_APIS_FULL_CHAIN_PASS original_inputs=0 exp_words=1311 native_children=1")

    def test_changed_anchor_retains_numpy_prefix_without_followup(self):
        with self.case("bad_reference") as root:
            argv,_,_=self.prepare(root,bad_reference=True)
            completed=self.call(root,argv)
            self.assertNotEqual(completed.returncode,0)
            final=json.loads((root/"owner/OPERATOR_OWNER_FINAL.json").read_bytes())
            result=json.loads((root/"owner/attempt/RESULT.json").read_bytes())
            self.assertFalse(final["owned_diagnostic_qualified"])
            self.assertFalse(final["original_operator_cause_qualified"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            self.assertEqual(result["work"]["numpy_exp_completed_words"],437)
            self.assertEqual(result["work"].get("math_exp_attempted_words",0),0)
            self.assertEqual(result["native_child_launch_attempts"],0)
            self.assertTrue((root/"owner/attempt/NUMPY_TRACE.f64").is_file())
            self.assertTrue((root/"owner/attempt/NUMPY_SIX.f64").is_file())
            self.assertFalse((root/"owner/attempt/native").exists())
            self.retain(root,"bad_reference")
            print("SIGMOID_OLD_ANCHOR_PREFIX_RETAINED exp_words=437 math_words=0 native_children=0")

    def test_wrong_program_pin_refused_before_original_fork(self):
        with self.case("bad_source") as root:
            argv,request,path=self.prepare(root)
            request["program"]["sha256"]="0"*64
            argv[-2]=put(path,request)["sha256"]
            completed=self.call(root,argv,timeout=10)
            self.assertNotEqual(completed.returncode,0)
            self.assertFalse((root/"owner").exists())
            self.assertIn(b"fixed operator request pin program",completed.stderr)


if __name__ == "__main__":
    unittest.main()
