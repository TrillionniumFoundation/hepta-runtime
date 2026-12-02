"""Real original helper APIs; synthetic records, no research checkpoint or native graph."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time
import unittest
import venv

HERE = Path(__file__).resolve().parent
DIGEST = lambda raw: hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    path.write_bytes(raw)
    return DIGEST(raw)


def cpu_limit(soft, hard):
    resource.setrlimit(resource.RLIMIT_CPU, (soft, hard))


class OriginalAPIChain(unittest.TestCase):
    def test_original_process_numeric_two_arg_program_and_complete_delivery(self):
        started = time.monotonic()
        old_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
        root = Path(os.environ["WSP_FMA_CONTROL_OUTPUT"]).resolve()
        root.mkdir(mode=0o700, exist_ok=False)
        protocol = json.loads((HERE / "OWNER_PROTOCOL.json").read_bytes())
        refs = Path(os.environ["WSP_FMA_ORIGINAL_HELPERS"])
        process, numeric = refs / "owned_process.py", refs / "fresh_io.py"
        self.assertEqual(DIGEST(process.read_bytes()), protocol["pins"]["process"])
        self.assertEqual(DIGEST(numeric.read_bytes()), protocol["pins"]["numeric_helper"])
        source = root / "source"; source.mkdir()
        for name in protocol["local_sources"]:
            shutil.copyfile(HERE / name, source / name)
        previous = os.sched_getaffinity(0)
        os.sched_setaffinity(0, {min(previous)})
        try:
            data = root / "data"; (data / "numeric").mkdir(parents=True)
            reader = data / "numeric/mxcsr.so"
            subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-x", "c", "-", "-o", str(reader)],
                input=b"#include <xmmintrin.h>\nunsigned hepta_read_mxcsr(void){return _mm_getcsr();}\n",
                check=True, timeout=20, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            reader_sha = DIGEST(reader.read_bytes())
            spec = importlib.util.spec_from_file_location("_original_numeric", numeric)
            module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            capsule = module.runtime_record(reader, reader_sha)
            profile = root / "PROFILE.json"
            profile_sha = save(profile, {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "numeric_capsule": capsule})
            # Same ELF does not mean the same invocation environment. This control
            # would fail if owner.resolve() silently discarded the configured venv.
            venv.EnvBuilder(with_pip=False, system_site_packages=True).create(root / "venv")
            executable = root / "venv/bin/python"
            program_dir = root / "program"; program_dir.mkdir()
            science_sha = save(program_dir / "PROTOCOL.json", {"manufactured_control": True})
            program = program_dir / "run.py"
            program.write_text('''import argparse,json,resource,sys
from pathlib import Path
def execute(config, protocol_sha):
    assert set(config)=={'data','native','output'}
    assert sys.prefix != sys.base_prefix
    assert resource.getrlimit(resource.RLIMIT_CPU)==(180,185)
    out=Path(config['output']);out.mkdir()
    result={'complete':True,'cleanup_certain':True,'native_child_launch_attempts':5,'all_pass':False,
      'records':[{'fit':fit,'status':'MANUFACTURED_NO_MODEL','process':{'child_reaped':True,'cleanup_certain':True}} for fit in (11,23,37,53,71)],
      'actual_python_work':{'manufactured_control':True,'model_calls':0},'work':{},
      'python_encoder_forwards':0,'exact_DPs':0,
      'semantic_identity':''' + repr(protocol["semantic_identity"]) + ''', 'protocol_sha256':protocol_sha}
    (out/'RESULT.json').write_text(json.dumps(result,sort_keys=True)+'\\n')
    return result
p=argparse.ArgumentParser();p.add_argument('--config');p.add_argument('--protocol-sha256');a=p.parse_args()
execute(json.loads(Path(a.config).read_bytes()),a.protocol_sha256)
''')
            native = root / "NATIVE_NOT_EXECUTED"; native.write_bytes(b"manufactured placeholder")
            protocol["status"] = "FROZEN_FOR_ONE_NATIVE_DIAGNOSTIC"
            protocol["pins"].update(program=DIGEST(program.read_bytes()), profile=profile_sha,
                native=DIGEST(native.read_bytes()))
            protocol["native_protocol_sha256"] = science_sha
            protocol["numeric_reader_sha256"] = reader_sha
            protocol_sha = save(source / "OWNER_PROTOCOL.json", protocol)
            paths = dict(process=process, entry=source / "entry.py", program=program,
                profile=profile, numeric_helper=numeric, native=native)
            request = dict(schema="hepta-native-fma-graph-owned-request-v1", owned_root=str(root / "owner"),
                data=str(data), protocol_sha256=science_sha, numeric_reader_sha256=reader_sha)
            request.update({key:dict(path=str(path),sha256=protocol["pins"][key]) for key,path in paths.items()})
            request_path = root / "REQUEST.json"; request_sha = save(request_path, request)
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", OMP_NUM_THREADS="1",
                OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1", NUMEXPR_NUM_THREADS="1")
            command = [str(executable), "-B", str(source / "owner.py"),
                str(request_path), request_sha, protocol_sha]
            # The rejected low ceiling never creates an owned directory or child.
            low = subprocess.run(command, env=env, preexec_fn=lambda: cpu_limit(90,95),
                timeout=20, capture_output=True)
            (root / "LOW_CEILING.stderr.log").write_bytes(low.stderr)
            self.assertNotEqual(low.returncode, 0)
            self.assertIn(b"outer CPU envelope", low.stderr)
            self.assertFalse((root / "owner").exists())
            try:
                actual = subprocess.run(command, env=env, preexec_fn=lambda: cpu_limit(480,485),
                    timeout=280, capture_output=True)
            except subprocess.TimeoutExpired:
                save(root / "CONTROL_UNKNOWN.json", {"cleanup_certain":False,
                    "reason":"outer control timeout; no complete child-cost or cleanup assertion"})
                raise
            (root / "OWNER.stdout.log").write_bytes(actual.stdout)
            (root / "OWNER.stderr.log").write_bytes(actual.stderr)
            self.assertEqual(actual.returncode, 0, actual.stderr.decode())
            final = json.loads((root / "owner/NATIVE_OWNER_FINAL.json").read_bytes())
            self.assertTrue(final["native_owner_qualified"])
            self.assertFalse(final["numeric_parity_qualified"])
            self.assertTrue(final["original_process_result"]["scientific_cost_complete"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            entry = json.loads((root / "owner/NUMERIC_ENTRY.json").read_bytes())
            self.assertEqual(entry["inherited_cpu"], [480,485])
            self.assertEqual(entry["science_cpu"], [180,185])
            new_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            report = dict(manufactured_native_records=5, native_executions=0, research_model_calls=0,
                real_scientific_children=1, helper_body_and_tuple_return_exercised=True,
                same_elf_venv_invocation_preserved=True, low_ceiling_rejected_before_owner_creation=True,
                scientific_process=final["original_process_result"], whole_owner_cost=final["whole_cost"],
                all_control_waited_cpu=new_cpu.ru_utime+new_cpu.ru_stime-old_cpu.ru_utime-old_cpu.ru_stime,
                control_wall_seconds=time.monotonic()-started)
            save(root / "CONTROL_RESULT.json", report)
            print("REAL_ORIGINAL_API_CHAIN_PASS native_execs=0 research_model_calls=0")
        finally:
            os.sched_setaffinity(0, previous)


if __name__ == "__main__":
    unittest.main()
