"""Real original supervisor/numeric APIs through a short synthetic scientific child."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time
import unittest

HERE=Path(__file__).resolve().parent
digest=lambda raw:hashlib.sha256(raw).hexdigest()
canonical=lambda value:(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    item=importlib.util.module_from_spec(spec);spec.loader.exec_module(item)
    return item


FAKE_PROGRAM = r'''
import json, os
from pathlib import Path
def execute(config, protocol_sha):
    assert set(config)=={"data","native","old_native","output"}
    out=Path(config["output"]);out.mkdir(mode=0o700);(out/"native").mkdir(mode=0o700)
    def save(name,value):
        raw=(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
        with (out/name).open("xb") as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
    for name in ("CLAIM_BEFORE_WORK.json","PYTHON_TRACE.json","native/REQUEST.json",
                 "native/CLAIM_BEFORE_FORK.json","native/NATIVE.json","native/PROCESS.json"):
        save(name,{"public_manufactured_control":True,"real_model_calls":0})
    (out/"native/STDERR.log").write_bytes(b"")
    result=dict(schema="hepta.renewal.fixed-state-localization.v1",
        protocol_sha256=protocol_sha,complete=True,cleanup_certain=True,
        fixed_fit=11,fixed_gen_index=0,fixed_world_index=62,
        fixed_state_sha256="1ce5f4e410815c00bfe020783cbc9deee015b4c5bebcd6784a71c34316747e49",
        work={"native_child_launches_attempted":1,"claims_are_manufactured":True},
        report={"causal_chain_confirmed_for_this_state":False},
        actual_scientific_model_calls=0,actual_native_trace_children=0)
    save("RESULT.json",result)
    return result
'''


class OwnerControls(unittest.TestCase):
    def test_real_short_child_original_apis_and_complete_byte_closure(self):
        reader=Path(os.environ["ONE_STATE_CONTROL_READER"]).resolve()
        before=resource.getrusage(resource.RUSAGE_CHILDREN)
        started=time.monotonic()
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        numeric=load(HERE/"reference/fresh_io.py","_original_numeric_control")
        capsule=numeric.runtime_record(reader,digest(reader.read_bytes()))
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            adapter=root/"adapter";adapter.mkdir()
            protocol=json.loads((HERE/"OWNER_PROTOCOL.json").read_text())
            for name,expected in protocol["local_sources"].items():
                raw=(HERE/name).read_bytes()
                self.assertEqual(digest(raw),expected)
                target=adapter/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
            program=root/"fake_program.py";program.write_text(FAKE_PROGRAM)
            science=root/"PROTOCOL.json";science.write_bytes(canonical({"public_manufactured":True}))
            profile=root/"PROFILE.json";profile.write_bytes(canonical(dict(
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),numeric_capsule=capsule)))
            data=root/"data";(data/"numeric").mkdir(parents=True)
            (data/"numeric/mxcsr.so").write_bytes(reader.read_bytes())
            old=root/"old-native.json";old.write_bytes(b"{}\n")
            native=Path("/bin/true").resolve()
            pins={name:dict(path=str(path),sha256=digest(path.read_bytes()))
                  for name,path in (("profile",profile),("program",program),("native",native),("old_native",old))}
            protocol.update(status="FROZEN_FOR_ONE_FIXED_STATE_ONCE",
                scientific_protocol_sha256=digest(science.read_bytes()),
                profile_sha256=pins["profile"]["sha256"],program_sha256=pins["program"]["sha256"],
                native_elf_sha256=pins["native"]["sha256"],old_native_sha256=pins["old_native"]["sha256"],
                numeric_reader_sha256=digest(reader.read_bytes()))
            owner_protocol=adapter/"OWNER_PROTOCOL.json";owner_protocol.write_bytes(canonical(protocol))
            request=dict(schema="hepta.renewal.one-state-owned-request.v1",owned_root=str(root/"owned"),
                data=str(data),**pins)
            request_file=root/"REQUEST.json";request_file.write_bytes(canonical(request))
            command=[sys.executable,"-B",str(adapter/"owner.py"),str(request_file),
                digest(request_file.read_bytes()),digest(owner_protocol.read_bytes())]
            # A timeout is an UNKNOWN control, never a cleanup pass. The actual
            # green control requires the original supervisor's complete receipt.
            done=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            if done.returncode!=0:
                failure=dict(exit_code=done.returncode,owner_stdout=done.stdout.decode(),
                    owner_stderr=done.stderr.decode(),actual_model_calls=0,
                    actual_native_trace_calls=0)
                process_path=root/"owned/PROCESS_RESULT.json"
                process=json.loads(process_path.read_bytes()) if process_path.is_file() else None
                failure["original_process_result"]=process
                # Read child logs only after the original group owner confirms
                # complete cleanup. A missing receipt remains UNKNOWN.
                if process is not None and process.get("cleanup_certain") is True:
                    for name in ("STDERR.log","STDOUT.log","ONE_STATE_OWNER_FINAL.json"):
                        path=root/"owned"/name
                        if path.is_file():failure[name]=path.read_text()[:65536]
                output=Path(os.environ["RUNNER_TEMP"])/"renewal-one-state-owner-controls"
                with (output/"FAILED_INTEGRATION.json").open("xb") as stream:
                    stream.write(canonical(failure));stream.flush();os.fsync(stream.fileno())
                print("ONE_STATE_OWNER_FAILURE "+json.dumps(failure,sort_keys=True))
            self.assertEqual(done.returncode,0,done.stderr.decode())
            final=json.loads((root/"owned/ONE_STATE_OWNER_FINAL.json").read_text())
            self.assertTrue(final["complete_diagnostic_qualified"])
            self.assertFalse(final["causal_chain_confirmed_for_this_state"])
            self.assertTrue(final["original_process_result"]["child_reaped"])
            self.assertTrue(final["original_process_result"]["cleanup_certain"])
            self.assertTrue(final["original_process_result"]["process_group_terminated"])
            self.assertEqual(final["artifact_closure"]["member_count"],10)
            archive=load(adapter/"artifacts.py","_one_state_byte_control")
            summary=json.loads((root/"owned/SUMMARY.json").read_text())
            self.assertTrue(archive.verify(root/"owned",summary,lambda:None)["complete"])
            zip_path=root/"owned/DELIVERY.zip";raw=bytearray(zip_path.read_bytes());raw[-1]^=1
            zip_path.write_bytes(raw)
            with self.assertRaises(ValueError):archive.verify(root/"owned",summary,lambda:None)
            after=resource.getrusage(resource.RUSAGE_CHILDREN)
            print("ONE_STATE_OWNER_INTEGRATION "+json.dumps(dict(
                original_supervisor_sha256=digest((HERE/"reference/owned_process.py").read_bytes()),
                original_numeric_helper_sha256=digest((HERE/"reference/fresh_io.py").read_bytes()),
                owner_entry_full_chain_pass=True,artifact_corruption_rejected=True,
                actual_outer_owner_processes=1,actual_short_science_children=1,
                actual_native_trace_children=0,actual_model_calls=0,
                all_scientific_claims_manufactured=True,
                original_process_result=final["original_process_result"],
                waited_control_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                control_wall_seconds=time.monotonic()-started),sort_keys=True))

    def test_unknown_writer_refused_before_any_artifact_read(self):
        archive=load(HERE/"artifacts.py","_one_state_unknown_control")
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError,"unknown writer"):
                archive.package(root,dict(complete=True,cleanup_certain=False),"0"*64,lambda:None)
            self.assertEqual(list(Path(root).iterdir()),[])

    def test_missing_reap_and_incomplete_science_never_qualify(self):
        owner=load(HERE/"owner.py","_one_state_qualify_control")
        self.assertFalse(owner.qualified({},{}))
        self.assertFalse(owner.causal_result(dict(report={"causal_chain_confirmed_for_this_state":True})))
        self.assertFalse(owner.causal_result(dict(report={"gates":dict.fromkeys(owner.GATES,True),
            "old_mismatch_columns":[False],"causal_chain_confirmed_for_this_state":True})))
        self.assertFalse(owner.qualified(dict(terminal="SUCCEEDED",child_exit_code=0,
            child_reaped=False,cleanup_certain=True,process_group_terminated=True),None))


if __name__=="__main__":
    unittest.main()
