"""Read-only actual source/map qualification; zero checkpoint forwards or edits."""
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import tarfile
import time
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
PIN = {
    "url": "https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/342921898e8ce2cbb1a1a4a2cb1cbe85a715cbec/qualification/hcsn_sustained_20261128/rls_edit_raw/basis-parent-137.tar",
    "bytes": 6205440,
    "archive": "012de46ecaf47d330e32b44ad8792b8189777cf58d2cd93c3156d0f9396ddb35",
    "parent.pt": "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
    "basis.npz": "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2",
}
def sha(value):
    return hashlib.sha256(value).hexdigest()

def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (10, 12))
    resource.setrlimit(resource.RLIMIT_AS, (512*1024*1024, 512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024*1024, 1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})

def payload(raw, expected_dtype, expected_shape):
    if raw[:8] != b"\x93NUMPY\x01\x00":
        raise ValueError("fixed NPY version required")
    size = struct.unpack("<H", raw[8:10])[0]
    header = ast.literal_eval(raw[10:10+size].decode("ascii").strip())
    if header != {"descr":expected_dtype, "fortran_order":False, "shape":expected_shape}:
        raise ValueError("NPY source shape differs")
    return raw[10+size:]

def run(args):
    started, cpu = time.monotonic(), time.process_time()
    args.work.mkdir(mode=0o700, exist_ok=False)
    args.summary.mkdir(mode=0o700, exist_ok=False)
    records = []
    binary = args.binary.resolve(strict=True)
    save(args.summary/"INTENT.json", dict(schema="hepta-shared-program-map-inspection-v1",
        source_commit=os.environ["INSPECTION_SOURCE_SHA"], driver_sha256=sha(Path(__file__).read_bytes()),
        binary_sha256=sha(binary.read_bytes()), input_pins=PIN,
        checkpoint_forward_calls=0, neural_gradients=0, compiler_invocations=0,
        checkpoint_weight_writes=0, actual_inspections=1, corrupt_source_controls=2, negative_fixture_byte_writes=2,
        create_only_replay_controls=1, automatic_retries=0, held_extraction=False))
    def invoke(name, parent, basis, expected, output=None):
        output = output or args.work/(name+".json")
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        begin = time.monotonic()
        process, failure = None, None
        try:
            with (args.work/(name+".stdout")).open("xb") as stdout, (args.work/(name+".stderr")).open("xb") as stderr:
                process = subprocess.run([str(binary),str(parent),str(basis),str(output)],
                    stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=20,check=False,preexec_fn=limits)
        except Exception as error:
            failure = error
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            record = dict(case=name, exit_code=None if process is None else process.returncode,
                child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                wall_seconds=time.monotonic()-begin,
                subprocess_exception=None if failure is None else type(failure).__name__,
                output_sha256=None)
            records.append(record)
            try:
                record["output_sha256"] = sha(output.read_bytes()) if output.exists() else None
            except OSError as read_error:
                record["output_read_error"] = type(read_error).__name__
        if failure is not None:
            raise failure
        if (process.returncode == 0) != expected:
            raise ValueError("actual source inspection or refusal control failed: "+name)
        return json.loads(output.read_bytes())
    try:
        with urllib.request.urlopen(PIN["url"], timeout=60) as response:
            raw = response.read(PIN["bytes"]+1)
        if len(raw) != PIN["bytes"] or sha(raw) != PIN["archive"]:
            raise ValueError("complete previously public archive identity differs")
        inputs = {}
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
            for name in ("parent.pt","basis.npz"):
                matches = [m for m in archive.getmembers() if m.name == name]
                if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 4*1024*1024:
                    raise ValueError("one bounded original member required")
                with archive.extractfile(matches[0]) as stream:
                    value = stream.read(4*1024*1024+1)
                if sha(value) != PIN[name]:
                    raise ValueError("original member identity differs")
                path = args.work/name
                with path.open("xb") as stream:
                    stream.write(value)
                inputs[name] = (path,value)
        parent, checkpoint = inputs["parent.pt"]
        basis, basis_bytes = inputs["basis.npz"]
        answer = invoke("original",parent,basis,True)
        if answer["status"] != "AUTHENTICATED_STATIC_PROGRAM_MAP":
            raise ValueError("static role status required")
        graph = answer["map"]
        expected_arrays = {}
        with zipfile.ZipFile(io.BytesIO(basis_bytes)) as z:
            for name,dtype,shape in (
                ("W0","<f4",(96,256)),("text","<f4",(72,96)),
                ("train","<f4",(4984,96)),("train_y","<i8",(4984,)),
                ("dev","<f4",(1147,96)),("dev_y","<i8",(1147,))):
                value = payload(z.read(name+".npy"),dtype,shape)
                expected_arrays[name] = sha(value)
                if name == "W0":
                    original_head = value
                if name == "train_y":
                    labels = [v[0] for v in struct.iter_unpack("<q",value)]
        stored = checkpoint[2493568:2493568+98304]
        logical = b"".join(stored[(j*96+i)*4:(j*96+i+1)*4] for i in range(96) for j in range(256))
        if logical != original_head or graph["source_binding"]["arrays"] != expected_arrays:
            raise ValueError("independent ZIP/NPY/original storage binding differs")
        gates = dict(
            checkpoint_hash=graph["source_binding"]["checkpoint_sha256"] == PIN["parent.pt"],
            basis_hash=graph["source_binding"]["basis_sha256"] == PIN["basis.npz"],
            head_transpose_hash=graph["tensor"]["logical_transposed_bytes_sha256"] == sha(logical),
            target_rows=graph["inputs"]["labels"]["target_train_rows"] == sum(v<36 for v in labels),
            retained_rows=graph["inputs"]["labels"]["retained_train_rows"] == sum(v>=36 for v in labels),
            both_consumers=graph["shared_parameter_consumers"] == ["keys_projection","text_projection"],
            derivative_classification=not graph["compiler_recipe"]["gradient_free"],
            static_only=all(graph[k] == 0 for k in ("model_forward_calls","gradient_calls","weight_writes")),
            no_general_decoder=not graph["capability_scope"]["general_pickle_decoder"],
            no_measured_causality=not graph["capability_scope"]["causal_intervention_executed"],
            no_hidden_data=not graph["source_binding"]["held_loaded"],
            no_authority=not graph["owner_authority_granted"] and not graph["production_promotion"])
        if not all(gates.values()):
            raise ValueError("actual program map scope/binding gate")
        save(args.summary/"PROGRAM_MAP.json",graph)
        frozen = (args.work/"original.json").read_bytes()
        invoke("create_only_replay",parent,basis,False,args.work/"original.json")
        if (args.work/"original.json").read_bytes() != frozen:
            raise ValueError("exclusive output replay changed original record")
        records[-1]["original_unchanged"] = True
        bad_parent = args.work/"changed-parent.pt"
        bad_parent.write_bytes(checkpoint[:-1]+bytes([checkpoint[-1]^1]))
        bad_basis = args.work/"changed-basis.npz"
        bad_basis.write_bytes(basis_bytes[:-1]+bytes([basis_bytes[-1]^1]))
        for name,a,b in (("bad_parent",bad_parent,basis),("bad_basis",parent,bad_basis)):
            refusal=invoke(name,a,b,False)
            if refusal["status"] != "REFUSED" or "map" in refusal:
                raise ValueError("unauthenticated bytes acquired semantic map")
        if sha(parent.read_bytes()) != PIN["parent.pt"] or sha(basis.read_bytes()) != PIN["basis.npz"]:
            raise ValueError("original source changed")
        total=resource.getrusage(resource.RUSAGE_CHILDREN)
        result=dict(schema="hepta-shared-program-map-actual-result-v1",all_pass=True,gates=gates,
            records=records,program_map_sha256=graph["program_map_sha256"],
            public_map_file_sha256=sha((args.summary/"PROGRAM_MAP.json").read_bytes()),
            process_child_cpu_seconds=total.ru_utime+total.ru_stime,
            driver_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started,
            actual_authenticated_checkpoints=1,negative_fixture_byte_writes=2,checkpoint_forwards=0,compiler_invocations=0,
            gradients=0,checkpoint_weight_writes=0,held_members_extracted=0,production_promotions=0)
        save(args.summary/"RESULT.json",result)
        print(json.dumps(result,sort_keys=True))
    except Exception as error:
        save(args.summary/"FAILURE.json",dict(error=type(error).__name__+": "+str(error),
            records=records,no_retry=True,checkpoint_forwards=0,compiler_invocations=0,gradients=0,
            process_child_cpu_seconds=(resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+
                                       resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime),
            driver_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started))
        raise

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    for name in ("binary","work","summary"):
        parser.add_argument("--"+name,type=Path,required=True)
    run(parser.parse_args())
