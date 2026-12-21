"""One admitted pure-integer qualification: fixed32, provenance, inner319, outer319."""
import collections
import copy
import fractions
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import types
import zlib

KEY = "wsp601614-old33-q56-exact-rounding-preimages-20261221-v1"


class BudgetStop(BaseException):
    pass


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local_raw(pin):
    p = Path(pin["path"])
    require(p.is_absolute() and p.resolve() == p, "absolute immutable private path")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == pin["bytes"]
                and 0 < s.st_size <= 4194304, "private bounded original")
        chunks, remaining = [], s.st_size
        while remaining:
            b = os.read(fd,min(remaining,262144))
            require(b, "complete original read")
            chunks.append(b); remaining -= len(b)
        require(not os.read(fd,1), "no appended original bytes")
        t = os.fstat(fd)
        require((s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink) ==
                (t.st_dev,t.st_ino,t.st_size,t.st_mode,t.st_mtime_ns,t.st_ctime_ns,t.st_nlink),
                "stable original file")
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    require(hashlib.sha256(raw).hexdigest() == pin["sha256"], "complete original hash")
    return raw


def profile():
    return {"python_executable":str(Path(sys.executable).resolve()),"version":sys.version,
            "implementation":sys.implementation.name,"word_bits":sys.maxsize.bit_length()+1,
            "byteorder":sys.byteorder,"uid":os.getuid(),"uname":list(os.uname()),
            "affinity":sorted(os.sched_getaffinity(0)),"nice":os.nice(0),
            "cpu":list(resource.getrlimit(resource.RLIMIT_CPU)),
            "as":list(resource.getrlimit(resource.RLIMIT_AS)),
            "fsize":list(resource.getrlimit(resource.RLIMIT_FSIZE)),
            "nproc":list(resource.getrlimit(resource.RLIMIT_NPROC)),
            "nofile":list(resource.getrlimit(resource.RLIMIT_NOFILE)),
            "isolated":sys.flags.isolated,"no_site":sys.flags.no_site,
            "dont_write_bytecode":bool(sys.dont_write_bytecode),
            "sys_profile_absent":sys.getprofile() is None,"sys_trace_absent":sys.gettrace() is None}


class Audit:
    def __init__(self,reads,writes,source_paths):
        self.reads = set(map(str,reads)); self.writes = set(map(str,writes))
        self.source_paths = set(map(str,source_paths))
        self.denials = []; self.read_events = self.write_events = self.exec_events = 0
    def deny(self,event,detail):
        if len(self.denials) < 32:
            self.denials.append({"event":event,"detail":str(detail)[:1024]})
        raise PermissionError("frozen integer task denied: " + event)
    def __call__(self,event,args):
        if event == "open":
            path,mode,flags = args
            if type(path) is int:
                return self.deny(event,"unbound fd open")
            path = os.path.abspath(os.fspath(path))
            writing = bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))
            if writing:
                if path not in self.writes: return self.deny(event,path)
                self.write_events += 1
            else:
                if path not in self.reads and path not in self.writes: return self.deny(event,path)
                self.read_events += 1
        elif event == "import":
            # All stdlib dependencies and their extension modules were loaded before the hook.
            if args[0] not in sys.modules:
                return self.deny(event,args[0])
        elif event == "compile":
            if len(args) < 2 or args[1] not in self.source_paths:
                return self.deny(event,args[1] if len(args)>1 else None)
        elif event == "exec":
            if args[0].co_filename not in self.source_paths:
                return self.deny(event,args[0].co_filename)
            self.exec_events += 1
        elif event.startswith(("subprocess.","socket.","ctypes.","mmap.")) or event in {
            "os.system","os.fork","os.forkpty","os.posix_spawn","os.exec","os.spawn",
            "os.remove","os.unlink","os.rename","os.rmdir","os.mkdir","os.link","os.symlink",
            "os.chmod","os.chown","os.truncate","sys.setprofile","sys.settrace"}:
            return self.deny(event,str(args)[:1024])


def main():
    require(len(sys.argv) == 3, "exact frozen worker argv")
    protocol_path, protocol_sha = sys.argv[1:]
    raw = Path(protocol_path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == protocol_sha, "actual frozen protocol SHA")
    p = json.loads(raw)
    require(p["scientific_key"] == KEY and p["status_at_freeze"] == "SOURCE_ONLY_ZERO_TARGET_EXECUTION",
            "new independent scientific key")
    require(p["limits"]["compile_all_calls"] == 2 and p["limits"]["states_per_arm"] == 319
            and p["limits"]["api_per_compile"] == 546766 and p["limits"]["vector_api"] == 106
            and p["limits"]["binding_api"] == 294, "exact reviewed finite operation caps")
    sources = {name:local_raw(pin) for name,pin in p["sources"].items()}
    require(sources["run_preimages.py"] == Path(__file__).read_bytes(), "executing exact pinned worker")
    before = profile()
    require(before == p["expected_child_profile"], "actual primary interpreter and enforced profile")
    started_wall, started_cpu = time.monotonic_ns(), time.process_time_ns()
    def budget():
        if time.monotonic_ns()-started_wall >= 60000000000:
            raise BudgetStop("worker 60-second wall budget")
        if time.process_time_ns()-started_cpu >= 45000000000:
            raise BudgetStop("worker45-second cooperative CPU budget")
    def alarm(_signum,_frame):
        raise BudgetStop("worker alarm60")
    signal.signal(signal.SIGALRM,alarm); signal.alarm(60)
    output = Path(p["scientific_output"])
    write_paths = [str(output/name) for name in p["file_limits"]]
    read_paths = [protocol_path] + [v["path"] for v in p["sources"].values()]
    read_paths += [v["path"] for v in p["inputs"].values()]
    audit = Audit(read_paths,write_paths,[v["path"] for v in p["sources"].values()])
    sys.addaudithook(audit)
    loaded = []
    def load(name):
        filename = name + ".py"
        require(name not in sys.modules and filename in sources, "one explicit original module load")
        module = types.ModuleType(name)
        module.__file__ = p["sources"][filename]["path"]
        sys.modules[name] = module
        exec(compile(sources[filename],module.__file__,"exec"),module.__dict__)
        loaded.append(filename)
        return module
    io = load("io_support")
    out = io.Evidence(output,p["file_limits"],p["limits"]["worker_output_bytes"],p["limits"]["terminal_reserve_bytes"])
    counters = collections.Counter()
    phases = []
    arms = {}
    vector_result = source_result = None
    arithmetical = {}
    compile_intents = compile_completed = 0
    failure = None
    ending_inputs = ending_sources = False
    wrappers = None
    phase = "initial"
    try:
        out.json("PROFILE_BEFORE.json",before)
        out.event({"event":"worker_started","scientific_key":KEY,"protocol_sha256":protocol_sha})
        rounding = load("exact_rounding")
        vectors = load("boundary_vectors")
        phase = "fixed32_boundary_vectors"
        c0,w0 = time.process_time_ns(),time.monotonic_ns()
        va = rounding.Arithmetic(106,budget)
        arithmetical[phase] = va
        out.event({"event":"before_fixed32","no_fixture_execution_at_preparation":True})
        def emit_vector(record):
            b = io.encoded(record)
            require(len(b) <= 16384,"one complete boundary vector record")
            out.append("BOUNDARY_VECTORS.jsonl",b)
        vector_result = vectors.run_vectors(va,emit_vector)
        out.seal("BOUNDARY_VECTORS.jsonl")
        vector_result["process_cpu_ns"] = time.process_time_ns()-c0
        vector_result["elapsed_wall_ns"] = time.monotonic_ns()-w0
        out.json("BOUNDARY_RESULT.json",vector_result)
        require(vector_result["all_passed"],"fixed boundary qualification must pass before actual input numerics")
        phases.append(phase)
        phase = "saved_metadata_provenance"
        c0,w0 = time.process_time_ns(),time.monotonic_ns()
        producer = load("provenance_binding")
        catalog = load("catalog_binding")
        outer = load("outer_binding")
        blobs,case,producer_receipt = producer.bind_producer_and_family(p,counters)
        inner_sets,masks,catalog_receipt = catalog.bind_qualified_safe_sets(p,blobs,counters)
        outer_sets,outer_receipt = outer.bind_outer(p,blobs,inner_sets,masks,counters)
        source_result = {"producer":producer_receipt,"catalog":catalog_receipt,"outer":outer_receipt,
                         "metadata_cpu_ns":time.process_time_ns()-c0,"metadata_wall_ns":time.monotonic_ns()-w0}
        phases.append(phase)
        phase = "294_original_Q_literal_bindings"
        c0,w0 = time.process_time_ns(),time.monotonic_ns()
        words = load("exact_input_words")
        ba = rounding.Arithmetic(294,budget)
        arithmetical[phase] = ba
        out.event({"event":"before_original_Q_literal_bindings","decimal_RN64_cap":294,"F32_integer_lifts":294})
        rows,q147,word_receipt = words.prepare_words(blobs,masks,ba,counters)
        source_result["word_identity"] = word_receipt
        source_result["numeric_binding_cpu_ns"] = time.process_time_ns()-c0
        source_result["numeric_binding_wall_ns"] = time.monotonic_ns()-w0
        source_result["binding_arithmetic"] = {"api":ba.total,"counts":dict(ba.counts),
            "max_numerator_bits":ba.max_numerator_bits,"max_denominator_bits":ba.max_denominator_bits}
        out.json("INPUT_BINDING.json",source_result)
        phases.append(phase)
        compiler = load("compile_preimage")
        measurement = load("measurement")
        wrappers = measurement.install(compiler)
        for label,allowed in (("inner403",inner_sets),("outer406",outer_sets)):
            phase = label
            budget()
            require(compile_intents < 2,"only two original compile_all entries")
            a = measurement.MeasuredArithmetic(546766,budget)
            arithmetical[label] = a
            row_counts = [0]*5
            complete_rows = 0
            def emit_state(record):
                nonlocal complete_rows
                require(record["state"] == complete_rows and record["allowed_actions"] == list(allowed[complete_rows])
                        and record["mask"] == masks[complete_rows], "same bound state/action identity at output")
                record = dict(record,arm=label,api_operations_after_row=a.total)
                encoded = io.encoded(record)
                require(len(encoded) <= 16384,"complete exact per-state record at most16KiB")
                part = complete_rows//64
                name = label + f"_states_{part:02d}.jsonl"
                out.append(name,encoded)
                row_counts[part] += 1
                complete_rows += 1
                if row_counts[part] == 64 or complete_rows == 319:
                    out.seal(name)
            out.event({"event":"before_compile_all","arm":label,"ordinal":compile_intents,
                       "states":319,"api_cap":546766,"no_candidate_queries":True})
            compile_intents += 1
            c0,w0 = time.process_time_ns(),time.monotonic_ns()
            result = compiler.compile_all(rows,q147,allowed,a,emit_state)
            result["process_cpu_ns_including_row_retention"] = time.process_time_ns()-c0
            result["elapsed_wall_ns_including_row_retention"] = time.monotonic_ns()-w0
            require(result["all_state_rows_complete"] is True and complete_rows == 319
                    and row_counts == [64,64,64,64,63] and a.total <= 546766,
                    "all319 completed and all five original result shards retained")
            result["stage_completed_counts"] = dict(a.stage_counts)
            result["stage_cpu_ns"] = dict(a.stage_cpu_ns)
            result["inclusive_timing_categories"] = ["fixed_Q_dot_inclusive","variable_inverse_inclusive"]
            result["timer_subcategories_not_additive_to_inclusive_totals"] = True
            result["row_shard_counts"] = row_counts
            result["allowed_members"] = sum(map(len,allowed))
            out.json(label+"_RESULT.json",result)
            arms[label] = result
            compile_completed += 1
            phases.append(label)
            out.event({"event":"compile_all_returned","arm":label,"states_retained":319,
                       "interval":result["interval"],"continuing_other_fixed_arm_even_if_empty":True})
        require(compile_intents == compile_completed == 2, "two and only two completed original compiles")
        phase = "complete_original_ending_byte_readback"
        for pin in p["inputs"].values():
            io.checked_file(pin); budget()
        ending_inputs = True
        for name,pin in p["sources"].items():
            require(io.checked_file(pin) == sources[name],"complete unchanged ending source bytes")
        ending_sources = True
        phases.append(phase)
        require(not audit.denials, "no denied unbudgeted activity")
    except BaseException as exc:
        failure = {"phase":phase,"type":type(exc).__name__,"message":str(exc)[:4096]}
    finally:
        signal.alarm(0)
        after = profile()
        guards = after == before and not audit.denials and ending_inputs and ending_sources
        succeeded = failure is None and guards and compile_intents == compile_completed == 2
        out.close_prefixes()
        result = {"schema":"hepta.exact-rounding-preimages.result.v1","scientific_key":KEY,
            "status":"COMPLETE_TWO_FIXED_ACTION_SET_PREIMAGES" if succeeded else "FAILED_OR_INCOMPLETE_PREFIX_RETAINED",
            "worker_passed":succeeded,"failure":failure,"completed_phases":phases,
            "compile_all_intents":compile_intents,"compile_all_completed":compile_completed,
            "boundary_result":vector_result,"source_binding_completed":source_result is not None and "word_identity" in source_result,
            "arms":arms,"counts":dict(counters),"arithmetic_stages":{name:{"api_operations":a.total,"counts":dict(a.counts),
                "max_numerator_bits":a.max_numerator_bits,"max_denominator_bits":a.max_denominator_bits,
                **({"stage_completed_counts":dict(a.stage_counts),"stage_cpu_ns":dict(a.stage_cpu_ns)} if hasattr(a,"stage_counts") else {})}
                for name,a in arithmetical.items()},
            "explicit_source_modules_loaded":loaded,"measurement_wrappers":wrappers,
            "audit":{"denials":audit.denials,"read_open_events":audit.read_events,"write_open_events":audit.write_events,
                     "module_exec_events":audit.exec_events,"OS_syscall_sandbox_claimed":False},
            "ending_input_bytes_verified":ending_inputs,"ending_source_bytes_verified":ending_sources,
            "profile_unchanged":after==before,"entry_ending_guards_passed":guards,
            "process_cpu_ns":time.process_time_ns()-started_cpu,"elapsed_wall_ns":time.monotonic_ns()-started_wall,
            "candidate_or_parameter_queries":0,"native_calls":0,"Actor_calls":0,"body_calls":0,"BFS_calls":0,
            "DP_calls":0,"gradient_or_training_calls":0,"new_deployment_candidate_selected":False,
            "integer_software_fixed_Q_readouts_are_new_arithmetic":True,
            "inner_nonempty_implies_F64_circuit_action_membership_only":True,
            "outer_nonempty_proves_value_feasibility":False,"Actor_NDU_or_production_qualified":False,
            "upstream_native_functional_gate_reexecuted":False,"machine_float_used_for_scientific_numbers":False,
            "caller_still_requires_independent_parent_terminal_and_complete_evidence":True,
            "poisoned_output_streams":dict(out.poisoned)}
        try:
            out.json("PROFILE_AFTER.json",after,terminal=True)
            out.json("RESULT.json",result,terminal=True)
            out.json("OUTPUT_MANIFEST.json",out.manifest(),terminal=True)
        except BaseException as exc:
            print(json.dumps({"scientific_key":KEY,"terminal_retention_failed":True,"error":type(exc).__name__+": "+str(exc)[:2048],
                              "worker_functional_state_before_retention":succeeded}),flush=True)
            return 1
        print(json.dumps({"scientific_key":KEY,"worker_passed":succeeded,"compile_all_intents":compile_intents,
                          "compile_all_completed":compile_completed,"failure":failure}),flush=True)
        return 0 if succeeded else 1


if __name__ == "__main__":
    raise SystemExit(main())
