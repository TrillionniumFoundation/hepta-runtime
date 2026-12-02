"""One native solve of authenticated V3 halfspaces; original policy gates remain external."""
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import subprocess
import time
import numpy as np

class NativeCore:
    def __init__(self, wrapped, binary, binary_sha, directory, state, reference, reference_sha):
        self.core, self.binary, self.binary_sha = wrapped, Path(binary), binary_sha
        self.directory, self.state = Path(directory), state
        self.reference, self.reference_sha = Path(reference), reference_sha
        self.called = False

    def __getattr__(self, name):
        return getattr(self.core, name)

    def solve_dual(self, matrix, rhs, work, budget):
        if self.called:
            raise RuntimeError("one native solve per owned parent; no retry")
        self.called = True
        budget()
        if hashlib.sha256(self.binary.read_bytes()).hexdigest() != self.binary_sha:
            raise ValueError("qualified native binary changed")
        if hashlib.sha256(self.reference.read_bytes()).hexdigest() != self.reference_sha:
            raise ValueError("previous Python V3 dual artifact changed")
        a = np.ascontiguousarray(matrix, dtype="<f8")
        b = np.ascontiguousarray(rhs, dtype="<f8")
        with np.load(self.reference, allow_pickle=False) as archive:
            reference = np.array(archive["delta"], dtype="<f8", copy=True).reshape(-1)
        if reference.shape != (a.shape[1],) or not np.isfinite(reference).all():
            raise ValueError("fixed previous delta profile")
        paths = [self.directory / name for name in ("NATIVE_A.f64","NATIVE_B.f64","NATIVE_OUTPUT.json")]
        hashes = []
        for path, array in zip(paths, (a,b)):
            with path.open("xb") as handle:
                handle.write(memoryview(array))
                handle.flush()
                os.fsync(handle.fileno())
            hashes.append(hashlib.sha256(memoryview(array)).hexdigest())
        budget()
        remaining = 120.0 - (time.process_time() - self.state["cpu_start"])
        if remaining <= 0:
            raise TimeoutError("no native budget remains")
        def limits():
            # This is an offline single-thread experiment owner, not the MCP sandbox.
            cpu = max(1, math.ceil(remaining))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
            resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        started = time.monotonic()
        work["native_child_attempts"] = 1
        process = None
        stdout_path, stderr_path = self.directory/"NATIVE_STDOUT", self.directory/"NATIVE_STDERR"
        try:
            with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
                process = subprocess.run(
                [str(self.binary), str(paths[0]), str(paths[1]), str(paths[2]),
                 str(a.shape[0]), str(a.shape[1]), *hashes],
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                env={"LANG":"C","LC_ALL":"C"}, timeout=min(125.0, remaining + 5),
                preexec_fn=limits, check=False)
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            child_cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
            # The original parent's budget then includes all native child CPU.
            self.state["cpu_start"] -= child_cpu
            self.state["native_child_cpu_seconds"] = child_cpu
            work["native_process"] = dict(child_cpu_seconds=child_cpu,
                wall_seconds=time.monotonic()-started,
                returncode=None if process is None else process.returncode,
                completed=process is not None, retries=0,
                hard_cpu_soft_seconds=max(1,math.ceil(remaining)),
                hard_address_space_bytes=2<<30)
        budget()
        if process is None:
            raise RuntimeError("native process did not return")
        stdout_size, stderr_size = stdout_path.stat().st_size, stderr_path.stat().st_size
        work["native_process"].update(stdout_bytes=stdout_size,stderr_bytes=stderr_size)
        if stdout_size > 65536 or stderr_size > 65536:
            raise ValueError("native console exceeded declared cap")
        work["native_process"]["stderr_sha256"] = hashlib.sha256(stderr_path.read_bytes()).hexdigest()
        if not paths[2].is_file() or paths[2].stat().st_size > 32 << 20:
            raise ValueError("missing or oversized native output")
        raw = paths[2].read_bytes()
        work["native_output_sha256"] = hashlib.sha256(raw).hexdigest()
        report = json.loads(raw, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        work["native_complete_ledger"] = report
        if process.returncode != 0 or report["status"] != "NUMERICAL_QP_ONLY":
            raise ArithmeticError("native worker abstained; original is retained")
        if report["matrix_sha256"] != hashes[0] or report["rhs_sha256"] != hashes[1]:
            raise ValueError("native output input binding")
        if report["policy_and_exact_radius_validated"] is not False:
            raise ValueError("native result exceeded its authority")
        x = np.asarray(report["solution"]["point"], dtype=float)
        multipliers = np.asarray(report["solution"]["multipliers"], dtype=float)
        if (x.shape != reference.shape or multipliers.shape != b.shape
                or not np.isfinite(x).all() or not np.isfinite(multipliers).all()
                or np.any(multipliers < 0)):
            raise ValueError("finite native primal/dual profile")
        work["native_independent_kkt_matvecs"] = 2
        work["native_independent_kkt_scalar_products"] = 2*a.size + len(b) + len(x)
        residual = b - a @ x
        reconstructed = a.T @ multipliers
        primal = float(x @ x)/2
        gap = 2*primal - float(b @ multipliers)
        stationarity = float(np.linalg.norm(x-reconstructed))
        violation = max(0.0, float(np.max(residual)))
        error = float(np.linalg.norm(x-reference))
        reference_norm = float(np.linalg.norm(reference))
        max_error = float(np.max(np.abs(x-reference)))
        values = [primal,gap,stationarity,violation,error,reference_norm,max_error]
        if not all(math.isfinite(v) for v in values):
            raise ArithmeticError("nonfinite independent native check")
        parity = max_error <= 1e-10 and error <= 1e-12 + 1e-7*reference_norm
        work["native_reference_comparison"] = dict(max_abs=max_error,l2_error=error,
            reference_l2=reference_norm,pass_frozen_tolerance=parity,
            stationarity_l2=stationarity,maximum_violation=violation,primal=primal,gap=gap)
        if violation > 1e-10 or abs(gap) > 1e-9*(1+primal) or stationarity > 1e-10*(1+math.sqrt(2*primal)):
            raise ArithmeticError("independent unchanged numerical KKT gate failed")
        if not parity:
            raise ArithmeticError("frozen native numerical parity gate failed")
        budget()
        for key, value in report["work"]["counts"].items():
            if not isinstance(value,int) or value < 0:
                raise ValueError("invalid native work counter")
            self.core.charge(work,key,value)
        return x,multipliers,dict(converged=True,trace=report["work"]["trace"],
            native_output_sha256=work["native_output_sha256"],
            optimality_scope="numerical native affine QP; independent policy gate still required")
