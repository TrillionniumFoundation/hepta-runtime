"""One owned bounded child, including spawn/log-open/timeout failure accounting."""
import os
from pathlib import Path
import resource
import subprocess
import time
from contract import read, save, sha


def execute(command, directory, name, limits):
    directory = Path(directory)
    identity = directory.stat().st_dev, directory.stat().st_ino
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu, wall = time.process_time(), time.monotonic()
    claimed = False
    status = dict(completed=False, returncode=None, timeout=False, spawned=None,
                  automatic_retry=False, failure_type=None)
    def bounded():
        resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft"], limits["cpu_hard"]))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_size_bytes"],) * 2)
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    try:
        save(directory/(name+"_CLAIM.json"), dict(limits=limits, retry=False))
        claimed = True
        with (directory/(name+".stdout")).open("xb") as out, (directory/(name+".stderr")).open("xb") as err:
            # subprocess.run kills and waits its owned child on timeout. The fixed worker forks no children.
            result = subprocess.run(command, stdout=out, stderr=err, check=False,
                timeout=limits["wall"], preexec_fn=bounded)
            status.update(spawned=True, returncode=result.returncode, completed=result.returncode == 0)
    except subprocess.TimeoutExpired:
        status.update(timeout=True, spawned=True, failure_type="TimeoutExpired")
    except Exception as error:
        status.update(failure_type=type(error).__name__, failure_message_sha256=sha(str(error).encode()))
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        status.update(wall_seconds=time.monotonic()-wall, supervisor_cpu_seconds=time.process_time()-cpu,
            child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            child_maxrss_high_water_kib=after.ru_maxrss,
            maxrss_scope="Cumulative children high-water RSS; not an additive per-child measurement.",
            incomplete_model_cost_prefix_unknown=not status["completed"])
        if claimed and (directory.stat().st_dev, directory.stat().st_ino) == identity:
            for suffix in ("stdout", "stderr"):
                path = directory/(name+"."+suffix)
                if path.is_file():
                    status[suffix+"_bytes"] = path.stat().st_size
                    if path.stat().st_size <= 8 << 20:
                        status[suffix+"_sha256"] = sha(read(path))
            save(directory/(name+"_PROCESS.json"), status)
    return status
