import json
import os
from pathlib import Path
import resource
import signal
from bindings import IMAGES, pin, require, wire
from hepta.hia_agent_service import HIAAgentService
from qualification_backend import durable

def cpu():
    usage, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime + children.ru_utime + children.ru_stime

class OfficialBackend:
    def __init__(self, directory, configuration):
        self.root, self.configuration = Path(directory), configuration
        self.root.mkdir(exist_ok=True)
        (self.root / "cas").mkdir(exist_ok=True)
        self.process, self.leases, self.services = os.getpid(), {}, {}
        self.calls, self.patch_calls, self.crash_patch, self.short_output = 0, 0, 0, False
        self.cpu_limit = 120

    def record(self, **value):
        with (self.root / "events.private.jsonl").open("ab") as stream:
            stream.write(wire(dict(pid=os.getpid(), CPU_seconds=cpu(), **value)) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

    def put(self, body):
        reference = pin(body)
        path = self.root / "cas" / reference["sha256"]
        if path.exists():
            require(path.read_bytes() == body, "CAS_COLLISION")
        else:
            durable(path, body)
        return reference

    def read(self, reference):
        digest = reference["sha256"]
        require(type(digest) is str and len(digest) == 64 and all(character in "0123456789abcdef" for character in digest), "CAS_REFERENCE")
        body = (self.root / "cas" / digest).read_bytes()
        require(pin(body)["sha256"] == digest, "CAS_INTEGRITY")
        return body

    def grant(self):
        require(not self.leases, "ALREADY_ADMITTED")
        for role in ("ray", "affine"):
            self.services[role] = HIAAgentService(str(Path(self.configuration[role + "_admission"]) / "hia-state"), artifact_roots=(str(self.root),))
        for name, adoption in self.configuration["adoptions"].items():
            role = "ray" if name == "patch" else "affine"
            lease = self.services[role].acquire_slot(adoption["target_slot"])
            self.leases[name] = lease
            self.record(event="lease_acquired", name=name, role=role, lease=lease)
            require(lease["artifact"] == adoption["active_artifact"] and lease["artifact"]["sha256"] == IMAGES[name] and lease["generation"] == "1", "ADMISSION_IDENTITY")
        return self.leases["patch"]

    def valid(self, lease):
        return self.process == os.getpid() and len(self.leases) == 3 and wire(lease) == wire(self.leases["patch"])

    def invoke(self, lease, function, arguments):
        require(cpu() + 5 < self.cpu_limit, "CPU_RESERVE_EXHAUSTED")
        name = next((name for name, current in self.leases.items() if wire(current) == wire(lease)), None)
        require(self.process == os.getpid() and name is not None and len(self.leases) == 3, "FRESH_LEASE_REQUIRED")
        self.calls += 1
        self.patch_calls += name == "patch"
        actual = json.loads(wire(arguments))
        if name == "patch" and self.short_output:
            actual[1]["byte_length"] -= 1
        self.record(event="native_enter", name=name, call=self.calls, function=function, requested=pin(wire(arguments)), actual=pin(wire(actual)))
        service = self.services["ray" if name == "patch" else "affine"]
        result = service.invoke_lease(lease, function, actual)
        require(result.get("termination_confirmed") is True and result.get("artifact") == lease["artifact"] and result.get("generation") == lease["generation"], "NATIVE_IDENTITY")
        for buffer in result.get("buffers", []):
            data = service.store.get(buffer["artifact"])[0]
            require(self.put(data)["sha256"] == buffer["artifact"]["sha256"], "NATIVE_CAPTURE")
        self.record(event="native_complete", name=name, call=self.calls, function=function, result=result)
        if name == "patch" and self.patch_calls == self.crash_patch:
            self.record(event="planned_SIGKILL_after_durable_native_output")
            os.kill(os.getpid(), signal.SIGKILL)
        return result

    def call(self, name, function, raw, extent, status=0):
        lease = self.leases[name]
        result = self.invoke(lease, function, [dict(bytes_hex=raw.hex()), dict(byte_length=extent, fill_byte=165)])
        buffers = result.get("buffers", [])
        require([(entry.get("argument"), entry.get("kind")) for entry in buffers] == [(0, "readbuf"), (1, "mutbuf")], "NATIVE_BUFFERS")
        source, output = (self.read(entry["artifact"]) for entry in buffers)
        require(source == raw and len(output) == extent and result.get("status") == "returned" and result.get("values") == [status], "NATIVE_RESULT")
        require(status == 0 or output == b"\xa5" * extent, "NATIVE_ATOMIC_REFUSAL")
        return output, result

    def close(self):
        for name, lease in list(self.leases.items()):
            role = "ray" if name == "patch" else "affine"
            result = self.services[role].release_slot(lease)
            require(result["released"] is True, "LEASE_RELEASE")
            self.record(event="lease_released", name=name, lease=lease, result=result)
            del self.leases[name]
        for service in self.services.values():
            service.close()
        self.services.clear()
