"""Official pinned worker adapter extracted from Runtime owner-v2 qualification."""
import json,subprocess,sys,time
from hashlib import sha256
from pathlib import Path
from wsp_parameter_owner import wire
def save(path,value):
 raw=value if isinstance(value,bytes) else wire(value)+b"\n"
 with path.open("xb") as stream:stream.write(raw)
def require(ok,message):
 if not ok:raise AssertionError(message)
class Worker:
    def __init__(self, root, output, inputs, identities):
        self.root, self.output, self.inputs = root, output, inputs
        self.state = output / "hia-state"
        self.identities = identities
        self.sequence = 0
        self.profile_sha256 = sha256(wire({"state_root": str(self.state),
            "artifact_roots": [str(inputs)], "installation": identities})).hexdigest()

    def call(self, tool, arguments):
        self.sequence += 1
        envelope = {"schema": "hia-agent-worker-request-v1", "tool": tool,
            "arguments": arguments, "profile_sha256": self.profile_sha256,
            "catalog_sha256": self.identities["catalog_sha256"]}
        envelope["request_sha256"] = sha256(wire(envelope)).hexdigest()
        prefix = self.output / ("worker-%04d" % self.sequence)
        save(prefix.with_suffix(".request.json"), envelope)
        command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--state-root", str(self.state), "--artifact-root", str(self.inputs), "--request-json-stdin"]
        for name in ("worker", "backend", "catalog"):
            command += ["--expected-" + name + "-sha256", self.identities[name + "_sha256"]]
        started = time.monotonic_ns()
        p = subprocess.run(command, cwd=self.root, input=wire(envelope), capture_output=True, timeout=90)
        save(prefix.with_suffix(".stdout.json"), p.stdout)
        save(prefix.with_suffix(".stderr.log"), p.stderr)
        save(prefix.with_suffix(".process.json"), {"returncode": p.returncode,
             "wall_ns": time.monotonic_ns()-started, "request_sha256": envelope["request_sha256"]})
        require(p.returncode == 0, "pinned worker failed: " + p.stderr.decode(errors="replace")[:2000])
        report = json.loads(p.stdout)
        require(report.get("schema") == "hia-agent-worker-report-v1" and report.get("complete") is True,
                "worker report is incomplete")
        for field in ("tool", "request_sha256", "profile_sha256", "catalog_sha256"):
            require(report.get(field) == envelope[field], "worker correlation mismatch: " + field)
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            require(report.get(field) == self.identities[field], "worker installation changed: " + field)
        return report["response"]


