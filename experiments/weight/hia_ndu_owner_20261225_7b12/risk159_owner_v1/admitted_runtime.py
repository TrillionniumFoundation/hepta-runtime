# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Harness using unchanged official worker, admission and owned buffers."""
from parameter_contract import pin
from service_worker import Worker
from hepta.hia_agent_contract import installation_manifest
from hepta.hia_agent_service import HIAAgentService
from tools.hia_agent_native_qualification import Session, ToolClient


class Runtime:
    def __init__(self, compiler, private_output, inputs, save):
        self.installation = installation_manifest()
        self.worker = Worker(compiler.resolve(), private_output, inputs, self.installation)
        self.client = ToolClient(self.worker.call)
        self.inputs, self.save = inputs, save
        self.adoptions, self.admission_native_completed = {}, 0
        self.service, self.session = None, None
        self.attempts, self.reads, self.unavailable = 0, 0, False
        self.functions, self.leases = {}, []
        self.admission_may_be_in_flight = False

    def admit(self, label, source, target, cases):
        session = Session(self.client, prefix="wsp-risk159-1225/"+label)
        session.freeze({"schema":"hepta.hia.agent.workload.v2",
            "foreign_buffer_exports":[{"function":target,"max_buffer_bytes":155712}],
            "cases":[{"function":target,
                "arguments":[{"bytes_hex":raw.hex()},{"byte_length":extent,"fill_byte":165}],
                "expected":{"status":"returned","values":[0]}} for raw,extent in cases],
            "warmup_iterations":0,"repetitions":1})
        base = session.import_program(source, format="hia-asm.v1")
        candidate = session.import_program(source, format="hia-asm.v1")
        verified = session.verify(candidate)
        base_build = session.emit(base)
        build = session.emit(candidate, receipts=[verified["verification_receipt"]])
        encoding = session.encoding(candidate, build)
        assert encoding["checks"][0]["status"] == "proved"
        receipts = [verified["verification_receipt"],encoding["verification_receipt"]]
        self.admission_may_be_in_flight = True
        evaluated = session.evaluate(base_build, build, receipts=receipts)
        assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"]
        self.admission_native_completed += 2*len(cases)
        self.admission_may_be_in_flight = False
        slot = "wsp-risk159-20261225/62649/"+label
        adopted = self.client.result("hia_adopt", session.arguments(target_slot=slot,
            expected_current={"generation":"0","epoch":"0"},candidate_artifact=build["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=receipts))
        self.adoptions[label] = dict(source=pin(source.encode()),native_artifact=build["native_artifact"],
            planned_cases=len(cases),evaluation_receipt=evaluated["evaluation_receipt"],adopted=adopted)
        self.session = session
        return slot

    def open_service(self, slots):
        self.service = HIAAgentService(str(self.worker.state),artifact_roots=(str(self.inputs),))
        for slot in slots:
            self.leases.append(self.service.acquire_slot(slot))
        return tuple(self.leases)

    def capture(self, name, value):
        path = self.inputs/name
        self.save(path, value)
        return self.client.result("hia_artifact",self.session.arguments(context=False,
            artifact_profile=self.session.profiles["artifact"],source={"kind":"path","path":str(path),
            "expected_sha256":pin(path.read_bytes())["sha256"],"max_bytes":1048576}))["artifact"]

    def read(self, ref):
        if self.unavailable:
            raise RuntimeError("cold replay must not read artifact backend")
        self.reads += 1
        return self.service.store.get(ref)[0]

    def invoke(self, lease, function, arguments):
        if self.unavailable:
            raise RuntimeError("cold replay must not execute native code")
        self.attempts += 1
        self.functions[function] = self.functions.get(function,0)+1
        return self.service.invoke_lease(lease,function,arguments)

    def release_all(self):
        for lease in self.leases[:]:
            assert self.service.release_slot(lease)["released"] is True
            self.leases.remove(lease)

    def close(self):
        if self.service is not None:
            self.service.close()
