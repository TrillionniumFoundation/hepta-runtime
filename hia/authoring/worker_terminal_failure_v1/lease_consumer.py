# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prospective private terminal-policy to installed-release-journal transport.

This experimental caller holds original pre-spawn directory and cgroup custody.
The two HIA images decide terminal eligibility and the ledger transition. The
foreign substrate captures bytes, publishes a durable proof and performs that
transition. It does not select a Worker, launch one, recover an intent, clean a
unit, remove an installation, or reinterpret any existing success consumer.
"""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import sys
import time

import protocol as p

PROOF_SCHEMA="hepta.runtime.experimental-terminal-lease-proof.v1"
RESULT_SCHEMA="hepta.runtime.experimental-terminal-lease-result.v1"
OWNER_SCHEMA="hepta.runtime.experimental-terminal-lease-owner.v1"
SOURCE_PINS={
    "src/mcp/runtime/hia_release_terminal.py":
        "8c4ac37d7b18b53d1b84fb5dc9ec9b444e2bb4919c3ef858267f269b144acd78",
    "src/mcp/runtime/hia_release_ledger_transport.py":
        "8a2f5416d235230f5ee3f08c8b32e51d2b899b6483ec0485b291c08b895d630c",
    "src/mcp/runtime/jobs.rs":
        "f14702433010512a1476460d02c94c094f6f104d68f1dca8174c267555c16548",
}
SELECTION_FIELDS={"config_path","config_sha256","config_json"}
OWNER_FIELDS={"schema","job_id","owner_key","request_digest","subject_sha256",
    "collection_sha256","inventory_sha256","authority_sha256","lease_sha256",
    "job_sha256","ledger_config_sha256"}
REQUEST_FIELDS=(OWNER_FIELDS-{"schema","owner_key"})|{
    "schema","case","unit","description","launch_nonce","profile","observer_pid",
    "observer_start_ticks","policy_source_sha256","image_sha256"}
PROOF_FILE="worker-release-terminal-failure.json"
LOCK_FILE="worker-release-terminal-failure.lock"

def require(ok,message):
    if not ok:
        raise ValueError("prospective original lease: "+message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

class ProspectiveLeaseConsumer:
    """One live observer incarnation; no post-launch construction or FD recovery."""

    def __init__(self,runtime,directory,selection,terminal_policy):
        require(sys.platform=="linux" and os.uname().machine=="x86_64"
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "fixed isolated Linux x86-64 interpreter required")
        require(type(selection) is dict and set(selection)==SELECTION_FIELDS,
            "closed preselected ledger capture required")
        self.creator=os.getpid()
        self.creator_ticks=p.ticks(self.creator)
        self.policy=terminal_policy
        self.inputs=terminal_policy.loader.Inputs()
        self.pin=None
        self.origin_raw=None
        self.job=None
        self.closed=False
        self.selection=dict(selection)
        self.directory=Path(directory)
        try:
            sources={}
            for path,pin in SOURCE_PINS.items():
                raw=self.inputs.read(Path(runtime)/path)
                require(sha(raw)==pin,"fixed existing capture source differs: "+path)
                sources[path]=raw
            jobs=sources["src/mcp/runtime/jobs.rs"].decode()
            anchor='pub(super) const PRIVATE_DIRECTORY_CODE: &str = r#"'
            require(jobs.count(anchor)==1,"original directory owner source is unavailable")
            directory_code=jobs.split(anchor,1)[1].split('"#;',1)[0]
            scope={"__name__":"hia_prospective_original_capture",
                "DIRECTORY_SOURCE":directory_code,
                "CAPTURE_SOURCE":sources["src/mcp/runtime/hia_release_ledger_transport.py"].decode()}
            exec(compile(sources["src/mcp/runtime/hia_release_terminal.py"],
                "<captured-runtime:original-terminal>", "exec",dont_inherit=True,optimize=0),scope)
            # Only the reusable I/O owner has an independent experiment member.
            # The existing successful consumer source and route are unchanged.
            scope["PROOF_FILE"]=PROOF_FILE
            scope["LOCK_FILE"]=LOCK_FILE
            self.scope=scope
            self.job=scope["OriginalJob"]({"job_dir":str(self.directory)},time.monotonic()+15)
            self.job.acquire()
            self.owner_raw=self.job.read("owner.json",16384)
            self.request_raw=self.job.read("request.json",1<<20)
            self.owner=p.decode(self.owner_raw)
            self.request=p.decode(self.request_raw)
            require(type(self.owner) is dict and set(self.owner)==OWNER_FIELDS
                and self.owner["schema"]==OWNER_SCHEMA and p.canonical(self.owner)==self.owner_raw,
                "complete original prospective owner differs")
            require(type(self.request) is dict and set(self.request)==REQUEST_FIELDS
                and self.request["schema"]=="hepta.runtime.experimental-terminal-request.v1"
                and p.canonical(self.request)==self.request_raw,
                "complete original prospective request differs")
            for key in OWNER_FIELDS-{"schema","owner_key"}:
                require(self.request[key]==self.owner[key],"original owner/request differs: "+key)
            require(self.request["ledger_config_sha256"]==self.selection["config_sha256"],
                "ledger selection was not bound before launch")
            require(self.request["policy_source_sha256"]==terminal_policy.pin
                and self.request["image_sha256"]==terminal_policy.row["image_sha256"],
                "terminal HIA selection was not bound before launch")
            require(self.request["observer_pid"]==self.creator
                and self.request["observer_start_ticks"]==self.creator_ticks,
                "original observer incarnation differs")
            self.bindings={key:self.owner[key] for key in
                ("owner_key","job_id","request_digest","subject_sha256","collection_sha256",
                 "inventory_sha256","authority_sha256","lease_sha256","job_sha256")}
            self.bindings.update(owner_sha256=sha(self.owner_raw),job_dir=str(self.directory),
                unit=self.request["unit"].removesuffix(".service"))
            self.query={"schema":scope["REQUEST_SCHEMA"],"bindings":self.bindings,
                **self.selection,"timeout_seconds":15}
            scope["validate_query"](self.query)
            for name in ("origin.json","exit.json","exit.witness.json","retain.receipt.bin",PROOF_FILE):
                require(self.job.read(name,32768,missing=True) is None,
                    "this observer must be constructed before the original launch")
            with self._journal() as (_,_,journal,lp,guard):
                observed=journal.observe()
                require(observed["intent"] is None,"original journal intent is pending")
                snapshot=lp.snapshot(observed["state"])
                row=self._row(snapshot)
                require(row["state"]==lp.BOUND and row["receipt"]=="0"*64,
                    "a fresh complete original bound lease is required before launch")
                self.initial_state=observed["state"]
                self.initial_row=dict(row)
                guard()
            self._check()
        except BaseException:
            self.close()
            raise

    def _check(self):
        require(not self.closed and os.getpid()==self.creator
            and p.ticks(os.getpid())==self.creator_ticks,"original observer is closed or replaced")
        self.inputs.recheck()
        self.policy.inputs.recheck()
        self.job.check()
        require(self.job.read("owner.json",16384)==self.owner_raw
            and self.job.read("request.json",1<<20)==self.request_raw,
            "complete original owner or request bytes changed")

    def _row(self,snapshot):
        row=next((v for v in snapshot["leases"]
                  if v["lease"]==self.bindings["lease_sha256"]),None)
        require(row is not None and row["body"]==self.bindings["request_digest"]
            and row["job"]==self.bindings["job_sha256"],
            "complete original lease/body/job differs")
        return row

    @contextmanager
    def _journal(self):
        deadline=self.job.deadline
        with self.scope["captured_sources"](self.query,self.bindings,deadline) as (
                config,subject,image,modules,guard):
            lp=modules["hepta.hia_installed_release_ledger_protocol"]
            native=modules["hepta.hia_installed_release_ledger_native"].NativeInstalledReleaseLedger(
                image,config["policy_image"]["sha256"],config["policy_source"]["sha256"])
            Journal=modules["hepta.hia_installed_release_journal"].InstalledReleaseJournal
            with Journal(config["journal_root"],subject,config["authority_sha256"],native,create=False) as journal:
                guard()
                yield config,modules,journal,lp,guard
                guard()
                self._check()

    def attach_original_pin(self,pin):
        self.job.deadline=time.monotonic()+15
        self._check()
        require(self.pin is None and type(pin) is p.CgroupPin,"one original live pin is required")
        pin.check()
        original=self.job.read("origin.json",16384)
        require(p.canonical(pin.record)==original,"pin was not acquired from the complete original origin")
        require(self.job.read("exit.json",1<<20,missing=True) is None,
            "original live pin must precede original child completion")
        self.pin=pin
        self.origin_raw=original

    def _validate_proof(self,raw,fresh_wire,fresh_receipt,facts):
        value=p.decode(raw)
        require(type(value) is dict and set(value)=={"schema","bindings","config_sha256",
            "terminal_source_sha256","terminal_image_sha256","terminal_request_hex",
            "native_result_hex","observations"} and p.canonical(value)==raw
            and value["schema"]==PROOF_SCHEMA and value["bindings"]==self.bindings
            and value["config_sha256"]==self.selection["config_sha256"]
            and value["terminal_source_sha256"]==self.policy.pin
            and value["terminal_image_sha256"]==self.policy.row["image_sha256"],
            "durable complete original native proof differs")
        old_wire=bytes.fromhex(value["terminal_request_hex"])
        old_receipt=bytes.fromhex(value["native_result_hex"])
        require(len(old_wire)==p.REQUEST_BYTES and old_wire[256:704]==fresh_wire[256:704]
            and old_receipt==fresh_receipt,"original full binding or native receipt differs")
        returned,replayed=self.policy.once(old_wire)
        require(returned==256 and replayed==old_receipt,
            "durable proof does not reproduce the actual HIA decision")
        require(value["observations"]["input_sha256"]==sha(old_wire)
            and value["observations"]["private_evidence_sha256"]==facts["private_evidence_sha256"],
            "durable proof private bytes differ")
        return value

    def consume(self):
        self.job.deadline=time.monotonic()+15
        self._check()
        require(self.pin is not None,"original live cgroup custody was never attached")
        self.pin.check()
        require(self.job.read("origin.json",16384)==self.origin_raw,
            "complete original pre-spawn origin changed")
        prior=self.job.read("retain.receipt.bin",256)
        wire,facts=p.packet(self.directory,2,self.policy.pin,prior,self.pin)
        returned,receipt=self.policy.once(wire)
        require(returned==256,"native terminal ABI refused")
        decision=p.result(receipt)
        require(decision["version"]==1 and decision["status"]==0
            and decision["action"]==2 and decision["operation"]==2
            and decision["outcome"] in (1,2,3) and decision["authority_flags"]==[0,0]
            and decision["bindings_sha256"]==wire[256:288].hex()
            and decision["request_digest"]==self.bindings["request_digest"]
            and decision["lease_sha256"]==self.bindings["lease_sha256"]
            and decision["policy_source_sha256"]==self.policy.pin,
            "HIA terminal eligibility refused: "+str(decision["status"]))
        self._check()
        self.pin.check()
        with self._journal() as (config,modules,journal,lp,guard):
            observed=journal.observe()
            require(observed["intent"] is None,"original journal intent remains pending; no recovery")
            row=self._row(lp.snapshot(observed["state"]))
            require(row["state"] in (lp.BOUND,lp.FENCED,lp.RELEASED),
                "original lease is not a terminal candidate")
            proof_raw=self.job.read(PROOF_FILE,32768,missing=True)
            if proof_raw is None:
                require(row["state"]!=lp.RELEASED,"released original lease lost its durable proof")
                proof={"schema":PROOF_SCHEMA,"bindings":self.bindings,
                    "config_sha256":self.selection["config_sha256"],
                    "terminal_source_sha256":self.policy.pin,
                    "terminal_image_sha256":self.policy.row["image_sha256"],
                    "terminal_request_hex":wire.hex(),"native_result_hex":receipt.hex(),
                    "observations":facts}
                proof_raw=p.canonical(proof)
                require(len(proof_raw)<=32768,"complete proof exceeded its fixed bound")
                self._validate_proof(proof_raw,wire,receipt,facts)
                self.job.publish_proof(proof_raw)
            else:
                self._validate_proof(proof_raw,wire,receipt,facts)
            changed=False
            if row["state"]==lp.RELEASED:
                require(row["receipt"]==sha(proof_raw),"released original lease receipt differs")
            else:
                guard()
                self._check()
                self.pin.check()
                # The original snapshot was collected in this operation, not
                # reconstructed from a receipt after restart or a different boot.
                end=int.from_bytes(wire[232:240],"little")
                require(0<=time.monotonic_ns()-end<=15_000_000_000,
                    "fresh native observation exceeded the original helper budget")
                committed=journal.apply_observed(lp.RELEASE,
                    lease=lp.digest_bytes(self.bindings["lease_sha256"]),
                    body=lp.digest_bytes(self.bindings["request_digest"]),
                    job=lp.digest_bytes(self.bindings["job_sha256"]),
                    receipt=lp.digest_bytes(sha(proof_raw)),flags=7)
                require(not committed.recovered_original_update,"unexpected journal recovery")
                changed=committed.changed
            guard()
            final=journal.observe()
            require(final["intent"] is None,"original release publication is unconfirmed")
            snapshot=lp.snapshot(final["state"])
            row=self._row(snapshot)
            require(row["state"]==lp.RELEASED and row["receipt"]==sha(proof_raw)
                and self.job.read(PROOF_FILE,32768)==proof_raw,
                "native ledger did not preserve the exact durable original proof")
            self._check()
            result={"schema":RESULT_SCHEMA,"status":"RELEASED","bindings":self.bindings,
                "changed":changed,"sequence":snapshot["sequence"],"phase":snapshot["phase"],
                "current_reference":snapshot["current_reference"],
                "rollback_reference":snapshot["rollback_reference"],
                "retained_lease":row,"state_sha256":sha(final["state"]),
                "proof_sha256":sha(proof_raw),"terminal_decision":decision,
                "config_sha256":self.selection["config_sha256"],
                "ledger_source_sha256":config["policy_source"]["sha256"],
                "ledger_image_sha256":config["policy_image"]["sha256"],
                "module_sha256":{name:value["sha256"] for name,value in config["modules"].items()},
                "native_terminal_policy":True,"native_ledger_policy":True,
                "captured_sources_rechecked":True,"pending_intent":False,
                "automatic_recovery":False,"default_route_enabled":False,
                "installed_production_lease_consumed":False,
                "worker_business_executed":False,"process_launch_authorized":False,
                "unit_cleanup_authorized":False,"installed_release_deletion_authorized":False,
                "business_effect_success_claimed":False,"cross_boot_qualified":False,
                "observer_restart_qualified":False}
        return result

    def close(self):
        if not self.closed:
            self.closed=True
            if self.job is not None:
                self.job.close()
            # Descriptor ownership belongs to the original observer, which
            # must retain it through its own separately admitted unit cleanup.
