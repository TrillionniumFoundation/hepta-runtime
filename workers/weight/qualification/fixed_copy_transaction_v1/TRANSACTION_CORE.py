"""Durable fixed-copy patch/quality transaction checks; no execution backend.

The caller is the administrator-bound qualification controller. This module
never chooses a candidate, invokes a model, infers UNKNOWN outcomes, or grants
authority from a supplied path. Its receipts bind the exact observed byte flow.
"""
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import struct


class UnknownOriginal(RuntimeError):
    """The original identity remains fenced until read-only evidence resolves it."""


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pin(raw):
    check(type(raw) is bytes, "byte identity requires bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def equal(a, b):
    return canonical(a) == canonical(b)


def decode(raw):
    def unique(rows):
        out = {}
        for key, value in rows:
            check(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def read_regular(path, limit=4*1024*1024):
    path = Path(path)
    check(path.is_absolute() and path.resolve(strict=True) == path,
          "ordinary canonical private path required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
              and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
              and before.st_size <= limit, "invalid ordinary bound file")
        raw = stream.read(limit+1)
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    check(identity(before) == identity(after) and len(raw) == before.st_size,
          "bound file changed while reading")
    return raw


def create(path, raw):
    """Publish one immutable record only after its complete bytes are durable."""
    path = Path(path)
    check(type(raw) is bytes and len(raw) <= 4*1024*1024, "bounded immutable record")
    parent = path.parent
    check(parent.is_absolute() and parent.resolve(strict=True) == parent,
          "private publication parent differs")
    info = parent.stat()
    check(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
          "publication parent must be private")
    temporary = parent / ("."+path.name+".preparing-"+str(os.getpid()))
    fd = os.open(temporary, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        parent_fd = os.open(parent, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return pin(raw)


def persist(path, value):
    raw = value if type(value) is bytes else canonical(value)+b"\n"
    return create(path, raw)


class Journal:
    """Private immutable intents/done records under a single nonblocking lock.

    Existing unfinished intents return False from begin. The backend may only
    observe that original request; begin never authorizes a retransmission.
    """
    def __init__(self, directory, binding, *, fresh):
        self.root = Path(directory)
        if fresh:
            self.root.mkdir(mode=0o700, exist_ok=False)
        check(self.root.resolve(strict=True) == self.root, "journal symlink")
        info = self.root.stat()
        check(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "journal authority")
        flags = os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW
        if fresh:
            flags |= os.O_CREAT|os.O_EXCL
        self.fd = os.open(self.root/"transaction.lock", flags, 0o600)
        try:
            lock_info=os.fstat(self.fd)
            check(stat.S_ISREG(lock_info.st_mode) and lock_info.st_uid==os.geteuid()
                  and not lock_info.st_mode & 0o077,"private lock identity differs")
            fcntl.flock(self.fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.binding = decode(canonical(binding))
            if fresh:
                self.write("transaction", self.binding)
            else:
                check(equal(self.read("transaction"), self.binding), "transaction binding changed")
        except BaseException:
            os.close(self.fd);self.fd=None
            raise

    def close(self):
        if self.fd is not None:
            fd,self.fd = self.fd,None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _name(self, name):
        check(type(name) is str and 1 <= len(name) <= 100
              and all(c in "abcdefghijklmnopqrstuvwxyz0123456789._-" for c in name),
              "invalid journal key")
        return self.root/(name+".json")

    def read(self, name, *, optional=False):
        path = self._name(name)
        try:
            raw = read_regular(path)
        except FileNotFoundError:
            if optional:
                return None
            raise
        value = decode(raw)
        check(type(value) is dict and set(value) == {"sha256","payload"}
              and value["sha256"] == digest(value["payload"]), "journal envelope changed")
        return value["payload"]

    def write(self, name, value):
        return persist(self._name(name), {"sha256":digest(value),"payload":value})

    def ref(self, name):
        return pin(read_regular(self._name(name)))

    def begin(self, name, request, dependencies):
        wanted = {"transaction_sha256":digest(self.binding), "request":request,
                  "dependencies":dependencies}
        for key,identity in dependencies.items():
            check(self.ref(key) == identity, "prerequisite receipt changed")
        old = self.read(name+".intent", optional=True)
        done = self.read(name+".done", optional=True)
        if old is not None:
            check(equal(old,wanted), "same journal key changed content")
            if done is not None:
                check(done["intent_sha256"] == digest(old), "receipt changed original intent")
            return False
        check(done is None, "completion without original intent")
        for path in self.root.glob("*.intent.json"):
            key = path.name[:-len(".intent.json")]
            if self.read(key+".done", optional=True) is None:
                raise UnknownOriginal("unfinished original transaction operation: "+key)
        self.write(name+".intent", wanted)
        return True

    def complete(self, name, result):
        intent = self.read(name+".intent")
        value = {"intent_sha256":digest(intent),"result":result}
        old = self.read(name+".done", optional=True)
        if old is None:
            self.write(name+".done", value)
        else:
            check(equal(old,value), "immutable completion changed")
        return value

    def unfinished(self):
        return sorted(path.name[:-len(".intent.json")] for path in self.root.glob("*.intent.json")
                      if self.read(path.name[:-len(".intent.json")]+".done", optional=True) is None)


def parse_source(original):
    check(type(original) is bytes and len(original) == 9988
          and struct.unpack_from("<Q",original)[0] == 464, "fixed complete adapter required")
    header,payload = original[:472],original[472:]
    tensors = decode(original[8:472])
    item = tensors["model.act_head.2.B"]
    check(equal(item,{"dtype":"F32","shape":[2,1],"data_offsets":[256,264]}),
          "fixed two-word B support differs")
    end = 0
    items = [v for k,v in tensors.items() if k != "__metadata__"]
    check(len(items) == 6, "fixed six tensor geometry")
    for t in sorted(items,key=lambda v:v["data_offsets"][0]):
        begin,stop = t["data_offsets"]
        check(t["dtype"] == "F32" and begin == end
              and type(begin) is int and type(stop) is int
              and all(type(n) is int and n >= 0 for n in t["shape"])
              and stop-begin == 4*math.prod(t["shape"]), "fixed dense tensor interval")
        end=stop
    check(end == 9516, "complete parameter payload")
    words = struct.unpack_from("<II",payload,256)
    check(all(w & 0x7fffffff and (w>>23)&255 != 255 for w in words),
          "original B must be finite and nonzero")
    return header,payload,words


def patch_program(words, inverse=False):
    records = [(64+i,0,w) if inverse else (64+i,w,0) for i,w in enumerate(words)]
    return b"P321"+struct.pack("<II",2,2379)+b"".join(struct.pack("<III",*r) for r in records)


def verify_patch_bytes(original, input_payload, output_payload, patch, phase):
    header,source,words = parse_source(original)
    stage = source[:256]+bytes(8)+source[264:]
    check(phase in ("stage","inverse"), "fixed transaction phase")
    expected_input = source if phase == "stage" else stage
    expected_output = stage if phase == "stage" else source
    check(type(input_payload) is bytes and input_payload == expected_input,
          "patch did not consume the required actual predecessor")
    check(type(output_payload) is bytes and output_payload == expected_output,
          "actual native returned payload differs")
    check(patch == patch_program(words,inverse=phase == "inverse"), "actual patch words differ")
    changed = [i for i in range(2379) if input_payload[4*i:4*i+4] != output_payload[4*i:4*i+4]]
    check(changed == [64,65], "change outside two B words")
    full = header+output_payload
    check(len(full) == 9988 and (phase != "inverse" or full == original),
          "complete adapter inverse differs")
    return full,{"phase":phase,"input_payload":pin(input_payload),"actual_payload":pin(output_payload),
                 "actual_patch":pin(patch),"source_header":pin(header),"complete_adapter":pin(full),"changed_words":changed,
                 "whole_adapter_restored":phase == "inverse"}


def handoff_binding(transaction, phase, patch_receipt, actual_adapter, registered, artifact, metadata):
    """Actual complete bytes were passed to official put before this is called."""
    check(phase in ("stage","inverse"),"fixed handoff phase")
    check(patch_receipt["phase"] == phase
          and patch_receipt["complete_adapter"] == pin(actual_adapter)
          and len(actual_adapter) == 9988, "actual complete patch-to-candidate bytes differ")
    check(equal(artifact,registered["artifact"]) and equal(metadata,registered["metadata"]),
          "official put result differs from administrator-registered candidate")
    check(artifact["sha256"] == pin(actual_adapter)["sha256"]
          and metadata["adapter"] == pin(actual_adapter), "candidate metadata content differs")
    return {"schema":"hepta.fixed-copy.patch-quality-handoff.v1",
            "transaction_sha256":digest(transaction),"phase":phase,
            "patch_receipt_sha256":digest(patch_receipt),"complete_actual_adapter":pin(actual_adapter),
            "registered_candidate_key":registered["key"],"official_put_artifact":artifact,
            "official_put_metadata_sha256":digest(metadata),
            "actual_native_bytes_consumed_by_official_put":True,
            "registration_template_is_not_execution_evidence":True}


def rollback_authorization(stage_handoff, actual_quality, *, transaction_sha256):
    """Only an evaluated, byte-bound rejection grants this fixed compensating action."""
    check(stage_handoff["transaction_sha256"] == transaction_sha256
          and stage_handoff["phase"] == "stage", "stage handoff transaction differs")
    check(actual_quality["status"] == "EVALUATED" and actual_quality["decision"] == "REJECT",
          "missing evidence or UNKNOWN cannot grant inverse authority")
    check(actual_quality["candidate_key"] == stage_handoff["registered_candidate_key"]
          and actual_quality["handoff_sha256"] == digest(stage_handoff)
          and actual_quality["native_rows_confirmed"] == 72,
          "quality did not evaluate this actual stage handoff")
    gates = actual_quality["gates"]
    check(type(gates) is dict and gates and all(type(v) is bool for v in gates.values())
          and not all(gates.values()), "rejection must derive from actual Boolean gates")
    return {"schema":"hepta.fixed-copy.compensating-inverse.v1",
            "transaction_sha256":transaction_sha256,"stage_handoff_sha256":digest(stage_handoff),
            "actual_stage_adapter":stage_handoff["complete_actual_adapter"],
            "quality_receipt_sha256":digest(actual_quality),"reason":"EVALUATED_GATE_REJECT",
            "exact_original_inverse_only":True,"production_adoption":False}


def restore_qualification(inverse_handoff, quality, actual_adapter, original, original_logits, actual_logits):
    check(inverse_handoff["phase"] == "inverse"
          and inverse_handoff["complete_actual_adapter"] == pin(actual_adapter)
          and actual_adapter == original, "complete byte restoration is unconfirmed")
    check(quality["status"] == "EVALUATED" and quality["decision"] == "ACCEPT"
          and quality["candidate_key"] == inverse_handoff["registered_candidate_key"]
          and quality["handoff_sha256"] == digest(inverse_handoff)
          and quality["native_rows_confirmed"] == 72
          and quality["gates"] and all(type(v) is bool and v for v in quality["gates"].values()),
          "actual restored quality is unconfirmed")
    check(type(actual_logits) is bytes and len(actual_logits) == 576
          and actual_logits == original_logits, "all 72 restored logits must equal original bytes")
    return {"bytes_restored":True,"actual_native_quality_restored":True,
            "restored_adapter":pin(actual_adapter),"restored_logits":pin(actual_logits),
            "new_v2_computation":False,"production_eligible":False}
