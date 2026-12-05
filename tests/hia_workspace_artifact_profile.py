"""Independent same-package native artifact custody for the retained SHA workspace.

The unchanged 45-case workspace gate is a prerequisite, not replaced here.
A caller must already hold the original qualified parent, complete 369-member
package, nineteen-role installation, source F/delivery D/Runtime R and original
running 1800+3 owner. This helper does not issue any such qualification.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha1, sha256 as evidence_sha256
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import unittest
from unittest.mock import patch

from .hia_workspace_artifact_transport import (
    LiveOwner, NativeArtifactStore, NativeRefusal, OwnedCalls, UnknownArtifact,
    absolute, encoded, exact_json, load_protocol, pin, require,
)

PROFILE = "installed-workspace-native-artifact-byte-custody-v1"
ORIGINAL_PIPELINE_BLOB = "93a0439633e0e034fe8fdb41efb4086a75ec0510"
BRIDGE_BLOBS = {
    "tools/compile_hia_core_workspace.py": "6515c8fe0b478278254e9c0165295538c11037c8",
    "tools/build_hia_core_workspace_pipeline.py": "b6fd5e94c65d40c225b948ac20be25497fc502b7",
    "hepta/hia_core_workspace_json_native.py": "06ef2fd6cca55dd0695029c080d963947ba1b30a",
    "hepta/hia_core_module_graph_native.py": "4640f1775dd7d53e1951fba953d0edc8290df3c3",
}
ROLE_NAMES = ("hia-workspace-compile", "hia-elf-link-direct-shared", "hia-artifact")
REQUEST_PAIRS = ((0, 0), (97, 3), (255, 55), (37, 56), (91, 64), (8, 119),
                 (9, 120), (63, 127), (64, 128), (65, 129), (5, 1024))


@dataclass(frozen=True)
class InstalledRole:
    name: str
    path: Path
    code: bytes
    package_pin: dict


def bind_installed_roles(installed_depot, members, captures, bindings):
    """Consume the live full-package reader objects, never an exported summary."""
    depot = absolute(installed_depot)
    require(type(members) is dict and len(members) == 369
            and set(ROLE_NAMES).issubset(members),
            "same complete package/third artifact role missing")
    require(type(bindings) is list and len(bindings) == 1
            and bindings[0].get("before_first_native_case") is True
            and bindings[0].get("original_setup_body_called_unchanged") is True
            and bindings[0].get("installed_depot") == str(depot),
            "original setup/installed compiler pair was not bound")
    expected_tools = bindings[0].get("tools")
    require(type(expected_tools) is list and len(expected_tools) == 2,
            "original compiler/shared-linker binding missing")
    captures.directory(depot, set(members))
    result = {}
    for name in ROLE_NAMES:
        row = members[name]
        require(type(row) is dict and set(row) == {"mode", "offset", "bytes", "sha256"}
                and type(row["mode"]) is int and row["mode"] == 0o500
                and type(row["offset"]) is int and row["offset"] >= 0
                and type(row["bytes"]) is int and 64 <= row["bytes"] <= 64 << 20,
                "complete native package role record differs")
        raw = captures.file(depot / name, maximum=64 << 20, mode=0o500, raw=True)
        require(pin(raw) == {k: row[k] for k in ("bytes", "sha256")}
                and raw[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HH", raw, 16) == (2, 62),
                "same installed role whole bytes/type differ")
        result[name] = InstalledRole(name, depot / name, raw, dict(row))
    for row, name, attribute in zip(expected_tools, ROLE_NAMES[:2], ("executable", "shared_executable")):
        require(type(row) is dict and row.get("attribute") == attribute
                and row.get("installed") == str(result[name].path)
                and row.get("image") == pin(result[name].code),
                "selected native tool is not the original installed pair")
    for role in result.values():
        require(captures.file(role.path, maximum=64 << 20, mode=0o500, raw=True) == role.code,
                "third-role admission changed a previously bound member")
    captures.directory(depot, set(members))
    return result


class DisabledHostPayload:
    """Disable the previous payload paths; keep metadata/evidence code separate.

    The immutable transport's pin() and the Runtime Captures reader remain
    independent evidence checks. They do not select a CAS key or approve bytes
    for loading. Code custody and nonce-ACK hashing are also host metadata work.
    """
    def __init__(self, cas, original_module, wires):
        self.cas = str(absolute(cas))
        self.original_module = original_module
        self.wires = tuple(wires)
        self.active = False
        self.blocked = {"CAS_file_open": 0, "ELF_Path_write": 0, "legacy_payload_hash": 0, "copyfile": 0}
        self.stack = ExitStack()

    def _nohash(self, *args, **kwargs):
        self.blocked["legacy_payload_hash"] += 1
        raise AssertionError("host payload hash disabled; use the installed HIA store")

    def _nocopy(self, *args, **kwargs):
        self.blocked["copyfile"] += 1
        raise AssertionError("host payload file copy disabled")

    def _audit(self, event, args):
        if self.active and event == "open" and args and isinstance(args[0], (str, bytes, Path)):
            name = os.fsdecode(args[0])
            if name == self.cas or name.startswith(self.cas + "/"):
                self.blocked["CAS_file_open"] += 1
                raise AssertionError("Python may not open the native payload CAS")

    def __enter__(self):
        original_write = Path.write_bytes
        def write(path, data):
            if type(data) is bytes and data.startswith(b"\x7fELF"):
                self.blocked["ELF_Path_write"] += 1
                raise AssertionError("host ELF Path.write_bytes disabled")
            return original_write(path, data)
        original_json = json.loads
        def decode(raw, *args, **kwargs):
            value = raw.encode() if type(raw) is str else raw
            if any(value == wire for wire in self.wires):
                raise AssertionError("host workspace payload JSON decoder disabled")
            return original_json(raw, *args, **kwargs)
        sys.addaudithook(self._audit)
        self.active = True
        try:
            self.stack.enter_context(patch.object(hashlib, "sha256", self._nohash))
            self.stack.enter_context(patch.object(self.original_module, "sha256", self._nohash))
            self.stack.enter_context(patch.object(Path, "write_bytes", write))
            self.stack.enter_context(patch.object(shutil, "copyfile", self._nocopy))
            self.stack.enter_context(patch.object(json, "loads", decode))
            for name in (
                "hepta.hia_core_workspace_json_native.link_workspace",
                "hepta.hia_core_module_graph_native.link_workspace",
                "hepta.hia_agent_assembly.render_assembly",
                "hepta.hia_program.verify_program",
                "hepta.hia_program_native.emit_program_machine",
            ):
                self.stack.enter_context(patch(name, side_effect=AssertionError("host payload compiler disabled")))
        except BaseException:
            self.active = False
            self.stack.close()
            raise
        return self

    def __exit__(self, *error):
        self.active = False
        return self.stack.__exit__(*error)

    def prove_selected_barriers(self, payload):
        probes = (
            lambda: (Path(self.cas) / "neutral-forbidden").read_bytes(),
            lambda: (Path(self.cas).parent / "neutral-forbidden.o").write_bytes(payload),
            lambda: self.original_module.sha256(payload),
            lambda: shutil.copyfile("neutral-source", "neutral-destination"),
        )
        for probe in probes:
            try:
                probe()
            except AssertionError:
                pass
            else:
                raise AssertionError("a replaced host payload entry remained callable")
        require(all(value == 1 for value in self.blocked.values()), "payload guard controls did not execute")


# This is the original finite ctypes loader/call pattern with native store-get
# replacing filesystem payload read+hash. It still is a host loader. No new
# mapped-memory ABI or sandbox is claimed. The native store runs only once.
REPLAY_CHILD = r'''
import base64,ctypes,fcntl,hashlib,json,os,pathlib,resource,stat,struct,subprocess,sys,time,types
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
record={'status':'UNKNOWN','native_get_dispatched':False,'loaded':False,'results':[]}
def need(value,message):
 if not value:raise ValueError(message)
def read(path,maximum):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  before=os.fstat(fd)
  need(stat.S_ISREG(before.st_mode) and before.st_size<=maximum,'private metadata extent differs')
  raw=b''
  while True:
   chunk=os.read(fd,min(65536,maximum+1-len(raw)))
   if not chunk:break
   raw+=chunk
   need(len(raw)<=maximum,'private metadata exceeded bound')
  after=os.fstat(fd)
  def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  need(stamp(before)==stamp(after)==stamp(os.stat(path,follow_symlinks=False)),'private metadata changed')
  return raw
 finally:os.close(fd)
def sealed(name,raw):
 fd=os.memfd_create(name,os.MFD_ALLOW_SEALING)
 try:
  view=memoryview(raw)
  while view:
   n=os.write(fd,view);need(n>0,'short sealed write');view=view[n:]
  fcntl.fcntl(fd,1033,15)
  need(fcntl.fcntl(fd,1034)&15==15 and os.pread(fd,len(raw)+1,0)==raw,'complete code/payload seals differ')
  return fd
 except BaseException:
  os.close(fd);raise
def nohash(*args,**kwargs):raise AssertionError('host payload hash disabled in restarted process')
manifest_path,manifest_sha,owner_path=sys.argv[1:]
try:
 manifest_raw=read(manifest_path,8<<20)
 need(hashlib.sha256(manifest_raw).hexdigest()==manifest_sha,'fresh replay input bytes differ')
 cfg=json.loads(manifest_raw)
 owner_raw=read(owner_path,262144);owner=json.loads(owner_raw)
 parent=pathlib.Path('/proc/'+str(os.getppid())+'/cmdline').read_bytes().rstrip(b'\0').split(b'\0')
 need(parent[-4:]==[b'--request',os.fsencode(owner_path),b'--request-sha256',hashlib.sha256(owner_raw).hexdigest().encode()],
      'fresh replay lacks its live original supervisor')
 need(owner['schema']=='hepta.hia.selfhost-process-owner.v1' and
      owner['implementation_sha256']=='36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2' and
      type(owner['started_ns'])is int and type(owner['deadline_ns'])is int and
      0<owner['deadline_ns']-owner['started_ns']<=20000000000 and
      owner['started_ns']<=time.monotonic_ns()<owner['deadline_ns'] and
      type(owner['cleanup_seconds'])is int and owner['cleanup_seconds']==3,'original replay interval differs')
 deadline=owner['deadline_ns']
 protocol_raw=base64.b64decode(cfg['protocol'],validate=True)
 need(hashlib.sha1(b'blob '+str(len(protocol_raw)).encode()+b'\0'+protocol_raw).hexdigest()==
      '2f450cb977a3f80be4e86acd1129f509d3c04084','original artifact transport parser differs')
 protocol=types.ModuleType('_workspace_replay_protocol');sys.modules[protocol.__name__]=protocol
 exec(compile(protocol_raw,'<original artifact protocol>','exec',dont_inherit=True),protocol.__dict__)
 public=base64.b64decode(cfg['artifact_code'],validate=True)
 need(hashlib.sha256(public).hexdigest()==cfg['artifact_pin']['sha256'] and
      len(public)==cfg['artifact_pin']['bytes'],'same installed artifact image differs')
 private=protocol.private_executable(public)
 active_raw=read(cfg['active_path'],1<<20)
 requests_raw=read(cfg['requests_path'],1<<20)
 need(active_raw==base64.b64decode(cfg['active_bytes'],validate=True) and
      requests_raw==base64.b64decode(cfg['request_bytes'],validate=True),'original selection/request bytes differ')
 selection=json.loads(active_raw);requests=json.loads(requests_raw)
 key=selection['sha256']
 need(type(key)is str and len(key)==64 and all(x in '0123456789abcdef' for x in key),'exact selected key required')
 need(type(selection['bytes'])is int and 0<=selection['bytes']<=64<<20,'selected payload extent differs')
 cas=cfg['cas']
 def imports(event,args):
  if event=='import' and args[0].split('.')[0] in ('hepta','tools'):
   raise AssertionError('replay imported a checkout payload implementation')
  if event=='open' and args and isinstance(args[0],(str,bytes)):
   name=os.fsdecode(args[0])
   if name==cas or name.startswith(cas+'/'):raise AssertionError('host payload CAS read disabled')
 sys.addaudithook(imports)
 hashlib.sha256=nohash
 try:nohash(b'neutral host hash guard')
 except AssertionError:record['host_hash_guard_exercised']=True
 try:open(cas+'/'+key,'rb')
 except AssertionError:record['host_CAS_guard_exercised']=True
 need(record.get('host_CAS_guard_exercised')is True,'host CAS guard inactive')
 nonce=os.urandom(16);fd=sealed('same-installed-hia-artifact',private)
 try:
  remaining=(deadline-time.monotonic_ns())/1e9
  need(remaining>0,'original replay deadline exhausted before store-get')
  record.update(native_get_dispatched=True,nonce=nonce.hex())
  actual=subprocess.run(['/proc/self/fd/'+str(fd),'store-get',cas,key],
       input=nonce,capture_output=True,env={'PATH':''},pass_fds=(fd,),timeout=remaining)
 finally:os.close(fd)
 record.update(native_returncode=actual.returncode,native_stderr=actual.stderr.hex(),
               native_stdout_bytes=len(actual.stdout))
 ack=protocol.acknowledgement(actual.stderr,nonce,actual.returncode,actual.stdout)
 record['acknowledgement']=dict(vars(ack))
 need(ack.operation in (0,5),'native store-get acknowledgement names another operation')
 if ack.outcome==protocol.REFUSED:
  record['status']='REFUSED'
  print(json.dumps(record,sort_keys=True));sys.exit(65)
 need(ack.outcome==protocol.RETURNED and ack.operation==5 and
      ack.input_bytes==len(actual.stdout)==selection['bytes'],'native payload is unconfirmed')
 raw=actual.stdout
 need(raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH',raw,16)==(3,62),'native stored image is not the selected DSO')
 descriptor=sealed('hia-workspace-installed',raw)
 try:
  library=ctypes.CDLL('/proc/self/fd/'+str(descriptor));entry=library.digest
  entry.argtypes=[ctypes.c_uint8,ctypes.c_size_t,ctypes.c_size_t];entry.restype=ctypes.c_uint64
  record['loaded']=True
  for request in requests:
   need(time.monotonic_ns()<deadline,'original replay deadline expired')
   actual_digest=b''.join(entry(request['byte'],request['size'],index).to_bytes(8,'little') for index in range(4))
   record['results'].append({'id':request['id'],'sha256':actual_digest.hex()})
 finally:os.close(descriptor)
 need(read(cfg['active_path'],1<<20)==active_raw and read(cfg['requests_path'],1<<20)==requests_raw,
      'saved selection/request changed during use')
 need(time.monotonic_ns()<deadline,'finite replay completed after original deadline')
 record.update(status='RETURNED',version=selection['version'],library_sha256=key,
               sealed_loaded_image=True,host_loader_remains=True)
 print(json.dumps(record,sort_keys=True))
except SystemExit:raise
except BaseException as error:
 record['error']={'type':type(error).__name__,'message':str(error)}
 print(json.dumps(record,sort_keys=True))
 raise SystemExit(1)
'''


def _original_suite(result):
    require(isinstance(result, unittest.TestResult) and type(result.testsRun) is int
            and result.testsRun == 45
            and not result.failures and not result.errors and not result.skipped
            and not result.expectedFailures and not result.unexpectedSuccesses,
            "all original 45 tests must already have completed without anomalies")


def _source_blob(raw):
    return sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def run_retained_payload_case(*, hepta, installed_depot, members, captures, bindings,
                              original_result, original_module, owner_path,
                              outer_request_path, outer_request_sha256, output):
    """Run one extra fixed case inside the live original aggregate's remainder.

    The caller still performs its complete parent/source/19-role/369-member/
    13-delivery terminal readback and owns the final qualification result.
    """
    _original_suite(original_result)
    hepta, output = absolute(hepta), absolute(output)
    require(Path(original_module.__file__).absolute() == hepta / "tests/test_hia_core_workspace_pipeline.py",
            "the original workspace module came from another source")
    raw = captures.file(Path(original_module.__file__), maximum=1 << 20, mode=0o644, raw=True)
    require(_source_blob(raw) == ORIGINAL_PIPELINE_BLOB, "original 45-case pipeline body changed")
    source_rows = {"tests/test_hia_core_workspace_pipeline.py": {"git_blob": ORIGINAL_PIPELINE_BLOB, **pin(raw)}}
    for path, expected in BRIDGE_BLOBS.items():
        raw = captures.file(hepta / path, maximum=1 << 20, mode=0o644, raw=True)
        require(_source_blob(raw) == expected, "an original F2/c379 compiler bridge differs")
        source_rows[path] = {"git_blob": expected, **pin(raw)}
    live = LiveOwner(owner_path, outer_request_path, outer_request_sha256, captures)
    roles = bind_installed_roles(installed_depot, members, captures, bindings)
    protocol_path = hepta / "hepta/hia_artifact_delivery_protocol.py"
    protocol = load_protocol(protocol_path, captures)
    protocol_raw = captures.file(protocol_path, maximum=1 << 20, mode=0o644, raw=True)
    protocol.control_descriptor(roles["hia-artifact"].code)
    output.mkdir(mode=0o700)
    cas, installed = output / "payloads", output / "installed"
    cas.mkdir(mode=0o700);installed.mkdir(mode=0o700)
    calls = OwnedCalls(live, output / "native-calls", captures)
    store = NativeArtifactStore(roles["hia-artifact"].code, cas, protocol, calls)
    tracer = shutil.which("strace")
    require(tracer is not None, "original syscall trace gate is unavailable")
    tracer = str(absolute(tracer))
    captures.file(tracer, maximum=64 << 20, raw=True)
    import hepta.hia_program_native
    requests = [{"id": "hash-" + str(index), "byte": value, "size": size}
                for index, (value, size) in enumerate(REQUEST_PAIRS)]
    request_raw = json.dumps(requests, sort_keys=True).encode()
    (installed / "requests.json").write_bytes(request_raw)
    expected = [{"id": row["id"], "sha256": evidence_sha256(bytes([row["byte"]]) * row["size"]).hexdigest()}
                for row in requests]
    wires, source_programs = [], []
    for word_memory in (False, True):
        workspace, _ = original_module.sha256_project(word_memory=word_memory)
        require([len(row["core"]["functions"]) for row in workspace["modules"]] == [1, 1, 4]
                and [row["core"]["module"] for row in workspace["modules"]] == ["app", "sha_core", "sha_helpers"],
                "genuine original/modified three-module program differs")
        wire = json.dumps(workspace, separators=(",", ":")).encode()
        wires.append(wire)
        source_programs.append({"schema": workspace["modules"][0]["core"]["schema"], **pin(wire)})
    builds, payloads, replays = [], {}, []
    guard = DisabledHostPayload(cas, original_module, wires)
    try:
        with guard:
            for version, wire in zip((8, 9), wires):
                compiled = calls.native(roles["hia-workspace-compile"].code, [], wire, trace=tracer)
                require(compiled.returncode == 0 and compiled.stderr == b""
                        and compiled.stdout[:7] == b"\x7fELF\x02\x01\x01"
                        and struct.unpack_from("<HH", compiled.stdout, 16) == (1, 62),
                        "original installed workspace compilation failed")
                linked = calls.native(roles["hia-elf-link-direct-shared"].code, [], compiled.stdout, trace=tracer)
                require(linked.returncode == 0 and linked.stderr == b""
                        and linked.stdout[:7] == b"\x7fELF\x02\x01\x01"
                        and struct.unpack_from("<HH", linked.stdout, 16) == (3, 62),
                        "original installed native shared linker failed")
                if version == 8:
                    guard.prove_selected_barriers(linked.stdout)
                persisted = []
                for payload in (compiled.stdout, linked.stdout):
                    hashed = store.hash(payload)
                    first = store.put(payload)
                    again = store.put(payload)  # Explicit complete dedup case, not retry of an unknown call.
                    require(first == hashed == again and store.get(first["sha256"]) == payload,
                            "native hash/publication/dedup/full-get disagree")
                    require(first["sha256"] not in payloads, "original/modified object/DSO identity unexpectedly collapsed")
                    payloads[first["sha256"]] = payload
                    persisted.append(first)
                builds.append({"version": version, "sha256": persisted[1]["sha256"], "bytes": persisted[1]["bytes"],
                               "object": persisted[0], "library": persisted[1]})
            require(builds[0]["sha256"] != builds[1]["sha256"]
                    and builds[0]["object"]["sha256"] != builds[1]["object"]["sha256"],
                    "maintenance edit did not yield distinct original/modified native images")
            for index, build in enumerate((builds[0], builds[0], builds[1], builds[1], builds[0])):
                active = encoded({"version": build["version"], "sha256": build["sha256"], "bytes": build["bytes"]})
                (installed / "active.json").write_bytes(active)
                selection_file = output / ("selection-%d.json" % index)
                selection_file.write_bytes(active)
                config = {"artifact_code": base64.b64encode(roles["hia-artifact"].code).decode(),
                          "artifact_pin": pin(roles["hia-artifact"].code),
                          "protocol": base64.b64encode(protocol_raw).decode(), "cas": str(cas),
                          "active_path": str(installed / "active.json"), "requests_path": str(installed / "requests.json"),
                          "active_bytes": base64.b64encode(active).decode(),
                          "request_bytes": base64.b64encode(request_raw).decode()}
                actual = calls.python(REPLAY_CHILD, config)
                require(actual.returncode == 0 and actual.stderr == b"", "fresh original-ID replay did not finish")
                replay = exact_json(actual.stdout)
                require(type(replay) is dict and replay.get("status") == "RETURNED"
                        and replay.get("results") == expected and replay.get("version") == build["version"]
                        and replay.get("library_sha256") == build["sha256"]
                        and replay.get("loaded") is True and replay.get("sealed_loaded_image") is True
                        and replay.get("host_hash_guard_exercised") is True
                        and replay.get("host_CAS_guard_exercised") is True,
                        "fresh native-store replay incomplete or used wrong original requests")
                require((installed / "active.json").read_bytes() == active
                        and (installed / "requests.json").read_bytes() == request_raw,
                        "original selection or saved requests changed")
                replays.append({"sequence": index, "process": actual.record, "result": replay})
            bad = encoded({"version": 8, "sha256": "0" * 64, "bytes": builds[0]["bytes"]})
            (installed / "active.json").write_bytes(bad)
            config["active_bytes"] = base64.b64encode(bad).decode()
            refused = calls.python(REPLAY_CHILD, config)
            refusal = exact_json(refused.stdout)
            require(refused.returncode == 65 and refused.stderr == b""
                    and type(refusal) is dict and refusal.get("status") == "REFUSED"
                    and refusal.get("loaded") is False and refusal.get("results") == [],
                    "mismatched stored image was not refused before native loading")
            (installed / "active.json").write_bytes(
                encoded({"version": 8, "sha256": builds[0]["sha256"], "bytes": builds[0]["bytes"]}))
        # Independent evidence verification is outside the replaced business
        # hash/copy path. It cannot repair or substitute for any native result.
        require(set(os.listdir(cas)) == set(payloads), "CAS has an unexplained final member")
        artifact_rows = {}
        for key, payload in payloads.items():
            actual = captures.file(cas / key, maximum=64 << 20, mode=0o400, multiple_links=True, raw=True)
            require(actual == payload and pin(actual)["sha256"] == key,
                    "independent final stored-byte readback differs from the native result")
            artifact_rows[key] = {"path": str(cas / key), **pin(actual)}
        for role in roles.values():
            require(captures.file(role.path, maximum=64 << 20, mode=0o500, raw=True) == role.code,
                    "installed role changed during the additional case")
        captures.directory(absolute(installed_depot), set(members))
        live.check()
        require(len(calls.rows) == 26 and len(store.rows) == 16 and len(replays) == 5
                and not calls.unknown and not store.unknown,
                "registered finite invocation denominator incomplete")
        return {"schema": "hepta.hia.workspace-native-artifact-case.v1", "profile": PROFILE,
                "status": "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK",
                "original_45_pass_required": True, "original_45_rerun": False,
                "source_bridges": source_rows, "same_installed_roles": {
                    name: {"path": str(role.path), **pin(role.code)} for name, role in roles.items()},
                "source_programs": source_programs, "builds": builds, "replays": replays,
                "mismatched_image_refusal": {"process": refused.record, "result": refusal},
                "native_calls": calls.rows, "native_store_calls": store.rows, "payloads": artifact_rows,
                "host_guard_probes": dict(guard.blocked),
                "original_owner": {"request_path": str(live.request_path), "sha256": live.request_sha256,
                                   "deadline_ns": live.request["deadline_ns"], "boot_id": live.boot},
                "native_payload_store_hash_publish_get": True,
                "host_selection_json_request_custody_and_ctypes_loader_remain": True,
                "host_code_transport_and_independent_evidence_checks_remain": True,
                "loaded_mapping_or_sandbox_qualification": False,
                "same_parent_qualification_issued_by_this_helper": False,
                "whole_native_delivery_qualified": False}
    except BaseException as error:
        # Preserve every started command identity/cost and any complete prefix.
        report = {"schema": "hepta.hia.workspace-native-artifact-case.v1", "profile": PROFILE,
                  "status": "UNKNOWN" if calls.unknown or store.unknown else "FAILED",
                  "error": {"type": type(error).__name__, "message": str(error)},
                  "native_calls": calls.rows, "native_store_calls": store.rows,
                  "builds": builds, "replays": replays, "host_guard_probes": dict(guard.blocked),
                  "whole_native_delivery_qualified": False}
        try:
            from .hia_workspace_artifact_transport import create
            create(output / "FAILURE.json", encoded(report), 0o600)
        except BaseException as persistence_error:
            error.add_note("failure record persistence also failed: " + type(persistence_error).__name__)
        raise
