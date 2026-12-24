#!/usr/bin/env python3
"""Actual operator MCP transport for one original NativeRead producer."""
import argparse, hashlib, json, os, queue, re, stat, sys, time, traceback, types
from pathlib import Path
SCHEMA = "hepta.audit.native-read-ci-original-process-bridge.v1"
DRIVER_BYTES = 32522
DRIVER_SHA256 = "b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2"
MODULE_NAME = "_hia_ci_original_installed_consumer_transport"
H_TIMEOUT = {20: 60, 90: 120, 150: 180}
MAX_FRAME = 16 << 20
def require(value, message):
    if not value: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result
def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False).encode() + b"\n"
def physical(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
        info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
def absolute(value):
    require(type(value) is str and value and not any(c in value for c in "\0\r\n"), "pathname")
    p = Path(value)
    require(p.is_absolute() and str(p) == os.path.normpath(value), "noncanonical pathname")
    for parent in (p.parent, *p.parent.parents):
        require(not parent.is_symlink(), "symlink ancestor")
    return p
def capture(path, cap, expected=None):
    path = absolute(str(path))
    fd = os.open(path, os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    primary = None
    try:
        first = os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
            and 0 <= first.st_size <= cap, "input type/link/extent")
        if expected is not None:
            require(type(expected["bytes"]) is int and first.st_size == expected["bytes"], "input size")
        chunks, count = [], 0
        while True:
            raw = os.read(fd, min(65536, cap + 1 - count))
            if not raw: break
            chunks.append(raw); count += len(raw)
            require(count <= cap, "input grew past bound")
        raw = b"".join(chunks)
        require(physical(first) == physical(os.fstat(fd)) == physical(os.lstat(path)), "input changed")
        require(len(raw) == first.st_size, "input extent changed")
        if expected is not None: require(sha(raw) == expected["sha256"], "input digest differs")
        return raw, physical(first)
    except BaseException as error:
        primary = error; raise
    finally:
        try: os.close(fd)
        except BaseException as error:
            if primary is None: raise
            primary.add_note("capture close: " + repr(error))
def save(path, raw, mode=0o600):
    path = absolute(str(path))
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, mode)
    primary = None
    try:
        rest = memoryview(raw)
        while rest:
            count = os.write(fd, rest)
            require(type(count) is int and count > 0, "save made no progress")
            rest = rest[count:]
        os.fchmod(fd, mode); os.fsync(fd)
    except BaseException as error:
        primary = error; raise
    finally:
        try: os.close(fd)
        except BaseException as error:
            if primary is None: raise
            primary.add_note("save close: " + repr(error))
    actual, ident = capture(path, max(1, len(raw)))
    require(actual == raw, "saved bytes differ")
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw), "physical": list(ident)}
def pin(row, cap, captured):
    require(type(row) is dict and {"path","bytes","sha256"} <= set(row), "pin shape")
    require(type(row["bytes"]) is int and 0 <= row["bytes"] <= cap
        and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",row["sha256"]), "pin value")
    raw, ident = capture(row["path"], cap, row)
    captured.append((dict(row), ident, cap))
    return raw
def load_driver(row, captured):
    require(row["bytes"] == DRIVER_BYTES and row["sha256"] == DRIVER_SHA256, "reviewed driver pin")
    raw = pin(row, 65536, captured)
    require(MODULE_NAME not in sys.modules, "private transport module exists")
    m = types.ModuleType(MODULE_NAME); m.__file__ = row["path"]; m.__package__ = ""
    sys.modules[MODULE_NAME] = m
    exec(compile(raw, row["path"], "exec", dont_inherit=True), m.__dict__)
    require(m.Mcp.__module__ == MODULE_NAME, "MCP class origin")
    return m

def validate_input(value):
    require(type(value) is dict and set(value) == {"schema","driver","binary","build_receipt",
        "runtime_source","core_source","runtime_config","host","command","command_inputs",
        "producer_owner","completion","output"}, "closed bridge input fields")
    require(value["schema"] == SCHEMA + ".input", "bridge schema")
    require(type(value["host"]) is str and re.fullmatch("[a-zA-Z0-9._-]+",value["host"]), "host name")
    owner = value["producer_owner"]
    pure_capture = owner is None
    if pure_capture:
        seconds = None
    else:
        require(type(owner) is dict and set(owner) == {"qualification_seconds","cleanup_seconds"}, "owner shape")
        seconds = owner["qualification_seconds"]
        require(type(seconds) is int and seconds in H_TIMEOUT
            and type(owner["cleanup_seconds"]) is int and owner["cleanup_seconds"] == 3, "original owner budget")
    c = value["command"]
    require(type(c) is dict and set(c) == {"host","executable","args","cwd","env","timeout_seconds",
        "cpu_quota_percent","memory_max_bytes","nice","idempotency_key"}, "process_start fields")
    require(c["host"] == value["host"] and type(c["timeout_seconds"]) is int
        and c["timeout_seconds"] == (180 if pure_capture else H_TIMEOUT[seconds]), "original H host/deadline")
    require(type(c["cpu_quota_percent"]) is int and 1 <= c["cpu_quota_percent"] <= 200, "H CPU limit")
    require(type(c["memory_max_bytes"]) is int and (c["memory_max_bytes"] == (4 << 30) if pure_capture else 1 <= c["memory_max_bytes"] <= (2 << 30)), "H memory limit")
    require(type(c["nice"]) is int and 0 <= c["nice"] <= 19, "H nice")
    require(type(c["idempotency_key"]) is str
        and re.fullmatch("hia-ci-producer-[a-z0-9][a-z0-9._-]{0,159}",c["idempotency_key"]), "stable producer key")
    absolute(c["executable"]); absolute(c["cwd"])
    require(type(c["args"]) is list and len(c["args"]) <= 128 and all(type(x) is str
        and "\0" not in x and len(x.encode()) + 1 <= 131072 for x in c["args"]), "argv bounds")
    require(type(c["env"]) is dict and all(type(k) is str and type(v) is str
        and k and "=" not in k and "\0" not in k + v for k,v in c["env"].items()), "environment shape")
    require(c["env"].get("PYTHONDONTWRITEBYTECODE") == "1", "source bytecode must stay disabled")
    require(type(value["command_inputs"]) is list and 2 <= len(value["command_inputs"]) <= 64, "command pins")
    paths = [x["path"] for x in value["command_inputs"]]
    require(len(paths) == len(set(paths)) and c["executable"] in paths
        and any(x in c["args"] for x in paths if x != c["executable"]), "executable/entrypoint pins")
    out = value["completion"]
    require(type(out) is dict and set(out) == {"discriminator","value","report"}
        and out["discriminator"] in ("phase","kind") and type(out["value"]) is str and out["value"],
        "original completion shape")
    if pure_capture:
        require(out["discriminator"]=="kind" and out["value"] in ("word_source","file_resource"),
            "owner-free transport is only the two original data captures")
        require(len(c["args"])>=5 and c["args"][:2]==["-I","-B"]
            and Path(c["args"][2]).name=="capture_word_contract.py"
            and c["args"][2] in paths and c["args"].count("--kind")==1,
            "original pure capture entrypoint")
        at=c["args"].index("--kind")
        require(at+1<len(c["args"]) and c["args"][at+1]==out["value"]
            and c["cpu_quota_percent"]==200 and c["nice"]==10,
            "explicit pure capture kind and transport resources")
    absolute(out["report"]); absolute(value["output"])
    return value

def validate_operator_config(value, host):
    require(type(value) is dict and type(value.get("hosts")) is dict
        and set(value["hosts"]) == {host}, "ordinary host set")
    require(all(k not in value for k in ("hia_worker","hia_native_read","hia_worker_terminal",
        "hia_legacy_observation")), "ordinary bootstrap must not pre-enable HIA custody")
    absolute(value["state_dir"])
    h = value["hosts"][host]
    require(h["execution_mode"] == "operator" and h["platform"] == "linux"
        and h["allow_execute"] is True and h["allow_job_network"] is True
        and h["allow_detached_fallback"] is False, "ordinary operator policy")
    require(h.get("privileged_actions",{}) == {} and type(h.get("ssh_config_file")) is str,
        "CI requires ordinary private loopback SSH, no privileged action")
    absolute(h["remote_state_dir"]); absolute(h["ssh_config_file"])
    return h

def original_payload(result):
    require(type(result) is dict and result.get("isError") is not True, "original MCP tool error")
    blocks = result.get("content")
    require(type(blocks) is list and len(blocks) == 1 and type(blocks[0]) is dict
        and blocks[0].get("type") == "text" and type(blocks[0].get("text")) is str,
        "original tool response must be one JSON text")
    raw = blocks[0]["text"].encode("utf-8")
    value = decode(raw)
    require(type(value) is dict, "original payload type")
    if result.get("structuredContent") is not None:
        require(result["structuredContent"] == value, "structured/text original response mismatch")
    return value, raw

def client_type(original):
    class OriginalFramesMcp(original.Mcp):
        def __init__(self,binary,cfg,out,session):
            self.frame_records = []; self.last_original_response = None
            super().__init__(binary,cfg,out,session)
        def request(self,method,params):
            require(self.pending is None, "overlapping MCP request")
            self.sequence += 1; sequence = self.sequence; self.pending = sequence
            request = {"jsonrpc":"2.0","id":sequence,"method":method,"params":params}
            sent = save(self.out/(self.session+"-"+str(sequence)+".request.json"),
                original.wire(request)+b"\n")
            self.send(request)
            end = time.monotonic()+120
            try:
                for ordinal in range(64):
                    remaining = end-time.monotonic()
                    require(remaining > 0, "MCP observation deadline; original outcome unknown")
                    try: raw = self.lines.get(timeout=remaining)
                    except queue.Empty: raise RuntimeError("MCP observation timeout; original job retained")
                    require(raw is not None, "MCP EOF: "+str(self.reader_error))
                    require(type(raw) is bytes and raw.endswith(b"\n") and len(raw) <= MAX_FRAME, "MCP frame")
                    frame = save(self.out/(self.session+"-"+str(sequence)+"-"+str(ordinal)+".response.json"),raw)
                    response = original.decode(raw); self.record("receive",response)
                    relation = {"method":method,"id":sequence,"request":sent,"response":frame,
                        "response_json_id":response.get("id")}
                    self.frame_records.append(relation)
                    if response.get("id") != sequence:
                        require("id" not in response and "method" in response, "response belongs to another request")
                        continue
                    self.last_original_response = relation
                    if "error" in response: raise original.RpcError(response["error"])
                    require("result" in response, "MCP result absent")
                    return response["result"]
                raise RuntimeError("MCP original notification bound exceeded")
            finally: self.pending = None
        def call_preserved(self,name,args,label):
            value,raw = original_payload(self.request("tools/call",{"name":name,"arguments":args}))
            retained = save(self.out/(label+".json"),raw)
            retained["extraction"] = {"original_frame":self.last_original_response,
                "json_pointer":"/result/content/0/text","encoding":"exact original text encoded as UTF-8"}
            return value,retained
    return OriginalFramesMcp

def validate_terminal(status,read,job_id,completion,report_raw):
    require(status.get("job_id") == read.get("job_id") == job_id, "terminal/read job mismatch")
    require(status.get("state") == "succeeded" and type(status.get("exit_code")) is int
        and status["exit_code"] == 0, "original producer not successful")
    for k in ("cancelled","timed_out"): require(status.get(k) is False, "original producer "+k)
    for k in ("output_complete","output_durable","terminal_publication_confirmed"):
        require(status.get(k) is True, "missing original publication "+k)
    streams = {}
    for name in ("stdout","stderr"):
        s = read.get(name)
        require(type(s) is dict and type(s.get("offset")) is int and s["offset"] == 0
            and s.get("eof") is True, "original read is not whole from zero")
        raw = bytes.fromhex(s["bytes_hex"])
        require(type(s.get("size")) is int and type(s.get("next_offset")) is int
            and s["size"] == s["next_offset"] == len(raw), "original stream extent")
        require(type(s.get("text")) is str and raw.decode("utf-8") == s["text"], "original bytes/UTF-8 mismatch")
        require(all(type(status["log_bytes"][name].get(k)) is int for k in ("seen","stored"))
            and status["log_bytes"][name] == {"seen":len(raw),"stored":len(raw)}
            and status["log_synced"][name] is True and status["log_truncated"][name] is False
            and status["log_errors"][name] is None, "original durable stream binding")
        streams[name] = raw
    require(streams["stderr"] == b"", "original stderr is not empty")
    output = decode(streams["stdout"]); key = completion["discriminator"]
    require(type(output) is dict and set(output) == {"status",key,"report","bytes","sha256"}, "completion closed fields")
    require(output["status"] == "PASS" and output[key] == completion["value"]
        and output["report"] == completion["report"], "original completion identity")
    require(type(output["bytes"]) is int and output["bytes"] == len(report_raw)
        and output["sha256"] == sha(report_raw), "original report pin")
    return output

def execute(value, input_raw, input_pin, input_physical, own_pin, own_physical):
    out = absolute(value["output"]); out.mkdir(mode=0o700,parents=False,exist_ok=False)
    report = {"schema":SCHEMA,"status":"FAIL","native_qualification_granted":False,
        "terminal_fields_synthesized":False,"process_cancel_calls":0,"started_ns":time.monotonic_ns(),
        "original_owner_budget":value["producer_owner"],"errors":[],"cleanup_errors":[],
        "input":input_pin,"bridge_source":own_pin}
    captured = [(input_pin,input_physical,2<<20),(own_pin,own_physical,65536)]
    client = None; original = None; before = None; retained_binary = None
    try:
        save(out/"INPUT.json",input_raw)
        original = load_driver(value["driver"],captured)
        config = decode(pin(value["runtime_config"],4<<20,captured))
        host = validate_operator_config(config,value["host"])
        report["ordinary_target"] = {"host":value["host"],"ssh_target":host["ssh_target"],
            "remote_state_dir":host["remote_state_dir"],"execution_mode":host["execution_mode"],
            "controller_state_dir":config["state_dir"]}
        receipt = decode(pin(value["build_receipt"],4<<20,captured))
        require(receipt.get("passed") is True, "actual union build receipt did not pass")
        binary = value["binary"]
        require(binary["source_commit"] == value["runtime_source"]["commit"]
            and binary["source_tree"] == value["runtime_source"]["tree"], "binary source tuple differs")
        raw = pin(binary,1<<30,captured)
        require(raw[:4] == b"\x7fELF", "Runtime artifact is not ELF")
        retained_binary = save(out/"hepta-runtime-executed",raw,0o500)
        for item in value["command_inputs"]: pin(item,64<<20,captured)
        before = {name:original.source_snapshot(value[name+"_source"]) for name in ("core","runtime")}
        for name,snapshot in before.items(): save(out/(name+"-source-before.json"),canonical(snapshot))
        require(os.geteuid() != 0 and os.getuid() == os.geteuid(), "controller must be original nonadministrator")
        client = client_type(original)(retained_binary["path"],value["runtime_config"]["path"],out,"operator")
        tools = client.request("tools/list",{}); names = [x["name"] for x in tools["tools"]]
        require(len(names) == len(set(names)) and {"process_start","process_status","process_read"} <= set(names),
            "ordinary process tools absent or duplicated")
        save(out/"tools-list.json",canonical(tools))
        launched,launch = client.call_preserved("process_start",value["command"],"launch")
        report["launch"] = launch
        require(type(launched.get("job")) is dict and type(launched["job"].get("id")) is str
            and launched["job"]["id"], "actual process_start job ID absent")
        job_id = launched["job"]["id"]; report["job_id"] = job_id
        end = time.monotonic()+value["command"]["timeout_seconds"]+35
        for index in range(1024):
            require(time.monotonic() < end, "observation deadline; original job retained without cancel/restart")
            status,terminal = client.call_preserved("process_status",
                {"host":value["host"],"job_id":job_id},"status-"+str(index))
            require(status.get("job_id") == job_id, "status job differs")
            if status.get("state") in ("succeeded","failed","cancelled","timed_out"):
                report["terminal"] = terminal; break
            time.sleep(0.25)
        else: raise ValueError("original status observation bound")
        read,read_pin = client.call_preserved("process_read",{"host":value["host"],"job_id":job_id,
            "stdout_offset":0,"stderr_offset":0,"limit":16384},"terminal-read")
        report["terminal_read"] = read_pin
        report_raw,ident = capture(value["completion"]["report"],32<<20)
        completion = validate_terminal(status,read,job_id,value["completion"],report_raw)
        prior = {"path":completion["report"],"bytes":completion["bytes"],"sha256":completion["sha256"]}
        captured.append((prior,ident,32<<20)); report["original_report"] = prior
        report["original_trio"] = {"report":prior,
            "terminal":{k:terminal[k] for k in ("path","bytes","sha256")},
            "terminal_read":{k:read_pin[k] for k in ("path","bytes","sha256")}}
        report["status"] = "PASS"
    except BaseException as error:
        report["errors"].append({"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if client is not None:
            report["mcp_original_frames"] = client.frame_records
            try:
                report["mcp_close"] = client.close()
                require(report["mcp_close"]["returncode"] == 0 and report["mcp_close"]["actions"] == ["stdin_eof"]
                    and report["mcp_close"]["reader_closed"], "Rust controller required forced shutdown")
            except BaseException as error:
                report["cleanup_errors"].append({"where":"MCP close","error":repr(error)}); report["status"]="FAIL"
        for item,ident,cap in captured:
            try:
                _,after = capture(item["path"],cap,item)
                require(after == ident, "original input physical identity changed")
            except BaseException as error:
                report["cleanup_errors"].append({"where":item["path"],"error":repr(error)}); report["status"]="FAIL"
        try:
            if original is not None:
                require(sys.modules.get(MODULE_NAME) is original and original.__file__ == value["driver"]["path"]
                    and original.__name__ == MODULE_NAME, "private transport module origin changed")
            if retained_binary is not None:
                _,after = capture(retained_binary["path"],1<<30,retained_binary)
                require(list(after) == retained_binary["physical"], "executed binary identity changed")
            if before is not None:
                after = {name:original.source_snapshot(value[name+"_source"]) for name in ("core","runtime")}
                for name,snapshot in after.items(): save(out/(name+"-source-after.json"),canonical(snapshot))
                require(after == before, "complete source pair changed")
                report["complete_source_pair_unchanged"] = True
        except BaseException as error:
            report["cleanup_errors"].append({"where":"source/module closure","error":repr(error)}); report["status"]="FAIL"
        report["elapsed_seconds"] = (time.monotonic_ns()-report["started_ns"])/1e9
        try: result = save(out/"REPORT.json",canonical(report))
        except BaseException as error:
            error.add_note("Original bridge failures: "+repr(report["errors"]+report["cleanup_errors"]))
            raise
    print(json.dumps({"status":report["status"],"kind":"original-process-bridge",
        "report":result["path"],"bytes":result["bytes"],"sha256":result["sha256"]},sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True); p.add_argument("--expected-input-sha256",required=True)
    p.add_argument("--expected-bridge-sha256",required=True)
    args = p.parse_args()
    for expected in (args.expected_input_sha256,args.expected_bridge_sha256):
        require(re.fullmatch("[0-9a-f]{64}",expected) is not None, "independent SHA spelling")
    raw,ident = capture(args.input,2<<20)
    own,own_ident = capture(__file__,65536)
    require(sha(raw) == args.expected_input_sha256 and sha(own) == args.expected_bridge_sha256,
        "independent input or bridge pin differs")
    value = validate_input(decode(raw))
    return execute(value,raw,{"path":str(absolute(args.input)),"bytes":len(raw),"sha256":sha(raw)},ident,
        {"path":str(absolute(__file__)),"bytes":len(own),"sha256":sha(own)},own_ident)
if __name__ == "__main__":
    raise SystemExit(main())
