#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the full pool SSH argv and effective-config decision in HIA."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import struct
from types import ModuleType

HERE = Path(__file__).resolve().parent
PREFIX = "public_process_pool_ssh_policy_v1"
PINS = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/host_processes_config_native_jobs.hepta": "e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f",
    "native/host_processes_config_native_jobs_composition.json": "28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1",
    "src/mcp/runtime/ssh_observation_pool.rs": "6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a",
    "src/mcp/runtime/ssh_observation_profile.rs": "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "authoring/public_process_v1/pool_profile_policy.pseudo": "e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
}
DISABLED = (
    "forwardagent", "forwardx11", "permitlocalcommand", "forkafterauthentication",
    "controlpersist", "proxyusefdpass", "passwordauthentication", "kbdinteractiveauthentication",
    "gssapiauthentication", "hostbasedauthentication", "addkeystoagent", "updatehostkeys",
    "verifyhostkeydns", "checkhostip", "canonicalizehostname",
)
REQUIRED = ("batchmode", "stricthostkeychecking", "clearallforwardings", "pubkeyauthentication")
FIELDS = DISABLED + REQUIRED + ("identityfile", "certificatefile", "pkcs11provider", "knownhostscommand",
    "preferredauthentications", "securitykeyprovider", "identityagent", "userknownhostsfile",
    "globalknownhostsfile", "controlpath", "proxycommand", "controlmaster", "remotecommand")
LITERALS = {"EMPTY": "", "NO": "no", "FALSE": "false", "YES": "yes", "TRUE": "true",
    "NONE": "none", "PUBLICKEY": "publickey", "INTERNAL": "internal", "DEVNULL": "/dev/null",
    "FALSE_PATH": "/usr/bin/false"}
ERRORS = (
    "host is outside observation profile",
    "observation SSH effective guards unavailable",
    "observation SSH default credentials are not closed",
    "observation SSH disabled guard is not effective",
    "observation SSH required guard is not effective",
    "observation SSH undeclared credential/provider",
    "observation SSH effective profile differs",
)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def original_items(text):
    # Complete method spans bounded by their original next method; no edits.
    arguments = text[text.index("\tfn arguments(\n"):text.index("\tfn command(&self, args:")]
    effective = text[text.index("\tasync fn effective(\n"):text.index("\tfn background(\n")]
    mode = text[text.index("#[derive(Clone, Copy)]\nenum Mode"):text.index("#[derive(Clone, Copy)]\nenum Mode") +
        len("#[derive(Clone, Copy)]\nenum Mode {\n\tMaster,\n\tSlave,\n}\n")]
    assert mode == "#[derive(Clone, Copy)]\nenum Mode {\n\tMaster,\n\tSlave,\n}\n"
    return arguments, effective, mode


def packed(arguments):
    return b"".join(struct.pack("<Q", len(raw)) + raw for raw in (a.encode() for a in arguments))


def stores(raw, at="at", indent="        "):
    out = []
    for i in range(0, len(raw) // 8 * 8, 8):
        out.append(f"{indent}put(o,{at}+{i},{int.from_bytes(raw[i:i+8], 'little')})")
    for i in range(len(raw) // 8 * 8, len(raw)):
        out.append(f"{indent}store(o,{at}+{i},{raw[i]})")
    return out


def writer(name, raw):
    return "\n".join([f"def {name}(o:mutbuf,at:u64,write:u64) -> u64:", "    if write==1:",
        *stores(raw), f"    return at+{len(raw)}"])


def comparison(raw):
    checks = [f"n=={len(raw)}"]
    for i in range(0, len(raw), 8):
        part = raw[i:i+8]
        checks.append(f"literal(s,at+{i},{len(part)},{int.from_bytes(part, 'little')})==1")
    return " and ".join(checks)


def generated(arguments, effective):
    block = arguments[arguments.index("let mut options:"):arguments.index("\n\t\t]\n\t\t.into_iter()")]
    pairs = re.findall(r'\("([A-Za-z0-9]+)", "([^"\\]*)"\)', block)
    assert len(pairs) == 30 and pairs[0] == ("BatchMode", "yes") and pairs[-1] == ("GlobalKnownHostsFile", "/dev/null")
    for expected in (DISABLED, REQUIRED, ("identityfile", "certificatefile"), ("pkcs11provider", "knownhostscommand")):
        exact = re.findall(r'"([^"\\]*)"', effective[effective.index("for key in ["):effective.index("] {", effective.index("for key in ["))])
        assert tuple(exact) == expected
        effective = effective[effective.index("] {", effective.index("for key in [")) + 3:]
    pieces = [writer("argv_prefix", packed(("/usr/bin/ssh", "-F"))),
        writer("argv_effective", packed(("-G",))),
        writer("argv_options", packed(("-T",) + tuple(x for k, v in pairs for x in ("-o", k + "=" + v)))),
        writer("argv_master", packed(("-o", "ControlMaster=yes", "-o", "ProxyCommand=none", "-N", "-n", "--"))),
        writer("argv_slave", packed(("-o", "ControlMaster=no", "-o", "ProxyCommand=/usr/bin/false", "--")))]
    for name, key in (("agent", "IdentityAgent="), ("known", "UserKnownHostsFile="), ("control", "ControlPath=")):
        prefix = packed(("-o",))
        data = key.encode()
        pieces.append("\n".join([f"def argv_{name}(o:mutbuf,at:u64,s:readbuf,start:u64,n:u64,write:u64) -> u64:",
            "    if write==1:", *stores(prefix), f"        put(o,at+{len(prefix)},n+{len(data)})",
            *stores(data, f"at+{len(prefix)+8}"), f"        copy_range(o,s,at+{len(prefix)+8+len(data)},start,n)",
            f"    return at+{len(prefix)+8+len(data)}+n"]))
    dispatch = ["def error_text(o:mutbuf,at:u64,code:u64,write:u64) -> u64:"]
    for i, message in enumerate(ERRORS, 1):
        pieces.append(writer("error_" + str(i), message.encode()))
        dispatch.extend((f"    if code=={i}:", f"        return error_{i}(o,at,write)"))
    pieces.append("\n".join((*dispatch, "    return at")))
    pieces.extend(writer(name, message.encode()) for name, message in (
        ("utf8_incomplete", "incomplete utf-8 byte sequence from index "),
        ("utf8_invalid", "invalid utf-8 sequence of "), ("utf8_bytes", " bytes from index ")))
    fields = ["def field_id(s:readbuf,at:u64,n:u64) -> u64:"]
    for i, name in enumerate(FIELDS, 1):
        fields.extend(("    if " + comparison(name.encode()) + ":", f"        return {i}"))
    pieces.append("\n".join((*fields, "    return 0")))
    literals = ["def literal_id(s:readbuf,at:u64,n:u64,key:u64) -> u64:"]
    for i, value in enumerate(LITERALS.values(), 1):
        literals.extend((f"    if key=={i}:", "        return choose(" + comparison(value.encode()) + ",1,0)"))
    pieces.append("\n".join((*literals, "    return 0")))
    return "\n\n".join(pieces) + "\n", pairs


def derive(runtime, hepta):
    source = {name: (runtime / name).read_bytes() for name in PINS}
    assert all(identity(raw)["sha256"] == PINS[name] for name, raw in source.items())
    original = source["src/mcp/runtime/ssh_observation_pool.rs"].decode()
    arguments, effective, mode = original_items(original)
    assert all(message in arguments + effective for message in ERRORS)
    literals, options = generated(arguments, effective)
    old_policy = source["authoring/public_process_v1/pool_profile_policy.pseudo"].decode()
    selected = []
    for name in ("utf8_width", "utf8_error_width", "utf8_error_at", "utf8_error_size", "decimal"):
        node, = [x for x in ast.parse(old_policy).body if isinstance(x, ast.FunctionDef) and x.name == name]
        selected.append(ast.get_source_segment(old_policy, node))
    selected_text = "\n\n".join(selected) + "\n"
    path = runtime / "authoring/public_publication_v1/source_support.py"
    support = ModuleType("pool_ssh_source_support")
    support.__file__ = str(path)
    exec(compile(source[path.relative_to(runtime).as_posix()], str(path), "exec", dont_inherit=True), support.__dict__)
    baseline = source["native/host_processes_config_native_jobs.hepta"]
    composition = json.loads(source["native/host_processes_config_native_jobs_composition.json"])
    assert composition["source"] == support.identity(baseline)
    roots = {name: composition["names"][name] for name in ("valid_utf8", "put")}
    roots["load"] = composition["names"]["read64"]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, RESOURCE=0xfffffffc,
        WORK_BYTES=1280, FIELD_TABLE=256, MAX_OUTPUT=4294901760,
        REQUEST=support.WORD("HPOSHQ01"), RESPONSE=support.WORD("HPOSHP01"), PROFILE=support.WORD("HPOPCP01"))
    constants.update({"L_" + name: i for i, name in enumerate(LITERALS, 1)})
    pseudo = (HERE / "pool_ssh_policy.pseudo").read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots,
        pseudo.decode() + "\n" + selected_text + literals, constants, "runtime_public_process_pool_ssh_policy_v1")
    assert (HERE / "pool_ssh_policy.pseudo").read_bytes() == pseudo
    assert all((runtime / name).read_bytes() == value for name, value in source.items())
    proof.update(schema="hepta.runtime.pool-ssh-policy-author.v1", aliases=aliases,
        original_references=PINS, original_methods={name: identity(value.encode()) for name, value in
            (("arguments", arguments), ("effective", effective), ("Mode", mode))},
        pseudo=identity(pseudo), author=identity(Path(__file__).read_bytes()),
        original_utf8_predicate_and_decimal_full_functions=identity(selected_text.encode()),
        generated_literals=identity(literals.encode()), fixed_options=options, dynamic_options=5,
        exact_effective_field_order=list(FIELDS), workspace_bytes=1280, request_header_bytes=96,
        response_header_bytes=64, profile_view_header_bytes=256,
        private_profile_view_required=True, source_only_utf8_socket_domain=True,
        actual_profile_capability_qualified=False, ssh_execution_qualified=False,
        public_pool_qualified=False, public_route_qualified=False)
    return raw, support.ENCODE(proof), pseudo


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    raw, proof, pseudo = derive(a.runtime.resolve(strict=True), a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / (PREFIX + ".hepta")).write_bytes(raw)
    (a.output / (PREFIX + ".pseudo")).write_bytes(pseudo)
    (a.output / (PREFIX + "_composition.json")).write_bytes(proof)
    print(json.dumps(dict(status="PASS", source=identity(raw), composition=identity(proof))))


if __name__ == "__main__":
    main()
