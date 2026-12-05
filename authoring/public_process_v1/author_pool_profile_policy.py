#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author native pool profile decisions from the complete original Rust authority."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFERENCES = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/host_processes_config_native_jobs.hepta":
        "e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f",
    "native/host_processes_config_native_jobs_composition.json":
        "28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1",
    "src/mcp/runtime/ssh_observation_profile.rs":
        "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "src/mcp/runtime/config.rs":
        "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
    "src/mcp/runtime/ssh_observation_validation.rs":
        "a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
}
ERRORS = [
    "observation profile path is not UTF-8",
    "unsupported observation profile path",
    "unsupported observation profile inode or byte bound",
    "observation executable is not executable",
    "observation executable capabilities are unsupported",
    "observation socket directory must be private and account-owned",
    "observation socket is not private and account-owned",
    "out of range integral type conversion attempted",
    "observation profile needs exact lowercase SHA256 pins",
    "unsupported observation SSH config syntax",
    "unsupported observation SSH config line",
    "unsupported observation SSH config directive",
    "unsupported observation SSH host pattern",
    "unsupported observation SSH config value",
    "undeclared observation known-hosts input",
    "unsupported observation global known-hosts input",
    "unsupported observation authentication policy",
    "observation agent forwarding is unsupported",
    "unsupported observation SSH port",
    "unsupported observation SSH timeout",
    "unsupported observation master setting",
    "unsupported observation SSH agent response",
    "observation SSH agent identities bound",
    "truncated agent frame",
    "truncated agent identity",
    "extra agent identity bytes",
    "observation validation cancelled or expired before authority acceptance"
]

def writer(name, text):
    raw = text.encode()
    lines = [f"def {name}(o:mutbuf,at:u64,write:u64) -> u64:", "    if write==1:"]
    cursor = 0
    while cursor + 8 <= len(raw):
        lines.append(f"        put(o,at+{cursor},{int.from_bytes(raw[cursor:cursor + 8], 'little')})")
        cursor += 8
    for offset in range(cursor, len(raw)):
        lines.append(f"        store(o,at+{offset},{raw[offset]})")
    lines.append(f"    return at+{len(raw)}")
    return "\n".join(lines)

def generated():
    out = []
    choices = ["def plain_error(o:mutbuf,at:u64,code:u64,write:u64) -> u64:"]
    for code, message in enumerate(ERRORS, 1):
        label = f"error_{code}"
        choices += [f"    if code=={code}:", f"        return {label}(o,at,write)"]
        out.append(writer(label, message))
    out.append("\n".join((*choices, "    return at")))
    out += [
        writer("utf8_incomplete", "incomplete utf-8 byte sequence from index "),
        writer("utf8_invalid", "invalid utf-8 sequence of "),
        writer("utf8_bytes", " bytes from index "),
    ]
    directives = (
        "batchmode", "connecttimeout", "controlmaster", "forwardagent",
        "globalknownhostsfile", "host", "hostkeyalias", "hostname", "port",
        "stricthostkeychecking", "user", "userknownhostsfile",
    )
    lines = ["def directive(s:readbuf,at:u64,n:u64) -> u64:"]
    for key, text in enumerate(directives, 1):
        raw = text.encode()
        checks = [f"n=={len(raw)}"]
        for offset in range(0, len(raw), 8):
            value = raw[offset:offset + 8]
            checks.append(f"literal(s,at+{offset},{len(value)},{int.from_bytes(value, 'little')},1)==1")
        lines += ["    if " + " and ".join(checks) + ":", f"        return {key}"]
    out.append("\n".join((*lines, "    return 0")))
    return "\n\n".join(out)

def derive(runtime, hepta):
    inputs = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in inputs.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[name]:
            raise ValueError("Pool profile authority differs: " + name)
    path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("pool_profile_source_support", path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(inputs[path.relative_to(runtime).as_posix()], str(path), "exec"), support.__dict__)
    original = inputs["native/host_processes_config_native_jobs.hepta"]
    baseline = json.loads(inputs["native/host_processes_config_native_jobs_composition.json"])
    support.require(support.identity(original) == baseline["source"], "Profile import composition differs")
    roots = {name: baseline["names"][name] for name in ("valid_utf8", "put")}
    roots["load"] = baseline["names"]["read64"]
    constants = {
        "INVALID": 0xffffffff, "SHORT": 0xfffffffe,
        "REQUEST": support.WORD("HPOPP001"), "RESPONSE": support.WORD("HPOPR001"),
        "DEV_NULL": support.WORD("/dev/nul"), "YES": support.WORD("yes"),
        "NO": support.WORD("no"), "AUTO": support.WORD("auto"),
    }
    path = HERE / "pool_profile_policy.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(
        support.tools(hepta), original, roots, pseudo.decode() + "\n\n" + generated(),
        constants, "runtime_public_process_pool_profile_policy_v1")
    support.require(path.read_bytes() == pseudo and
                    all((runtime / name).read_bytes() == value for name, value in inputs.items()),
                    "Pool profile authority changed during generation")
    proof.update(
        schema="hepta.runtime.public-process.pool-profile-policy-author.v1",
        aliases=aliases, original_references=REFERENCES, pseudo=support.identity(pseudo),
        author=support.identity(Path(__file__).read_bytes()),
        request_header_bytes=64, response_header_bytes=64,
        operations=["absolute-path", "lowercase-sha256", "ssh-config", "literal-host-name",
                    "agent-identities-frame", "checked-file", "stamp-equality",
                    "socket-stamp", "private-directory", "absolute-deadline"],
        hashing_and_effect_execution_claimed=False, public_route_qualified=False)
    return raw, support.ENCODE(proof)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = args.output / "public_process_pool_profile_policy_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(proof)

if __name__ == "__main__":
    main()
