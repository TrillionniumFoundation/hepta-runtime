"""Bind the complete reviewed current source to unchanged historical input authorities.

This reader proves complete byte/mode relations and physical input custody only.
It never qualifies the current product or transfers a historical execution result.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat

MAP = ".github/scripts/hia_native_prepare_complete_source_relation.json"
MAP_PIN = {'bytes': 2800861, 'git_blob': 'ef3adcf51b52abbf21f744a4c17cd6e6ac75c769', 'mode': 420, 'sha256': 'd769914b00ca6fcaeff01d8628bf07c44c6d1e051c87d6018e9d101c8d231574'}
AUTHORITIES = {'.github/scripts/hia_native_prepare_projection.json': {'bytes': 191702, 'git_blob': 'a5d9000c5ac88b7551b69300325516cc9e4b633b', 'mode': 420, 'sha256': '4307e47430cdda4d028c782a76cce1d3a9196e107af916484bfd804fb29fdc8e'}, '.github/scripts/hia_runtime_complete_fusion_source_relation.json': {'bytes': 295552, 'git_blob': '602fbe355312dbec61656184695b59045918a5f1', 'mode': 420, 'sha256': 'f6520549726d1836ac8b698ba1b2401c0aa87d20972aaa8b6ce7ad3b84cf9f3a'}, '.github/scripts/hia_runtime_fusion_source_relation.json': {'bytes': 33637, 'git_blob': 'ad85ea974c21177208d5b8aa763ed128c976d733', 'mode': 420, 'sha256': '863f28f5001455db801ca6e824ed253decd7017a99250e19248094e1513f4330'}, '.github/scripts/hia_runtime_helper_source_relation.json': {'bytes': 7546, 'git_blob': 'a0b04e5036de3061498d6b2a7504e903173b983b', 'mode': 420, 'sha256': '6d0a611d4a43b20762509f9c68654d7342d6c81cd99dbbff258193517733ce17'}, '.github/scripts/hia_runtime_joint_source_relation.json': {'bytes': 62849, 'git_blob': 'bf293e77b2f182c216f93f4d559fb5d2ca56760c', 'mode': 420, 'sha256': 'cd25d41d777cd7073090593ced6d08fc9225a588e21a2c853614df070367cfb7'}, '.github/scripts/hia_runtime_product_source_relation.json': {'bytes': 5936, 'git_blob': '673eb83b014825cd818c06dd900974c3c1a8fe57', 'mode': 420, 'sha256': '2b2976f8432aa2decaecf689c88102b8c7662da1510695cb4daf244447c1734f'}, '.github/scripts/hia_runtime_scoped_proof_source_relation.json': {'bytes': 7687, 'git_blob': '591670f2886907261fbfb94612f56dc67b03556f', 'mode': 420, 'sha256': 'b3ab27f2c455cc4faa514f5043a8a0816db89b02a7902884947cd0c6f337b05c'}, 'tests/fixtures/hia_contract_tests_reference_491884.rs': {'bytes': 10387, 'git_blob': '32c0f791934f6f38bf6b76e541b9e94706c36000', 'mode': 420, 'sha256': '0b20969043674adef9aabfb7c32de9b50a3ff37b9548379724eeb5aaad517bbc'}, 'tests/fixtures/hia_protocol_reference_catalog_d022649.json': {'bytes': 233965, 'git_blob': '2cb355307a6a8fcd0b95bf3f42147ae5a9be5857', 'mode': 420, 'sha256': 'b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd'}}
AUTHORITY_PATHS = {'catalog_reference': 'tests/fixtures/hia_protocol_reference_catalog_d022649.json', 'catalog_tests_reference': 'tests/fixtures/hia_contract_tests_reference_491884.rs', 'complete_fusion': '.github/scripts/hia_runtime_complete_fusion_source_relation.json', 'fusion': '.github/scripts/hia_runtime_fusion_source_relation.json', 'helper': '.github/scripts/hia_runtime_helper_source_relation.json', 'joint': '.github/scripts/hia_runtime_joint_source_relation.json', 'product': '.github/scripts/hia_runtime_product_source_relation.json', 'scoped': '.github/scripts/hia_runtime_scoped_proof_source_relation.json', 'workflow': '.github/scripts/hia_native_prepare_projection.json'}
CATALOG_PAIRS = {'src/mcp/hia_contract_tests.rs': {'current': {'bytes': 11847, 'git_blob': 'ae26f785a84587a9f6e5b1303ead438e7b068c12', 'mode': 420, 'sha256': '88dd6477e6f2b86180781596aa73fb3723959888e6c24c49de0e20e9ca17025b'}, 'historical': {'bytes': 10387, 'git_blob': '32c0f791934f6f38bf6b76e541b9e94706c36000', 'mode': 420, 'sha256': '0b20969043674adef9aabfb7c32de9b50a3ff37b9548379724eeb5aaad517bbc'}, 'reference': 'tests/fixtures/hia_contract_tests_reference_491884.rs'}, 'src/mcp/hia_tool_catalog.json': {'current': {'bytes': 233965, 'git_blob': '9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5', 'mode': 420, 'sha256': 'bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26'}, 'historical': {'bytes': 233965, 'git_blob': '2cb355307a6a8fcd0b95bf3f42147ae5a9be5857', 'mode': 420, 'sha256': 'b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd'}, 'reference': 'tests/fixtures/hia_protocol_reference_catalog_d022649.json'}}
SCOPE = {"historical_admission_only": True, "current_product_qualified": False,
         "current_workflow_qualified": False, "historical_pass_relabelled": False,
         "production_activated": False}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def unique(pairs):
    value = {}
    for name, item in pairs:
        require(name not in value, "duplicate complete source relation field")
        value[name] = item
    return value


class Guard:
    """Keep every parent descriptor from before the first map read to terminal."""
    def __init__(self, root):
        self.root = Path(root).absolute()
        self.directories = {}
        self.files = {}
        self.absent = set()
        self._directory(self.root)

    def _directory(self, path):
        if path in self.directories:
            return self.directories[path][0]
        if path != self.root:
            parent = self._directory(path.parent)
        else:
            parent = None
        before = identity(path.lstat())
        require(path.resolve(strict=True) == path and stat.S_ISDIR(before[2]),
                "complete source parent is redirected")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
        fd = os.open(path if parent is None else path.name, flags,
                     **({} if parent is None else {"dir_fd": parent}))
        try:
            require(identity(os.fstat(fd)) == before and identity(path.lstat()) == before,
                    "complete source opened directory identity differs")
        except BaseException:
            os.close(fd)
            raise
        self.directories[path] = (fd, before)
        return fd

    def parents(self, name):
        relative = PurePosixPath(name)
        require(isinstance(name, str) and name and not relative.is_absolute()
                and all(p not in {"", ".", ".."} for p in name.split("/"))
                and "\\" not in name, "ordinary complete source relative path required")
        path = self.root
        for part in relative.parts[:-1]:
            path = path / part
            try:
                path.lstat()
            except FileNotFoundError:
                self.absent.add(path)
                return None
            self._directory(path)
        return self.directories[path][0]

    def terminal(self):
        for path, (fd, before) in self.directories.items():
            require(identity(os.fstat(fd)) == before and identity(path.lstat()) == before,
                    "complete source parent changed during admission")
        for path, before in self.files.items():
            require(identity(path.lstat()) == before,
                    "complete source input changed during admission")
        for path in self.absent:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            raise ValueError("complete source absent member appeared during admission")

    def read(self, name, *, optional=False, maximum=1024 * 1024):
        self.terminal()
        parent = self.parents(name)
        path = self.root / name
        if parent is None:
            require(optional, "required complete source parent is absent: " + name)
            self.absent.add(path)
            return None
        try:
            before = identity(path.lstat())
        except FileNotFoundError:
            require(optional, "required complete source input is absent: " + name)
            self.absent.add(path)
            return None
        require(stat.S_ISREG(before[2]) and before[3] == 1
                and 0 <= before[6] <= maximum,
                "ordinary bounded single-link complete source input required: " + name)
        fd = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            actual = identity(os.fstat(stream.fileno()))
            require(actual == before, "complete source opened file identity differs: " + name)
            raw = stream.read(maximum + 1)
            require(len(raw) == actual[6] and len(raw) <= maximum
                    and identity(os.fstat(stream.fileno())) == actual
                    and identity(path.lstat()) == actual,
                    "complete source opened file changed while reading: " + name)
        self.files[path] = before
        self.terminal()
        return raw, stat.S_IMODE(before[2])

    def close(self):
        for fd, _ in self.directories.values():
            os.close(fd)
        self.directories.clear()


def replay(payload, edits, *, reverse=False):
    require(isinstance(edits, list), "complete source edit list required")
    result = []
    cursor = 0
    shift = 0
    old_end = 0
    for edit in edits:
        require(isinstance(edit, dict) and set(edit) == {"offset", "before", "after"}
                and type(edit["offset"]) is int and edit["offset"] >= old_end,
                "ordered complete source edit required")
        before = base64.b64decode(edit["before"], validate=True)
        after = base64.b64decode(edit["after"], validate=True)
        require(before != after, "complete source edit is not a change")
        offset = edit["offset"] + (shift if reverse else 0)
        old_end = edit["offset"] + len(before)
        old, new = (after, before) if reverse else (before, after)
        require(cursor <= offset <= len(payload) and payload[offset:offset + len(old)] == old,
                "complete source replay preimage differs")
        result.extend((payload[cursor:offset], new))
        cursor = offset + len(old)
        shift += len(after) - len(before)
    result.append(payload[cursor:])
    return b"".join(result)


def checked_pin(raw, mode, expected, label):
    require(({**pin(raw), "mode": mode} == expected if expected is not None else raw == b""),
            "complete source endpoint differs: " + label)


def fixed_pairs(authorities):
    result = {}
    def add(name, domain, current, historical):
        require(domain not in result.setdefault(name, {}), "duplicate retained source endpoint")
        result[name][domain] = {"current": current, "historical_input": historical}
    for domain in ("product", "helper", "fusion", "joint", "scoped"):
        value = authorities[AUTHORITY_PATHS[domain]]
        for name, row in value["files"].items():
            add(name, domain, row["current"], row["historical_input"])
    complete = authorities[AUTHORITY_PATHS["complete_fusion"]]
    for name, row in complete["files"].items():
        add(name, "complete_fusion", row["current"], row["native"])
    workflow = authorities[AUTHORITY_PATHS["workflow"]]
    for name, row in workflow["files"].items():
        add(name, "workflow", None, {**row["historical_input"], "mode": 0o644})
    for name, row in CATALOG_PAIRS.items():
        add(name, "catalog", row["current"], row["historical"])
    return result


def final_endpoint(name, pairs, excluded):
    if name in excluded:
        return "excluded-documentation", pairs["complete_fusion"]["historical_input"]
    narrow = [v["historical_input"] for d, v in pairs.items() if d != "complete_fusion"]
    if narrow:
        require(all(v == narrow[0] for v in narrow), "retained complete source endpoints conflict")
        endpoint = narrow[0]
    else:
        endpoint = pairs["complete_fusion"]["historical_input"]
    if any(d in pairs for d in ("product", "helper", "fusion", "joint")):
        domain = "product"
    elif "workflow" in pairs:
        domain = "workflow"
    elif "catalog" in pairs:
        domain = "catalog"
    elif "scoped" in pairs:
        domain = "scoped"
    else:
        domain = "complete-fusion"
    return domain, endpoint


def capture(source):
    guard = Guard(source)
    try:
        map_raw, map_mode = guard.read(MAP, maximum=16 * 1024 * 1024)
        require({**pin(map_raw), "mode": map_mode} == MAP_PIN,
                "complete frozen current source relation changed")
        relation = json.loads(map_raw, object_pairs_hook=unique)
        require(set(relation) == {"schema", "source_base_commit", "source_base_tree",
                "current_product_source_commit", "historical_input_commit", "retained_authorities",
                "files", "scope"}
                and relation["schema"] == "hepta.runtime.complete-current-source-historical-input-relation.v1"
                and relation["scope"] == SCOPE and relation["retained_authorities"] == AUTHORITIES,
                "complete current source relation scope differs")
        authorities = {}
        authority_raw = {}
        for name, expected in AUTHORITIES.items():
            raw, mode = guard.read(name)
            checked_pin(raw, mode, expected, name)
            authority_raw[name] = raw
            if name.endswith(".json"):
                authorities[name] = json.loads(raw, object_pairs_hook=unique)
        expected_pairs = fixed_pairs(authorities)
        files = relation["files"]
        require(set(files) == set(expected_pairs), "complete current source inventory differs")
        complete = authorities[AUTHORITY_PATHS["complete_fusion"]]
        excluded = {n for n, r in complete["files"].items()
                    if not r["selected_by_original_historical_domain"]}
        require(len(complete["files"]) == 39 and len(excluded) == 4,
                "retained complete fusion inventory differs")
        selected = set(files) - excluded
        actual_bytes = {}
        actual = {}
        for name in sorted(files):
            value = guard.read(name, optional=True)
            actual_bytes[name] = value
            actual[name] = {**pin(value[0]), "mode": value[1]} if value is not None else None
        doc_presence = [actual[n] is not None for n in excluded]
        require(all(doc_presence) or not any(doc_presence),
                "complete source has a partial excluded documentation tuple")
        current = all(actual[n] == files[n]["current"] for n in selected)
        projected = all(actual[n] == files[n]["historical_input"] for n in selected)
        require(current != projected, "complete source tuple is mixed or unknown")
        if projected:
            require(not any(doc_presence), "projected original source contains excluded documentation")
        elif all(doc_presence):
            require(all(actual[n] == files[n]["current"] for n in excluded),
                    "complete source excluded documentation differs")
        restored = {}
        observed_checks = {}
        for name, row in sorted(files.items()):
            require(set(row) == {"domain", "current", "historical_input", "source_base",
                                  "edits", "base_edits", "proofs"},
                    "complete source file relation fields differ")
            domain, endpoint = final_endpoint(name, expected_pairs[name], excluded)
            require(row["domain"] == domain and row["historical_input"] == endpoint
                    and set(row["proofs"]) == set(expected_pairs[name]),
                    "complete source retained endpoint inventory differs: " + name)
            for witness, fixed in expected_pairs[name].items():
                proof = row["proofs"][witness]
                require(set(proof) == {"current", "historical_input", "current_edits", "historical_edits"}
                        and proof["historical_input"] == fixed["historical_input"]
                        and (witness == "workflow" or proof["current"] == fixed["current"]),
                        "complete source retained fixed endpoint differs: " + name)
            if name in excluded and actual_bytes[name] is None:
                continue
            if current:
                raw, mode = actual_bytes[name]
            else:
                value = actual_bytes[name]
                previous = b"" if value is None else value[0]
                mode = row["current"]["mode"]
                raw = replay(previous, row["edits"])
            checked_pin(raw, mode, row["current"], name + ":current")
            previous = replay(raw, row["edits"], reverse=True)
            checked_pin(previous, mode, row["historical_input"], name + ":historical")
            require(replay(previous, row["edits"]) == raw, "complete source forward replay differs")
            if projected and name in selected:
                require(previous == (b"" if actual_bytes[name] is None else actual_bytes[name][0]),
                        "complete projected source does not match its physical input")
            base = replay(raw, row["base_edits"], reverse=True)
            checked_pin(base, mode, row["source_base"], name + ":base")
            require(replay(base, row["base_edits"]) == raw, "complete source base forward differs")
            for witness, fixed in expected_pairs[name].items():
                proof = row["proofs"][witness]
                earlier = replay(raw, proof["current_edits"], reverse=True)
                historical = replay(raw, proof["historical_edits"], reverse=True)
                checked_pin(earlier, mode, proof["current"], name + ":" + witness + ":current")
                checked_pin(historical, mode, fixed["historical_input"], name + ":" + witness + ":historical")
                require(replay(earlier, proof["current_edits"]) == raw
                        and replay(historical, proof["historical_edits"]) == raw,
                        "complete retained endpoint forward differs")
                if witness == "workflow":
                    original = historical
                    definition = authorities[AUTHORITY_PATHS["workflow"]]["files"][name]
                    for edit in definition["edits"]:
                        before, after = edit["old"].encode(), edit["current"].encode()
                        require(before and original.count(before) == edit["count"] and edit["count"] > 0,
                                "retained workflow forward source differs")
                        original = original.replace(before, after)
                    require(original == earlier, "retained workflow complete endpoint differs")
                if witness == "catalog":
                    require(historical == authority_raw[CATALOG_PAIRS[name]["reference"]],
                            "retained complete catalog input differs")
            if name in selected:
                restored[name] = previous if row["historical_input"] is not None else None
            observed_checks[name] = sorted(row["proofs"])
        require(set(restored) == selected, "complete original source projection inventory differs")
        guard.terminal()
        receipt = {
            "relation": pin(map_raw), "relation_mode": map_mode,
            "profile": ("current-complete-documentation" if all(doc_presence) else
                        "current-original-domain") if current else "already-projected-original-inputs",
            "current_source_observed": current,
            "current_product_source_commit": relation["current_product_source_commit"] if current else None,
            "source_base_commit": relation["source_base_commit"],
            "source_base_tree": relation["source_base_tree"],
            "complete_source_tuple": actual,
            "selected_original_domain": sorted(selected),
            "excluded_original_domain": sorted(excluded),
            "excluded_documentation_observed": all(doc_presence),
            "observed_forward_and_inverse_endpoints": observed_checks,
            "unobserved_excluded_paths": sorted(excluded) if not any(doc_presence) else [],
            "removed_from_private_projection": sorted(n for n, b in restored.items() if b is None),
            "physical_file_identities": {str(p.relative_to(guard.root)): list(v)
                                         for p, v in sorted(guard.files.items())},
            "physical_parent_identities": {str(p): list(v) for p, (_, v) in sorted(guard.directories.items())},
            "observed_absent_paths": sorted(str(p) for p in guard.absent),
            **SCOPE,
        }
        return restored, relation, receipt
    finally:
        guard.close()
