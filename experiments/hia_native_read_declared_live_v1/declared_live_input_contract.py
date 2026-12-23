"""Closed source selection for the declared Native Read live input author.

The operator pins the plan and the separate declaration before capture. These
data checks do not authenticate component reports or authorize a Worker.
"""
from __future__ import annotations
from live_input_common import absolute, decode, digest, pin, require, wire

CORE = {"commit": "b0a7ad3ff2c01f1f68e4b03461c470bca355343b",
        "tree": "faeef7be357e82266abcccf92058d463ad46eb5e"}
CORE_FILES = 4765
CORE_BYTES = 146938450
RUNTIME = {"commit": "40428d518ea2c03e55283f722cb1b4e8d8870bcd",
           "tree": "fc59bfd9de474fa5df707bb296bf31aadf82b5ee"}
CHECKER_PINS = {
    "legacy": {"bytes": 41555, "sha256": "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1"},
    "evidence": {"bytes": 55242, "sha256": "975fc0f6c74234e2ddf415f81c77ec91bf87180b43737c6168b2b021afe1509d"},
    "entry": {"bytes": 41372, "sha256": "d2ba719162f49d64cf3ca881fb1161f7fd9d8c194829da8df15057f6ac2058af"},
}
CATALOG = {"bytes": 451805, "sha256": "12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd"}
RETAINED_B3 = {"bytes": 628108, "sha256": "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
PROFILE = "linux-x86_64-native-read-word-declared-operator-snapshot-v2"
SELECTION = "operator-pinned-native-read-declared-v2"
DOMAIN_SCHEMA = "hepta.hia.native-read-evidence-domain.v1"
DOMAIN_PROFILE = "native-read-word-declared-source-domain-v1"
SOURCE_PREFIX = "experiments/hia_native_worker_read_declared_v1/"
ROLES = {"artifact", "business", "carrier", "launcher", "request", "store"}
REPORTS = {
    "installation": ("hepta.hia.declared-word-read-set-install-development.v1",
                     "declared-native-word-read-set-install-development-v1"),
    "capsule": ("hepta.hia.declared-native-word-read-capsule.v1",
                "declared-native-word-read-capsule-development-v1"),
    "ordinary_read": ("hepta.hia.declared-word-read-worker-development.v1",
                      "declared-native-word-read-worker-development-v1"),
}
AUTHOR_FILES = {"author_live_inputs.py", "live_input_common.py",
                "live_policy_relation.py", "declared_live_input_contract.py"}
PLAN_FIELDS = {"schema", "author_sources", "authority", "capsule", "collection",
    "components", "helper_core", "installed_root", "native_identity", "output",
    "policy", "retained_b3", "runtime_checker_source", "runtime_checkers",
    "evidence_domain"}
POLICY_FILES = {"build.json", "manifest.json", "installed-release-ledger.image.bin",
    "installed-release-ledger.input.bin", "installed-release-ledger.output.bin",
    "installed-release-ledger.receipt.json", "installed-release-ledger.request.json",
    "installed-release-ledger.stderr.log", "installed-release-ledger.stdout.log"}


def closed(value, fields, label):
    require(type(value) is dict and set(value) == set(fields), "closed " + label + " required")
    return value


def hexadecimal(value, length):
    require(type(value) is str and len(value) == length
            and all(c in "0123456789abcdef" for c in value), "complete lowercase identity required")
    return value


def git_pair(value):
    closed(value, ("commit", "tree"), "source Git pair")
    for entry in value.values():
        hexadecimal(entry, 40)
        require(entry != "0" * 40, "nonzero source Git pair required")
    return value


def pin_row(value, maximum, *, external=False, nonempty=True):
    closed(value, ("path", "bytes", "sha256") if external else ("bytes", "sha256"),
           "external input pin" if external else "input pin")
    require(type(value["bytes"]) is int and int(nonempty) <= value["bytes"] <= maximum,
            "bounded complete input extent required")
    hexadecimal(value["sha256"], 64)
    if external:
        absolute(value["path"])
    return {key: value[key] for key in ("bytes", "sha256")}


def validate_plan_source(payload):
    closed(payload, PLAN_FIELDS, "declared live input plan")
    require(payload["schema"] == "hepta.hia.native-read-declared-live-inputs-plan.v1",
            "explicit declared live input plan required")
    core = closed(payload["helper_core"], ("git", "files", "bytes", "root", "rows"), "helper Core")
    require(core["git"] == CORE and type(core["files"]) is int and core["files"] == CORE_FILES
            and type(core["bytes"]) is int and core["bytes"] == CORE_BYTES,
            "fixed helper Core source differs")
    absolute(core["root"]); pin_row(core["rows"], 2 << 20, external=True)
    require(payload["runtime_checker_source"] == RUNTIME, "fixed Runtime checker source differs")
    checkers = closed(payload["runtime_checkers"], CHECKER_PINS, "Runtime checker closure")
    for name, row in checkers.items():
        require(pin_row(row, 1 << 20, external=True) == CHECKER_PINS[name],
                "complete frozen data-checker bytes differ: " + name)
    for name, maximum in (("capsule", 1 << 20), ("collection", 64 << 20),
                          ("native_identity", 65536), ("evidence_domain", 65536)):
        pin_row(payload[name], maximum, external=True)
    require(pin_row(payload["retained_b3"], 1 << 20, external=True) == RETAINED_B3,
            "selected retained B3 differs")
    closed(payload["author_sources"], AUTHOR_FILES, "author source closure")
    for row in payload["author_sources"].values():
        pin_row(row, 1 << 20, external=True)
    closed(payload["policy"], POLICY_FILES, "original policy relation")
    for row in payload["policy"].values():
        pin_row(row, 2 << 20, external=True, nonempty=False)
    absolute(payload["output"]); absolute(payload["installed_root"])
    closed(payload["components"], REPORTS, "three declared component reports")


def validate_declaration(raw, expected_sha256):
    hexadecimal(expected_sha256, 64)
    require(type(raw) is bytes and 0 < len(raw) <= 65536 and digest(raw) == expected_sha256,
            "independently pinned declaration bytes differ")
    domain = decode(raw)
    closed(domain, ("schema", "profile", "source_prefix", "source_files", "source", "evidence"),
           "declared source domain")
    require(wire(domain) == raw and domain["schema"] == DOMAIN_SCHEMA
            and domain["profile"] == DOMAIN_PROFILE and domain["source_prefix"] == SOURCE_PREFIX
            and type(domain["source_files"]) is int and domain["source_files"] == CORE_FILES,
            "canonical current declared source protocol differs")
    source = closed(domain["source"], ("core", "core_snapshot", "retained_b3", "catalog", "source_profiles"),
                    "declared business source")
    require(source["core"] == CORE and source["catalog"] == CATALOG
            and source["retained_b3"] == RETAINED_B3, "current business source tuple differs")
    pin_row(source["core_snapshot"], 8 << 20)
    closed(source["source_profiles"], ROLES, "complete declared producer closure")
    for row in source["source_profiles"].values():
        git_pair(row)
    closed(domain["evidence"], REPORTS, "declared report family")
    for name, row in domain["evidence"].items():
        closed(row, ("schema", "profile", "producer"), "declared report slot")
        require((row["schema"], row["profile"]) == REPORTS[name], "declared report protocol differs")
        git_pair(row["producer"])
    return domain


def validate_component_selection(components, domain):
    closed(components, REPORTS, "three declared component reports")
    for name, selected in components.items():
        closed(selected, ("producer", "report"), "declared component selection")
        require(selected["producer"] == domain["evidence"][name]["producer"],
                "declared component source differs: " + name)
        pin_row(selected["report"], 4 << 20, external=True)


def validate_business_source(subject, reports, components, domain):
    require(subject["source"] == domain["source"], "complete declared business source tuple differs")
    closed(reports, REPORTS, "complete declared original reports")
    validate_component_selection(components, domain)
    for name, captured in reports.items():
        raw = captured.raw
        expected = domain["evidence"][name]
        value = decode(raw)
        require(pin(raw) == pin_row(components[name]["report"], 4 << 20, external=True)
                and value["schema"] == expected["schema"]
                and value["profile"] == expected["profile"],
                "complete declared original report differs: " + name)
