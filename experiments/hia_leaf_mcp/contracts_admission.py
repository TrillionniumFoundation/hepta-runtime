"""Real framed protocol controls with a transient, minimum-sized evidence fixture."""

from hashlib import sha256
import json
from pathlib import Path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
assert (
    __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
)
assert (
    len(sys.argv) >= 6
    and sys.argv[4] == "--evidence"
    and sys.argv[6:] in ([], ["--wsp"])
)
OPTIONS = sys.argv[6:]
WSP = bool(OPTIONS)
COUNT = 12 if WSP else 9
EXPECTED = "v5-arm-complete/reply.json" if WSP else "v5-leaf-contract/reply.json"
ADDED = json.loads((HERE / "wsp.lock.json").read_bytes())["files"] if WSP else {}
CMD = [sys.executable, "-I", "-S", "-B", str(HERE / "server.py"), *sys.argv[1:4]]
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
SOURCE = Path(sys.argv[5])
VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
PROFILE = (
    {"name": "hia_leaf_wsp_plans", "arguments": {"rule": "quality"}}
    if WSP
    else {"name": "hia_leaf_contract_profile", "arguments": {}}
)


def result(data):
    if WSP:
        assert data["selected"] is None and [x["index"] for x in data["accepted"]] == [
            1
        ]
        return data["accepted"][0]
    return data


def frame(n, method, params=None):
    q = {"jsonrpc": "2.0", "method": method}
    if n is not None:
        q["id"] = n
    if params is not None:
        q["params"] = params
    return json.dumps(q, separators=(",", ":")).encode() + b"\n"


def init(version):
    return frame(
        0,
        "initialize",
        dict(
            protocolVersion=version,
            clientInfo=dict(name="admission", version="1"),
            capabilities={},
        ),
    ) + frame(None, "notifications/initialized")


def drive(path, version):
    call = init(version) + frame(1, "tools/list")
    for n in (2, 3, 4):
        call += frame(n, "tools/call", PROFILE)
    for n in (2, 3):
        call += frame(None, "notifications/cancelled", dict(requestId=n))
    call += frame(
        5, "tools/call", {**PROFILE, "_meta": {"progressToken": "recovered"}}
    ) + frame(6, "ping")
    assert len(call) <= 4096
    p = subprocess.run(
        [*CMD, "--evidence", str(path), *OPTIONS],
        input=call,
        env=ENV,
        capture_output=True,
        timeout=160,
        check=True,
    )
    assert not p.stderr
    rows = [json.loads(b) for b in p.stdout.splitlines()]
    replies = {r["id"]: r for r in rows if "id" in r}
    notifications = [r for r in rows if "id" not in r]
    assert len(rows) == 6 and sorted(replies) == [0, 1, 4, 5, 6]
    assert replies[0]["result"]["protocolVersion"] == version
    assert (
        len(notifications) == 1
        and notifications[0]["params"]["progressToken"] == "recovered"
    )
    tools = replies[1]["result"]["tools"]
    modern = version != "2025-03-26"
    assert len(tools) == COUNT and all(("outputSchema" in t) == modern for t in tools)
    assert replies[4]["error"]["code"] == -32001 and replies[6]["result"] == {}
    response = replies[5]["result"]
    assert not response["isError"] and ("structuredContent" in response) == modern
    payload = json.loads(response["content"][0]["text"])
    assert not modern or payload == response["structuredContent"]
    assert payload["ok"] and not payload["executed"]
    assert result(payload["result"])["receipt"] == json.loads(
        (SOURCE / EXPECTED).read_bytes()
    )
    return result(payload["result"])["receipt_sha256"]


def legacy():
    p = subprocess.run(
        CMD,
        input=init(VERSIONS[-1])
        + frame(1, "tools/list")
        + frame(2, "tools/call", PROFILE),
        env=ENV,
        capture_output=True,
        timeout=90,
        check=True,
    )
    rows = [json.loads(b) for b in p.stdout.splitlines()]
    assert len(rows) == 3 and not p.stderr
    assert len(rows[1]["result"]["tools"]) == 6 and rows[2]["error"]["code"] == -32602


def wrong_files(root):
    targets = [
        "v5-leaf-contract/" + name
        for name in (
            "review.py",
            "contract.py",
            "modules.sha256",
            "request.json",
            "reply.json",
        )
    ]
    targets.extend(
        [
            "v5-arm-leaf/decode.py",
            "v5-arm-leaf/dependencies.json",
            "v5-arm-leaf/samples/wsp_clock_select_ccmp.plan",
            "v5-leaf-plan/hia_leaf_plan/compiler.py",
            "v5-leaf-plan/samples/weighted.plan",
        ]
    )

    targets.extend(ADDED)

    def denied():
        p = subprocess.run(
            [*CMD, "--evidence", str(root), *OPTIONS],
            input=b"",
            capture_output=True,
            env=ENV,
            timeout=90,
        )
        assert (
            not p.stdout
            and p.returncode == 2
            and p.stderr == b"Pinned dependencies or isolated launcher rejected.\n"
        )

    for name in targets:
        f = root / name
        old = f.read_bytes()
        f.write_bytes(old + b"\n")
        denied()
        f.write_bytes(old)
    f = root / "v5-leaf-contract/contract.py"
    original = f.read_bytes()
    f.unlink()
    denied()
    f.symlink_to(SOURCE / "v5-leaf-contract/contract.py")
    denied()
    f.unlink()
    f.write_bytes(original)
    return targets + ["missing", "symlink"]


def drift(root):
    # Test after a real initialize, then recover on a new ID within the same server.
    with subprocess.Popen(
        [*CMD, "--evidence", str(root), *OPTIONS],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV,
        bufsize=0,
    ) as p:

        def read():
            assert select.select([p.stdout], [], [], 160)[0]
            return json.loads(p.stdout.readline())

        try:
            p.stdin.write(init(VERSIONS[-1]) + frame(1, "tools/list"))
            assert read()["id"] == 0 and len(read()["result"]["tools"]) == COUNT
            path = root / EXPECTED
            old = path.read_bytes()
            path.write_bytes(old + b"\n")
            p.stdin.write(frame(2, "tools/call", PROFILE))
            bad = read()
            failed = bad["result"]
            assert bad["id"] == 2 and failed["isError"]
            assert (
                failed["structuredContent"]["diagnostic"]["code"]
                == "E_CHECKOUT_OR_WORKER"
            )
            path.write_bytes(old)
            p.stdin.write(frame(3, "tools/call", PROFILE))
            retried = read()
            assert retried["id"] == 3 and result(
                retried["result"]["structuredContent"]["result"]
            )["receipt"] == json.loads(old)
            p.stdin.close()
            assert (
                p.wait(timeout=60) == 0 and not p.stderr.read() and not p.stdout.read()
            )
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)


def main():
    legacy()
    pins = json.loads((HERE / "contracts.lock.json").read_text())["files"]
    assert pins.keys().isdisjoint(ADDED)
    pins.update(ADDED)
    with TemporaryDirectory(dir=HERE) as directory:
        root = Path(directory)
        size = 0
        for name, pin in pins.items():
            data = (SOURCE / name).read_bytes()
            assert sha256(data).hexdigest() == pin
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            size += len(data)
        # An unrelated document may change. It is neither used nor inspected.
        (root / "README.staging").write_text("unrelated local draft\n")
        refused = wrong_files(root)
        drift(root)
        hashes = [drive(root, v) for v in VERSIONS]
        assert len(set(hashes)) == 1
    return dict(
        files=len(pins),
        copied_fixture_bytes=size,
        git_metadata_required_for_evidence=False,
        protocols=VERSIONS,
        busy=3,
        withdrawals=6,
        retries=3,
        refused_sources=refused,
        metadata_drift_refused=True,
        same_session_recovered=True,
        default_contract_unavailable=True,
        receipt_sha256=hashes[0],
        executed=False,
        published=False,
    )


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
