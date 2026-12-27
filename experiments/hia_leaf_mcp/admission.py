"""Conformance checks at the actual framed stdio boundary, including withdrawal and retry."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import select
import sys

HERE = Path(__file__).resolve().parent
assert (
    __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
)
assert len(sys.argv) == 4
START = [sys.executable, "-I", "-S", "-B", str(HERE / "server.py"), *sys.argv[1:]]
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
LOCK = json.loads((HERE / "dependencies.json").read_bytes())


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def frame(i, method, params=None):
    request = {"jsonrpc": "2.0", "method": method}
    if i is not None:
        request["id"] = i
    if params is not None:
        request["params"] = params
    return wire(request) + b"\n"


def init(version):
    return frame(
        0,
        "initialize",
        {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "leaf-transport", "version": "1"},
        },
    )


def drive(version):
    query = {"name": "hia_leaf_profile", "arguments": {}}
    burst = (
        frame("early", "tools/list") + init(version) + frame("pending", "tools/list")
    )
    burst += frame(None, "notifications/initialized")
    for i in (1, 2, 3):
        burst += frame(i, "tools/call", query)
    for i in (1, 2):
        burst += frame(
            None,
            "notifications/cancelled",
            {"requestId": i, "reason": "client withdrew"},
        )
    burst += frame(4, "tools/call", {**query, "_meta": {"progressToken": "new-id"}})
    burst += frame(5, "ping") + frame(6, "tools/list")
    burst += frame(7, "tools/call", {"name": "hia_leaf_execute"})
    burst += frame(8, "tools/call", {**query, "arguments": {"path": "refuse"}})
    burst += frame(9, "tools/list", {"cursor": "none"})
    burst += frame(10, "arbitrary_method")
    burst += frame(11, "initialize")
    # Two withdrawals and a retry fit in one atomic pipe write.
    assert len(burst) < 4096
    proc = subprocess.run(
        START, input=burst, capture_output=True, env=ENV, timeout=145, check=True
    )
    assert not proc.stderr
    rows = [json.loads(line) for line in proc.stdout.splitlines()]
    replies = {row["id"]: row for row in rows if "id" in row}
    notices = [row for row in rows if "id" not in row]
    assert len(replies) + len(notices) == len(rows) and all(
        r["jsonrpc"] == "2.0" for r in rows
    )
    assert set(replies) == {"early", "pending", 0, 3, 4, 5, 6, 7, 8, 9, 10, 11}
    errors = {
        "early": -32600,
        "pending": -32600,
        3: -32001,
        7: -32602,
        8: -32602,
        9: -32602,
        10: -32601,
        11: -32600,
    }
    assert all(replies[i]["error"]["code"] == code for i, code in errors.items())
    assert (
        replies[0]["result"]["protocolVersion"] == version
        and replies[5]["result"] == {}
    )
    assert len(notices) == 1 and notices[0]["method"] == "notifications/progress"
    assert notices[0]["params"]["progressToken"] == "new-id"
    modern = version != "2025-03-26"
    tools = replies[6]["result"]["tools"]
    assert len(tools) == 6 and all(("outputSchema" in t) == modern for t in tools)
    retry = replies[4]["result"]
    content = json.loads(retry["content"][0]["text"])
    assert not retry["isError"] and content["ok"]
    assert ("structuredContent" in retry) == modern and (
        not modern or retry["structuredContent"] == content
    )
    assert content["result"]["example_receipt"] == LOCK["leaf"]["weighted"]
    assert not any(
        content[k] for k in ("executed", "published", "deployment_authority")
    )
    return sha256(wire(content)).hexdigest()


def malformed():
    burst = init("unknown") + frame(None, "notifications/initialized")
    burst += b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}\n'
    burst += b"\xff\n"
    burst += frame(1, "ping") + frame(1, "ping")
    burst += b"x" * (256 * 1024 + 1) + b"\n" + frame(2, "ping")
    proc = subprocess.run(
        START, input=burst, capture_output=True, env=ENV, timeout=145, check=True
    )
    assert not proc.stderr
    rows = [json.loads(line) for line in proc.stdout.splitlines()]
    assert rows[0]["result"]["protocolVersion"] == "2025-11-25"
    assert [r["error"]["code"] for r in rows if "error" in r] == [
        -32700,
        -32700,
        -32600,
        -32600,
    ]
    assert [r["id"] for r in rows if "result" in r] == [0, 1, 2]


def withdraw_running():
    # This is distinct from early admission cancellation. Wait for the verified
    # worker's progress notification, then withdraw before the result commits.
    args = {
        "source": (HERE / "samples/weighted.hepta").read_text(),
        "plan": (HERE / "samples/weighted.plan").read_text(),
    }
    query = {"name": "hia_leaf_check", "arguments": args}
    prefix = init(VERSIONS[-1]) + frame(None, "notifications/initialized")
    prefix += frame(31, "tools/call", {**query, "_meta": {"progressToken": "active"}})
    with subprocess.Popen(
        START,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV,
        bufsize=0,
    ) as proc:
        try:
            assert proc.stdin.write(prefix) == len(prefix)

            def read():
                assert select.select([proc.stdout], [], [], 140)[0]
                return json.loads(proc.stdout.readline())

            assert read()["id"] == 0
            token = read()
            assert (
                token["method"] == "notifications/progress"
                and token["params"]["progressToken"] == "active"
            )
            out, err = proc.communicate(
                input=frame(None, "notifications/cancelled", {"requestId": 31})
                + frame(32, "tools/call", query)
                + frame(33, "ping"),
                timeout=145,
            )
            assert not err and proc.returncode == 0
            messages = [json.loads(v) for v in out.splitlines()]
            assert sorted(v["id"] for v in messages) == [32, 33]
            again = next(v["result"] for v in messages if v["id"] == 32)
            assert (
                not again["isError"]
                and again["structuredContent"]["result"]["receipt"]
                == LOCK["leaf"]["weighted"]
            )
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


def startup():
    for cmd, env in (
        (START, {**ENV, "HEPTA_TEST_SELECTOR": "forbidden"}),
        ([*START[:-2], str(HERE / "samples"), START[-1]], ENV),
    ):
        proc = subprocess.run(cmd, input=b"", capture_output=True, env=env, timeout=90)
        assert proc.returncode == 2 and not proc.stdout
        assert proc.stderr == b"Pinned dependencies or isolated launcher rejected.\n"


if __name__ == "__main__":
    hashes = [drive(v) for v in VERSIONS]
    assert len(set(hashes)) == 1
    malformed()
    withdraw_running()
    startup()
    print(
        json.dumps(
            dict(
                protocols=VERSIONS,
                profile_sha256=hashes[0],
                withdrawals=7,
                after_worker_progress=1,
                busy=3,
                retries=4,
                progress=4,
                malformed_refusals=4,
                recovered_ping=True,
                rejected_launches=["ambient_selector", "solver_root_mismatch"],
                executed=False,
                published=False,
            ),
            sort_keys=True,
            indent=2,
        )
    )
