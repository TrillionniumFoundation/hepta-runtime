"""Exercise concurrent admission, cancellation, retry and stateless cold recovery."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]).resolve(strict=True)
START = [sys.executable, "-I", "-S", "-B", str(HERE / "preview.py"), "--checkout", str(ROOT)]
assert __debug__ and sys.flags.isolated and sys.dont_write_bytecode


def frame(i, method="tools/call", params=None):
    data = {"jsonrpc": "2.0", "method": method}
    if i is not None:
        data["id"] = i
    if params is not None:
        data["params"] = params
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


def exercise(protocol):
    init = frame(0, "initialize", {"protocolVersion": protocol, "capabilities": {},
                                   "clientInfo": {"name": "recovery", "version": "1"}})
    query = {"name": "hia_v5_profile", "arguments": {}}
    # One pipe write admits two, declines one, withdraws both outstanding
    # calls, then retries under a fresh ID. No scheduling delays or sleeps.
    burst = init + frame(None, "notifications/initialized")
    for i in range(1, 4):
        burst += frame(i, params=query)
    for i in [1, 2]:
        burst += frame(None, "notifications/cancelled", {"requestId": i})
    burst += frame(4, params={**query, "_meta": {"progressToken": "admitted"}})
    burst += frame(5, "ping") + frame(6, "tools/list")
    assert len(burst) <= 4096
    proc = subprocess.run(START, input=burst, check=True, timeout=150, capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    rows = [json.loads(row) for row in proc.stdout.splitlines()]
    replies = {row["id"]: row for row in rows if "id" in row}
    notices = [row for row in rows if "id" not in row]
    assert len(replies) == len(rows) - len(notices)
    assert sorted(replies) == [0, 3, 4, 5, 6]
    assert len(notices) == 1 and notices[0]["method"] == "notifications/progress"
    assert notices[0]["params"]["progressToken"] == "admitted"
    assert replies[0]["result"]["protocolVersion"] == protocol
    assert replies[3]["error"]["code"] == -32001
    assert replies[5]["result"] == {}
    tools = replies[6]["result"]["tools"]
    modern = protocol != "2025-03-26"
    assert len(tools) == 4 and all(("outputSchema" in t) == modern for t in tools)
    retry = replies[4]["result"]
    payload = json.loads(retry["content"][0]["text"])
    assert retry["isError"] is False and payload["ok"]
    assert ("structuredContent" in retry) == modern
    assert not modern or retry["structuredContent"] == payload
    assert payload["result"]["next_call"]["name"] == "hia_v5_template"
    assert not any(payload[k] for k in ("published", "executed", "deployment_authority"))
    return payload


if __name__ == "__main__":
    samples = [exercise(version) for version in ("2025-03-26", "2025-06-18", "2025-11-25")]
    assert samples[0] == samples[1] == samples[2]
    print("PASS 3 cold starts, 6 withdrawals, 3 busy replies, 3 retries")
