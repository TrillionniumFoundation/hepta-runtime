"""Exercise the isolated MCP stdio mode and compare every replay with the one-shot route."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from smoke import EXE, example


def protocol(path):
    raw = path.read_bytes()
    pin = sha256(raw).hexdigest()
    expected = json.loads(subprocess.check_output([EXE], input=raw))
    if not __debug__:
        raise RuntimeError("checks require normal Python assertions")
    with path.open('rb') as frozen:
        fd = frozen.fileno()
        options = dict(pass_fds=(fd,))
        wrong = subprocess.run([EXE, '--mcp', '0'*64, str(fd)], input=b'',
                               capture_output=True, **options)
        assert wrong.returncode and not wrong.stdout
        with subprocess.Popen([EXE, '--mcp', pin, str(fd)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, **options) as proc:
            calls = 0

            def request(method, params=None, *, error=False, notify=False):
                nonlocal calls
                calls += 1
                msg = dict(jsonrpc="2.0", method=method, params=params or {})
                if not notify:
                    msg["id"] = calls
                proc.stdin.write(json.dumps(msg)+'\n')
                proc.stdin.flush()
                if notify:
                    return None
                data = json.loads(proc.stdout.readline())
                assert data["id"] == calls and data["jsonrpc"] == "2.0"
                if error:
                    assert "error" in data and "result" not in data
                    return None
                assert "error" not in data
                return data["result"]

            def tool(name, args=None, *, error=False):
                response = request("tools/call", dict(name="wsp_"+name, arguments=args or {}),
                                   error=error)
                if error:
                    return None
                result = response['structuredContent']
                assert not response["isError"] and result == json.loads(response["content"][0]["text"])
                assert result['bundle'] == pin and result['live_writes'] == 0
                assert not result['deployment_authorized'] and not result['model_forward_recomputed']
                return result

            request('tools/list', error=True)
            init = request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                               clientInfo=dict(name="wsp-smoke", version="1")))
            assert init['protocolVersion'] == "2025-11-25"
            request('tools/list', error=True)
            request('notifications/initialized', notify=True)
            assert request('ping') == {}
            schema = request('tools/list')
            assert sorted(r['name'] for r in schema['tools']) == [
                'wsp_inspect', 'wsp_plan', 'wsp_preview']
            view = tool('inspect')
            assert view['source'] == expected['source']
            binding = dict(source=view['source'], bundle=pin)
            assert len(view["candidates"]) == len(expected["reports"])
            for info, report in zip(view['candidates'], expected['reports'], strict=True):
                preview = tool("preview", dict(**binding, candidate=info["candidate"]))
                assert preview["reports"] == [report] and "offline_pick" not in preview
                assert report["restored"] == view["source"]
            plan = dict(**binding, max_words=view['max_words'], fixed_words=[],
                        require_forward=False)
            result = tool("plan", plan)
            assert result["offline_pick"] == expected["offline_pick"]
            assert result["reports"] == [
                {k: v for k, v in row.items() if k != "details"} for row in expected["reports"]]
            assert tool("plan", dict(plan, require_forward=True))["decision"] == "forward_unavailable"
            assert tool("plan", dict(plan, fixed_words=list(range(2379))))["decision"] == "constraints_exclude_all"
            assert tool("plan", plan) == result
            tool("commit", {}, error=True)
            tool("inspect", {"file": "external"}, error=True)
            tool("preview", dict(**binding, candidate="0"*64), error=True)
            for bad in [dict(source='0'*64), dict(bundle='0'*64), dict(fixed_words=[2379]),
                        dict(fixed_words=[0, 0]), dict(max_words=0),
                        dict(max_words=view["max_words"]+1), dict(path="elsewhere"),
                        dict(utility=100.0), dict(commit=True), dict(edit=[]), dict(rows=[])]:
                tool("plan", dict(plan, **bad), error=True)
            assert view == tool("inspect") and path.read_bytes() == raw
            proc.stdin.close()
            assert proc.wait(timeout=10) == 0
    return dict(bundle=pin, messages=calls, candidates=len(view["candidates"]),
                decision=result["decision"], masks=[r['reject_mask'] for r in result['reports']],
                previews_match=True, restored=True, rejected_bad_pin=True)


if __name__ == '__main__':
    if len(sys.argv) == 1:
        with TemporaryDirectory() as directory:
            p = Path(directory) / "synthetic.json"
            p.write_text(json.dumps(example()))
            report = protocol(p)
            assert report["decision"] == "offline_only"
    else:
        report = protocol(Path(sys.argv[1]))
    print(json.dumps(report, sort_keys=True))
