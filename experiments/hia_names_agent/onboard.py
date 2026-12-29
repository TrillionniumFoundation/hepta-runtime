# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the fixed HIA author tools once. Launch the existing JSON Lines or MCP server by directory."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASELINE = "897fe0648d61d6d64265beb4e4bf61c9120612a57572dcec8a1703b237ab9230"
COMPILER = "358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db"
FRONTEND = "645052056e0678a871a88e35fe2423c7ab06530bb4a30e95668e7445fd08fc2e"
BUILDERS = {
    "rename_direct": "168e65944cee9e3c962ca4638d4dc58ad99524feafaeef217950a701f7ea066c",
    "bindings": "8796204222e79fa995058c0ff471a0ff1e49383eb834ee3b6d6c30d5924112f9",
    "defuse": "1096d00d0c8f71f3448edfae5a53e1146538d002b900bf455c1d66ab99114e0f",
    "value_index": "cce37236de7c5e81c82c8835c50db3b69c4929b77287a66690ad2db86491f903",
    "defuse_many": "1c9463d6f800f5f5af30038213bc885d1284e5ad4254050ee89ec209a311f196",
    "slice": "78213f57f3d09894245b6aa2ce1adc3a7aea87dc97887d26fb0e6a7d37f52fb8",
    "hoist": "be03246dd0d5fd4e837b91ac9e4d5428db06b01fbd96839216611e2e16f7333d",
    "moves": "82b73d32c4b3bd0316e05c4d8e71f8d9b6d6e99e9176fe193c255cf764d2a3e2",
    "order_metrics": "13dd10a8c9e9b5d72d6fea97d0fc4f94ce23dcb0432e1ec4e09bcb9324a56743",
    "order_payload": "494a19110f39f54cc3ee520853b14fd077ecc9ef92d248df021db7a12eeafd5f",
    "local_edit": "a880c6f96052eb07f2fdf262605dd975b9622fd1f1cc64a1903199d23d1dd204",
    "commute": "feb5eb394ca6cb91ceb6c927679eed7e24fc46293efd9a56c77ff5a332decccf",
    "recent": "5fbe34db1ef3475183c6744334278a22df820c8eaa2f4b65df6eecefe57ca45b",
    "native_size": "7606495407407a33d4e23c5df2256a7220f7a2b3fb91de9ce09f4355e4c1b49b",
}
NAMES = dict(editor="editor", bindings="bindings", defuse="defuse", index="value_index",
             many="defuse_many", slice="slice", hoist="hoist", moves="moves", meter="order_metrics",
             payload="order_payload", local="local_edit", commute="commute", recent="recent",
             native_size="native_size")
SETTINGS = ("hepta", "author", "compiler")


def checked(path, expected):
    if path.is_symlink() or not path.is_file() or sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"missing or different file {path}")


def runtime():
    result = HERE / "native-size-result.json"
    checked(result, BASELINE)
    for name, expected in json.loads(result.read_bytes())["drivers"].items():
        checked(HERE / name, expected)
    sys.path.insert(0, str(HERE))
    import native_size_server
    return native_size_server


def integrated(server, opts):
    import slice_server

    class Engine(server.Engine):
        def dispatch(self, tool, args):
            if tool != slice_server.SLICE or not args:
                return super().dispatch(tool, args)
            # The old local diagnostic stores a callable named "analyze"
            # on the instance. Explicitly select the class method here.
            server.need(type(args) is dict and slice_server.INPUT.is_valid(args), "arguments")
            self.check()
            result = slice_server.Engine.analyze(self, args)
            self.check()
            return result

    engine = Engine(opts)
    engine.identity = dict(engine.identity, onboard_sha256=sha256(Path(__file__).read_bytes()).hexdigest())
    return engine


def build(opts, inputs, root, jobs):
    checked(opts.compiler, COMPILER)
    checked(inputs / "examples/hia_bootstrap/assembly_core_frontend.hepta", FRONTEND)
    for name, expected in BUILDERS.items():
        checked(opts.author / (name + ".sh"), expected)
    compiler = opts.compiler
    frontend = [inputs, compiler]
    # Each level only reads completed outputs of previous levels.
    levels = [
        dict(editor=frontend, index=frontend, meter=[compiler], payload=[compiler],
             local=[compiler], commute=[compiler], recent=[compiler], native_size=[compiler]),
        dict(bindings=[*frontend, opts.editor], slice=[compiler, opts.index.parent]),
        dict(defuse=[*frontend, opts.editor, opts.bindings], hoist=[compiler, opts.slice.parent]),
        dict(many=[compiler, opts.defuse.parent, opts.index.parent], moves=[compiler, opts.hoist.parent]),
    ]

    def run(item):
        key, args = item
        name = "rename_direct" if key == "editor" else NAMES[key]
        script = opts.author / (name + ".sh")
        proc = subprocess.run(["/bin/bash", script, *args, root / key],
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        if proc.returncode:
            raise ValueError(f"failed {name}.sh ({proc.returncode}) " +
                             proc.stderr[-2048:].decode("utf-8", "replace").strip())

    root.mkdir(mode=0o700)
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        for level in levels:
            list(executor.map(run, level.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("build", "inspect", "config", "json", "mcp", "example", "verify"):
        action = actions.add_parser(name)
        action.add_argument("--tools", type=Path, required=True)
        if name == "build":
            for key in SETTINGS:
                action.add_argument("--" + key, type=Path, required=True)
            action.add_argument("--inputs", type=Path, help="optional separate root for the HIA frontend")
            action.add_argument("--jobs", type=int, choices=range(1, 5), default=4)
        elif name in ("example", "verify"):
            action.add_argument("--transport", choices=["json", "mcp"] if name == "example"
                                else ["json", "mcp", "both"], default="json" if name == "example" else "both")
    opts = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("launch with python3 -IB")
    if any(key.startswith("HEPTA_") for key in os.environ):
        raise ValueError("unset HEPTA_* overrides")
    if opts.tools.is_symlink():
        raise ValueError("expected a private directory")
    root = opts.tools.resolve()
    settings = root / "settings.json"
    if opts.action == "build":
        if root.exists():
            raise ValueError("choose a new --tools directory")
        paths = {key: str(getattr(opts, key).resolve(strict=True)) for key in SETTINGS}
    else:
        paths = json.loads(settings.read_bytes())
        if (not isinstance(paths, dict) or set(paths) != set(SETTINGS) or
                any(type(v) is not str or not Path(v).is_absolute() for v in paths.values())):
            raise ValueError("invalid settings")
    for key, path in paths.items():
        setattr(opts, key, Path(path))
    for key, name in NAMES.items():
        setattr(opts, key, root / key / name)
    server = runtime()
    if opts.action == "build":
        server.api.server.package(opts.hepta)
        build(opts, (opts.inputs or opts.hepta).resolve(strict=True), root, opts.jobs)
    if opts.action in ("example", "verify"):
        if opts.action == "example":
            driver = HERE / "native_size_example.py"
            checked(driver, "cc53eec56cda5eb7364bd0fc5919ae9d7d6cb033dc51250e7f88965289ec88cf")
        else:
            driver = HERE / "native_size_trial.py"
        argv = [sys.executable, "-IB", str(driver), "--transport", opts.transport]
        for key in server.PATHS:
            argv.extend(["--" + key.replace("_", "-"), str(getattr(opts, key))])
        os.execv(sys.executable, argv)
    engine = integrated(server, opts)
    if opts.action == "json":
        server.api.server.json_stdio(engine)
        return
    if opts.action == "mcp":
        asyncio.run(server.mcp_stdio(engine))
        return
    if opts.action == "config":
        entry = dict(command=sys.executable, args=["-IB", str(Path(__file__).resolve()),
                                                  "mcp", "--tools", str(root)])
        print(json.dumps(dict(mcpServers=dict(hia=entry)), indent=2))
        return
    if opts.action == "build":
        os.umask(0o077)
        with settings.open("x", encoding="utf-8") as out:
            print(json.dumps(paths, sort_keys=True, indent=2), file=out)
    receipt = dict(schema="hepta.runtime.hia-onboard.v1", hepta=server.api.server.HEPTA,
                   package=server.api.server.PACKAGE, frontend=FRONTEND, compiler=COMPILER,
                   runtime=BASELINE, launcher=engine.identity["onboard_sha256"], builders=BUILDERS, tools=list(server.REQUESTS),
                   operators={key:engine.pins[getattr(opts, key)] for key in NAMES})
    print(json.dumps(receipt, sort_keys=True, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc))
