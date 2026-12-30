# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the backend and a local MCP directory directly from two trusted source trees."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
REGISTRY = {"hepta":"e002d4b9803731a735f962b4e4e77e247708eddf9c9c24bb056de64c0319c85e",
            "runtime":"9f6032ea5a4a2f01d22feaae050e218c36cb0d1418fcf1add5b9e622300daa1a"}
IMAGE = "a0de27a420b22129e82b3173cb26b638accceccff41e05e11518bb82563cb67e"
BIND = "a0b0a1e5963e65c1946572588e9b9da3653bb52b8e1aafffc9fd7f781045a445"
FRONT = "614f4f0445133f46c86d4e92e3606384c5200b876a91e0f939598eda0c32b542"


def digest(data):
    return sha256(data).hexdigest()


def pin(path,key):
    data = path.read_bytes()
    if path.is_symlink() or digest(data) != key:
        raise ValueError(path)
    return data


def assemble(h,tmp):
    path = h/"experiments/hia_arm64_direct_cli"
    pin(path/"forge.py","71f01ed161d46e899e2d665c1025a45ffc5018d999b393762d8003a246c70efa")
    sys.path.insert(0,str(path))
    import forge
    dest = tmp/"tools"
    receipt = forge.build(h,dest)
    if receipt != json.loads(pin(path/"build.json","a298bd308d06029e3abbbbeadbd863b693dc863c8e81d201391fc723ba033bda")):
        raise ValueError("bootstrap")
    _,parts = forge.load(h)
    import verify as cold
    data = {"hia-target":pin(dest/"hia-target",IMAGE),"hia-bind":pin(dest/"hia-bind",BIND)}
    # Make the text-to-Core frontend with the HIA CLI. No host executable layout stage.
    data["hia-front"] = cold.guest(dest/"hia-target",b"cli\n"+parts[6])
    if digest(data["hia-front"]) != FRONT:
        raise ValueError("frontend")
    return data


def install(h,out):
    exp = h/"experiments"
    b = exp/"hia_arm64_entry_binding"
    targets = exp/"hia_arm64_runtime_targets"
    r = HERE.parent
    with TemporaryDirectory(dir=out.parent) as name:
        data = assemble(h,Path(name))
    for name,stamp in {
        "binding.py":"5c8cc068abd20ec1a177da6b1a1af7a9a49adbfa95c7540e4206e03524468df6",
        "aapcs.py":"2e38bbb39084673165f99efc59dfb25e429cab784f5e8654b4c6d03c37b9641f",
        "runtime_index.py":"d49de86caa94096d0cf1bc8a34ec977126e737b62ea01e40ecae0288987b5dd2",
    }.items():
        data[name] = pin(b/name,stamp)
    data["probe.txt"] = pin(b/"probe.hepta.inc","e2496e5b8704e2de18674c537dd0e1d9a8b599c273316da9b205e4153626db8a")
    data["transport.py"] = pin(h/"tools/hia_agent_native_transport.py",
                               "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4")
    data["objects.py"] = pin(r/"hia_arm64_live/objects.py",
                             "9913d981603598463a8224477bdeb8bb24127e345709ede285f5c1e9b8a7e9b0")
    # Use the original ELF, Mach-O and COFF readers without the historical emitter.
    src = pin(r/"hia_five_targets/five.py","6f44b7e54793565dded8ae386bc8628500320f467af92746a5fcaf491135687e").decode()
    data["five.py"] = (src[:src.index("NAME =")]+src[src.index("TARGETS ="):src.index("ENV =")]+
                       src[src.index("def need("):src.index("def catalog(")]+
                       src[src.index("def apple("):src.index("def produce(")].rstrip()+"\n").encode()
    data["five.py"] += f'\nNAME = "hia_arm64_target_object"\nIMAGE = {IMAGE!r}\nREGISTRY = {REGISTRY!r}\n'.encode()
    # Use the Core evaluator and solver query, without loading any Hepta Python package.
    src = pin(r/"hia_global_returns/graph.py","d9fce718c1f750bd3161ef631349a60161786a6d4b788c7aa1a31c1ba5cca213").decode()
    data["call_graph.py"] = (src[:src.index("    def __init__(self,raw):")]+"    def __init__(self,obj):\n"+
                             src[src.index('        need(obj["schema"]'):src.index("def equivalent(")].rstrip()+"\n").encode()
    if digest(data["call_graph.py"]) != "d68b862fb04cfeea13a37f731d6fbdb8dd06ddc69c066205411ed65fa1cc4a65":
        raise ValueError("Core evaluator")
    index = {}
    for group,stamp in REGISTRY.items():
        source = pin(targets/(group+".jsonl"),stamp)
        for row in map(json.loads,source.splitlines()):
            records,groups = index.setdefault(row["source"],[row["objects"],{}])
            if records != row["objects"] or len(records) != 5:
                raise ValueError("inconsistent platforms")
            groups[group] = stamp
    if len(index) != 1145:
        raise ValueError("input union")
    data["platforms.json"] = (json.dumps(index,separators=(",",":"),sort_keys=True)+"\n").encode()
    for name in ("worker.py","machine.py","backend.py","example.json"):
        data[name] = (HERE/name).read_bytes()
    stamps = {n:digest(data[n]) for n in sorted(data)}
    template = (HERE/"server.py").read_text()
    if template.count("EXPECTED = {}") != 1:
        raise ValueError("template")
    data["server.py"] = template.replace("EXPECTED = {}","EXPECTED = "+repr(stamps)).encode()
    data["client.py"] = (HERE/"client.py").read_text().replace("SERVER_PIN",digest(data["server.py"])).encode()
    data["SHA256SUMS"] = "".join(f"{digest(d)}  {p}\n" for p,d in sorted(data.items())).encode()
    out.mkdir(mode=0o700)
    for name,raw in data.items():
        dest = out/name
        with dest.open("xb") as f:
            f.write(raw)
        dest.chmod(0o500 if name.startswith("hia-") else 0o400)
    print(digest(data["SHA256SUMS"]))


if __name__ == "__main__":
    os.umask(0o077)
    install(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).absolute())
