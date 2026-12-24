"""Independent cross-repo source pair verification on actual hosted observations."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

from jsonschema import ValidationError
from hia_source_plan_discovery import verify, unique, CATALOG

CORE=Path(sys.argv[1])
COMMIT=sys.argv[2]
RUNTIME_COMMIT=sys.argv[3]
OBS=unique(Path(sys.argv[4]).read_bytes())
OUT=Path(sys.argv[5]);assert not OUT.exists()

def changed(label, edit):
    value=deepcopy(OBS);edit(value)
    try:verify(CORE,COMMIT,value,runtime_commit=RUNTIME_COMMIT)
    except (ValueError,ValidationError) as error:
        return {"name":label,"refused":True,"error_type":type(error).__name__}
    raise AssertionError("invalid observation accepted: "+label)

result=verify(CORE,COMMIT,OBS,runtime_commit=RUNTIME_COMMIT)
neg=[
    changed("claimed-installed",lambda j:j.update(installed_mcp_qualified=True)),
    changed("wrong-catalog",lambda j:j.update(catalog_sha256="f"*64)),
    changed("wrong-commit",lambda j:j.update(source_commit="f"*40)),
    changed("wrong-page-cursor",lambda j:j["descriptor_pages"][1]["arguments"].update(cursor="bad")),
    changed("removed-final-page",lambda j:j["descriptor_pages"].pop()),
    changed("extra-page-after-terminal",lambda j:j["descriptor_pages"].append(deepcopy(j["descriptor_pages"][-1]))),
    changed("altered-page-content",lambda j:j["descriptor_pages"][0]["response"]["result"].update(
        content=j["descriptor_pages"][0]["response"]["result"]["content"]+"x")),
    changed("missing-plan-resource",lambda j:j["plans_describe"]["response"]["result"]["resources"].pop()),
    changed("wrong-artifact-reference",lambda j:j["descriptor_pages"][0]["response"]["result"]["artifact"].update(sha256="e"*64)),
    changed("extra-output-field",lambda j:j["plans_describe"]["response"]["result"].update(injected=True)),
]
with tempfile.TemporaryDirectory() as d:
    wrong=Path(d)/"catalog.json";wrong.write_bytes(CATALOG.read_bytes()+b" ")
    try:verify(CORE,COMMIT,OBS,runtime_commit=RUNTIME_COMMIT,runtime_catalog=wrong)
    except ValueError as error:neg.append({"name":"altered-runtime-catalog-bytes","refused":True,"error_type":type(error).__name__})
    else:raise AssertionError("altered Runtime catalog accepted")
receipt={"positive":result,"negative_controls":neg,"observation_sha256":sha256(Path(sys.argv[4]).read_bytes()).hexdigest()}
OUT.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
print(json.dumps({"positive":result,"negative_controls_passed":len(neg)},sort_keys=True))
