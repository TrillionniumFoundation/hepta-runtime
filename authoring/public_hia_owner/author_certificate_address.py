#!/usr/bin/env python3
"""Retain the complete certificate bridge while installing one packed image address."""
from pathlib import Path
import argparse,hashlib,json
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
ENCODE=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
PRIOR="scripts/runtime_mcp_certificate_bridge.S"
CURRENT="scripts/runtime_mcp_certificate_address_bridge.S"
EXPECTED={"bytes":5971,"sha256":"f33283f2ad300ab79c86822c50088ade6d28446c944671e045b64de390d7ca8b"}
EDITS=json.loads("[[\"runtime_certificate_\\\\name:\\n    lea rax,[rip+runtime_certificate_port_image+CPX_\\\\name]\\n\",\"runtime_certificate_\\\\name:\\nruntime_certificate_\\\\name\\\\()_flat:\\n    mov rax,[rip+runtime_certificate_port_image]\\n    add rax,CPX_\\\\name\\n\"],[\"    lea rax,[rip+runtime_certificate_port_image+CPX_hub_bind]\\n\",\"    mov rax,[rip+runtime_certificate_port_image]\\n    add rax,CPX_hub_bind\\n\"],[\"    lea rax,[rip+runtime_certificate_port_image+CPX_hub_unbind]\\n\",\"    mov rax,[rip+runtime_certificate_port_image]\\n    add rax,CPX_hub_unbind\\n\"]]")
SUFFIX="\n/* Fixed exported names also bind the original public packer's local aliases. */\n.global runtime_certificate_hub_create\n.global runtime_certificate_hub_service\n.global runtime_certificate_hub_wake_fd\n.global runtime_certificate_hub_close\n.global runtime_certificate_hub_destroy\n.global runtime_certificate_request_start\n.global runtime_certificate_request_poll\n.global runtime_certificate_request_drop\n.global runtime_certificate_request_reset\n.balign 8\nruntime_certificate_port_image:\n    .zero 8 /* Complete bound HIA-packed certificate port ELF. */\n"
def outputs(root):
    prior=(root/PRIOR).read_bytes()
    if PIN(prior)!=EXPECTED:raise ValueError("Whole certificate bridge predecessor differs")
    text=prior.decode()
    for old,new in EDITS:
        if text.count(old)!=1:raise ValueError("Exact certificate image-address anchor differs")
        text=text.replace(old,new,1)
    inverse=text
    for old,new in reversed(EDITS):
        if inverse.count(new)!=1:raise ValueError("Certificate image-address inverse anchor differs")
        inverse=inverse.replace(new,old,1)
    if inverse.encode()!=prior:raise ValueError("Complete certificate bridge inverse differs")
    current=(text+SUFFIX).encode()
    component=(root/"native/continuation_certificate_port_component.json").read_bytes()
    record=json.loads(component)
    expected={"hub_create","hub_service","hub_wake_fd","hub_close","hub_destroy","hub_bind","hub_unbind","request_start","request_poll","request_drop","request_reset"}
    if set(record["exports"])!=expected:raise ValueError("Complete certificate export inventory differs")
    proof={"schema":"hepta.runtime.certificate-public-image-address.v1","author":PIN(Path(__file__).read_bytes()),
      "prior":{"path":PRIOR,**PIN(prior)},"current":{"path":CURRENT,**PIN(current)},
      "component":PIN(component),"exports":record["exports"],"edits":EDITS,"suffix":SUFFIX,
      "whole_prior_inverse_exact":True,"address_table_bytes":8,"public_route_qualified":False}
    return {CURRENT:current,"native/public_certificate_address_composition.json":ENCODE(proof)}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();result=outputs(a.runtime.resolve(strict=True));a.output.mkdir(parents=True,exist_ok=False)
    for name,raw in result.items():
        dest=a.output/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    print(json.dumps({n:PIN(b) for n,b in result.items()},sort_keys=True))
if __name__=="__main__":main()
