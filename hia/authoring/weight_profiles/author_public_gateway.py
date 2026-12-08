#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose the three synchronous stages over the original owned continuation."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('weight_profiles_gateway_support',root/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta.resolve(strict=True))
 original=(root/'native/extract_gateway.hepta').read_bytes();composition=json.loads((root/'native/extract_gateway_composition.json').read_bytes())
 support.require(support.identity(original)==composition['source'],'complete original continuation source differs')
 renamed,changes=support.renamed(api,original,{'HEXWGQ02':'HWPGQ002','HEXWGQ03':'HWPGQ003','HEXWGS01':'HWPGS001','HEXWGA01':'HWPGA001'},'runtime_public_weight_profiles_gateway')
 constants={'INVALID':0xffffffff,'MAXIMUM':(1<<64)-1,**{name:support.WORD(value) for name,value in {'PARAMS_REQUEST':'HWPPQ001','PARAMS_RESULT':'HWPPR001','MESSAGE':'HRCFGM01','CONFIG_REQUEST':'HRCFGQ01','PROFILES':'HWPFL001'}.items()}}
 raw,names,proof=support.compile_delta(api,renamed,composition['aliases'],(HERE/'public_gateway.pseudo').read_text(),constants,'runtime_public_weight_profiles_gateway')
 proof.update(schema='hepta.runtime.public-weight-profiles.gateway-author.v1',aliases=names,baseline=support.identity(original),private_magic_changes=changes,child_slots=[91,11,90],ordered_operations=['HostListParams','installed-config14','full-original-JSON'],global_slot=89,request_magic='HWPGQ002',alternate_request_magic='HWPGQ003',workspace_magic='HWPGS001',action_magic='HWPGA001',no_remote_process_or_effect=True,original_continuation_and_growth_retained=True,public_route_qualified=False,old_stack_removed=False)
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 (out/'public_weight_profiles_gateway.hepta').write_bytes(raw);(out/'public_weight_profiles_gateway_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}))
if __name__=='__main__':main()
