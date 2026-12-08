#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend the complete strict public HIA construction without bypassing gates."""
from pathlib import Path
import argparse
import hashlib
import json


def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def derive(raw):
 original=raw.decode();text=original;edits=[]
 def replace(old,new):
  nonlocal text
  assert text.count(old)==1,(old,text.count(old))
  text=text.replace(old,new,1);edits.append((old,new))
 replace('Four new HIA modules compile with its actual fixed native compiler.',
         'Eight HIA modules compile with its actual fixed native compiler.')
 replace('import stat\n','import stat\nimport struct\n')
 replace("('runtime', 'hepta', 'prior', 'candidate', 'service', 'output')",
         "('runtime', 'hepta', 'prior', 'candidate', 'service', 'helper', 'output')")
 replace("[('mcp','public_hia_worker_frontend_v1'), ('hia_gateway','public_hia_worker_gateway_v1'),",
         "[('mcp','public_service_frontend'), ('hia_gateway','public_hia_worker_gateway_v1'),")
 replace("('hia_result','public_hia_worker_result_v1'), ('hia_config_digest','public_hia_raw_config_digest_v1')]:",
         "('hia_result','public_hia_worker_result_v1'), ('hia_config_digest','public_hia_raw_config_digest_v1'),\n"
         "                         ('service_gateway','public_service_gateway'), ('service_params','public_service_params'),\n"
         "                         ('service_wire','public_service_wire'), ('service_pretty','public_service_pretty')]:")
 replace("    images['hia_service_image'] = a.service\n",
         "    images['hia_service_image'] = a.service\n"
         "    helper_raw = a.helper.read_bytes()\n"
         "    if IDENTITY(helper_raw) != {'bytes':977536,'sha256':'71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21'}:\n"
         "        raise ValueError('complete qualified native service helper differs')\n"
         "    helpers = a.output / 'service-helpers.bin'\n"
         "    helpers.write_bytes(b'SVCHLP01' + struct.pack('<7Q',len(helper_raw),0,0,0,0,0,0) + helper_raw)\n"
         "    images['service_helpers'] = helpers\n")
 replace("projection['whole_original_prefix_inverse_exact'] is not True",
         "(projection['whole_previous_public_prefix_inverse_exact'] is not True or\n"
         "        projection['baseline_proof']['whole_original_prefix_inverse_exact'] is not True)")
 replace("    extra.update({57: images['bellman_port'], 98: images['hia_gateway'], 100: images['hia_result']})\n",
         "    extra.update({57: images['bellman_port'], 98: images['hia_gateway'], 100: images['hia_result']})\n"
         "    if set(range(120,126)) & set(extra):\n"
         "        raise ValueError('service global slot collision')\n"
         "    extra.update({120:images['service_gateway'],121:images['read_ssh'],122:images['service_params'],\n"
         "                  123:images['service_wire'],124:images['service_helpers'],125:images['service_pretty']})\n")
 replace("('hia_gateway','hia_result','hia_config_digest','hia_service_image'):",
         "('hia_gateway','hia_result','hia_config_digest','hia_service_image',\n"
         "                   'service_gateway','service_params','service_wire','service_pretty','service_helpers'):")
 replace('if len(physical) != 152:','if len(physical) != 157:')
 replace("binary = folder/'runtime-hia-worker-v1.elf'","binary = folder/'runtime-service-status-v1.elf'")
 replace("'schema':'hepta.runtime.public-hia-worker.component-build.v1'",
         "'schema':'hepta.runtime.public-service-status.component-build.v1'")
 replace("'new_native_modules':added,'embedded_service':IDENTITY(service_raw),",
         "'new_native_modules':added,'embedded_service':IDENTITY(service_raw),\n"
         "              'embedded_service_helper':IDENTITY(helper_raw),'service_helper_bundle':IDENTITY(helpers.read_bytes()),\n"
         "              'service_globals':list(range(120,126)),'service_selector':40,'darwin_qualified':False,")
 inverse=text
 for old,new in reversed(edits):
  assert inverse.count(new)==1
  inverse=inverse.replace(new,old,1)
 assert inverse==original
 return text.encode(),{'schema':'hepta.runtime.public-service-status.build-author.v1',
        'baseline':identity(raw),'source':identity(text.encode()),'transforms':edits,
        'whole_previous_build_inverse_exact':True,'previous_source_and_image_checks_retained':True,
        'retained_physical_images':148,'current_physical_images':157,'public_route_qualified':False}


if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--base',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.base.read_bytes());a.output.mkdir(parents=True,exist_ok=False)
 (a.output/'build_public_component.py').write_bytes(raw)
 (a.output/'build_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'whole_previous_build_inverse_exact':True},sort_keys=True))
