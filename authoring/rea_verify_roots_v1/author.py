# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Project original configured controller roots from the unchanged query16 snapshot."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
INPUT = 'native/config_identity_current_filebytes.hepta'
INPUT_PIN = {'bytes': 186606, 'sha256': 'e0e1e68ead348f9f2f8fdbe29172250fb256cf08848d30fb2929d11c7f392986'}
SUPPORT = 'authoring/public_publication_v1/source_support.py'
def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source','hepta','output'):
        p.add_argument('--'+name, type=Path, required=True)
    args=p.parse_args(); root=args.source.resolve(strict=True); hepta=args.hepta.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('_rea_roots_original_source_support',root/SUPPORT)
    support=importlib.util.module_from_spec(spec); spec.loader.exec_module(support)
    original=(root/INPUT).read_bytes()
    if support.identity(original)!=INPUT_PIN: raise ValueError('complete current typed configuration source differs')
    api=support.tools(hepta)
    pseudo=(HERE/'roots.pseudo').read_text()
    roots={'schema_init':'f32','admit_arena':'f6','read64':'f40','put':'f39',
           'field':'f7','first':'f9','next_node':'f10','count':'f11','data':'f12',
           'slen':'f13','valid_utf8':'f23'}
    constants={'IDENTITY':support.WORD('HRCFGI01'),'MESSAGE':support.WORD('HRCFGM01'),
               'ROOTS':support.WORD('HREART01'),'GROWTH':support.WORD('HGRWS002'),
               'INVALID':0xffffffff,'MAXIMUM':4294901760}
    raw,aliases,proof=support.compile_new(api,original,roots,pseudo,constants,'rea_verify_roots_projection')
    proof.update(schema='hepta.runtime.rea-verify-roots-projection.author.v1',aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
        input_path=INPUT,original_typed_config_closure_admitted=True,original_controller_root_order_preserved=True,
        installed_query=16,original_config_owner_changed=False,root_count_limit_added=False,
        minimum_workspace_formula='32768 + original_typed_arena_bytes',native_compiled=False,
        native_executed=False,public_route_qualified=False,whole_runtime_replaced=False)
    if (root/INPUT).read_bytes()!=original:raise ValueError('original config source changed')
    output=args.output.absolute();output.mkdir(parents=True,exist_ok=False);(output/'native').mkdir()
    (output/'native/rea_verify_roots_projection.hepta').write_bytes(raw)
    (output/'native/rea_verify_roots_projection_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__': main()
