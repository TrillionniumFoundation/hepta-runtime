#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the original Host glob patterns with native scandir, filesystem codec and sorting."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_python_glob_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 old=(r/"native/host_observation_system_io.hepta").read_bytes()
 assert support.SHA(old)=="c379877d72eb4b91c0c776dbd66024811bb6d9a15f42c61b0f5518bedc981dec"
 meta=json.loads((r/"native/host_observation_system_io_composition.json").read_bytes())
 constants={k:support.WORD(v)for k,v in dict(REQUEST="HPGLRQ01",RESPONSE="HPGLRS01",WORK="HPGLWS01",BUNDLE_RESPONSE="HOBLRS01",CODEC_REQUEST="HOBERQ01",CODEC_RESPONSE="HOBERS01").items()}
 constants.update({k:int.from_bytes(v.encode(),"little")for k,v in dict(PREFIX_HWMON="hwmon",PREFIX_CARD="card",PREFIX_POWER="power",PREFIX_TEMP="temp",PREFIX_FAN="fan",PREFIX_FREQ="freq",SUFFIX_AVERAGE="_average",SUFFIX_INPUT="_input").items()})
 constants.update(INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee,EFFECT=0xfffffff0)
 pseudo=(HERE/"python_glob.pseudo").read_text()
 roots={n:meta["aliases"][n]for n in ("load","get","put","acknowledged","issue")}
 raw,names,proof=support.compile_new(support.tools(hepta),old,roots,pseudo,constants,"runtime_host_python_glob_v1")
 proof.update(schema="hepta.runtime.host-python-glob.author.v1",aliases=names,constants=constants,
  pseudo=support.identity(pseudo.encode()),author=support.identity(Path(__file__).read_bytes()),
  original_complete_inspection=support.identity((r/"src/mcp/runtime/inspect.rs").read_bytes()),
  input_protocol="HPGLRQ01/64",output_protocol="HOBLRS01/32 + HPGLRS01/64 + complete sorted name pairs",
  original_patterns={0:"*",1:"hwmon*",2:"temp*_input",3:"power*_average",4:"power*_input",5:"fan*_input",6:"freq*_input",7:"card[0-9]*/device"},
  effects={3:"stat/lstat",4:"open directory",5:"fstat directory",11:"close directory",17:"getdents64",37:"filesystem codec role12"},
  raw_directory_flags=591872,directory_buffer_from_original_glibc_stat_blksize=[32768,1048576],
  original_prefix_retained_on_read_error=True,original_scandir_no_eintr_retry=True,
  original_direntry_unknown_lstat_then_symlink_follow=True,original_missing_unknown_symlink_probe_repeats_lstat=True,original_lexists_after_complete_closed_iteration=True,
  decoded_names="original fsdecode codepoints encoded as UTF-8 surrogatepass",sort="stable Unicode codepoint order",
  codec_profiles={1:"UTF-8 surrogateescape",2:"ASCII surrogateescape"},
  actual_complete_glob_qualified=False,hardware_network_public_qualified=False)
 return {"host_python_glob.hepta":raw,"host_python_glob_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
