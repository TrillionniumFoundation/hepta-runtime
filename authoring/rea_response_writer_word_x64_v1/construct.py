from pathlib import Path
import hashlib,json,struct,sys,time
B=Path(sys.argv[1]);stage=Path(sys.argv[2]);out=Path(sys.argv[3]);out.mkdir(mode=0o700)
sys.path.insert(0,str(B/"compiler"));from hia_native_loader import NativeModule
sha=lambda b:hashlib.sha256(b).hexdigest()
source=(B/"base/rea-response-writer.hepta").read_bytes();base=(B/"base/module.image.bin").read_bytes();bound_raw=(B/"lowering/input-binding.json").read_bytes();binding=json.loads(bound_raw);stage_manifest=(stage/"manifest.json").read_bytes()
assert len(base)==198106 and sha(base)==binding["image_sha256"]=="9a086548ced4d423895508413fadffd01ce891751cba8d191cd0b2f329aba824"
wire=b"HRWWST01"+struct.pack("<Q",len(base))+base;t=time.monotonic()
with NativeModule(stage/"manifest.json",manifest_sha256=sha(stage_manifest))as module:n,output,work=module.invoke_raw(wire,output_capacity=len(base)+288,workspace_capacity=65536,output_fill=0xa5,workspace_fill=0x5a)
(out/"construct-input.bin").write_bytes(wire);(out/"construct-output.full.bin").write_bytes(output);(out/"construct-workspace.full.bin").write_bytes(work)
assert n==len(output)==198394
restored=bytearray(output[:len(base)]);newcode=bytearray(output[len(base):]);originalcode=(B/"lowering/word-guards.bin").read_bytes()
assert len(newcode)==len(originalcode)==288
for target in binding["input_binding"]["targets"] if "input_binding"in binding else binding["targets"]:
 off=target["function_offset"];fb=target["fallback"];entry=target["code_entry"];prologue=bytes.fromhex(target["original_prologue_hex"])
 assert output[off:off+11]==b"\xe9"+struct.pack("<I",(len(base)+entry-off-5)&0xffffffff)+b"\x90"*6
 assert newcode[fb:fb+11]==prologue
 assert newcode[fb+11]==0xe9 and struct.unpack_from("<i",newcode,fb+12)[0]==off+11-(len(base)+fb+16)
 restored[off:off+11]=prologue;newcode[fb:fb+16]=originalcode[fb:fb+16]
assert bytes(restored)==base and bytes(newcode)==originalcode
manifest=json.loads((B/"base/manifest.json").read_bytes());manifest.update(name="rea-response-writer-word-native",source="rea-response-writer.hepta",image="module.image.bin",image_sha256=sha(output),lowering={"schema":"hepta.runtime.rea-response-writer-word-lowering-product.v1","product_is_direct_B3_output":False,"base_image_sha256":sha(base),"stage_source_sha256":json.loads(stage_manifest)["source_sha256"],"stage_image_sha256":json.loads(stage_manifest)["image_sha256"],"input_binding_sha256":sha(bound_raw),"behavior_qualified":False})
(out/"module.image.bin").write_bytes(output);(out/"rea-response-writer.hepta").write_bytes(source);(out/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
assert (stage/"manifest.json").read_bytes()==stage_manifest and (B/"lowering/input-binding.json").read_bytes()==bound_raw and (B/"base/module.image.bin").read_bytes()==base
report=dict(state="PASS",return_value=n,image_bytes=len(output),image_sha256=sha(output),output_sha256=sha(output),workspace_sha256=sha(work),source_sha256=sha(source),source_unchanged=True,unchanged_original_image_reconstructed=True,all_embedded_code_bytes_reconstructed=True,seconds=time.monotonic()-t,behavior_qualified=False)
(out/"receipt.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
