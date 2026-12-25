# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read complete frozen scientific artifacts and encode every actual endpoint."""
import argparse
from fractions import Fraction
import gzip
import io
import json
import os
from pathlib import Path
import struct
import time
import zipfile
from endpoint_codec import convert,Q
from dot_contract import canonical,pin,sha,PROFILE_SHA,DIM,MAX_VECTORS,VECTOR_BYTES

SCIENTIFIC_PROTOCOL_SHA="f9a127179ddd50f4e5c4c74791d77b052fd75c033db6a73deca7628fc515769d"
PART_LIMIT=3115216
PART_HEADER=struct.Struct("<8sIHH")


def require(condition,message):
    if not condition:raise ValueError(message)


def read(path,expected,limit):
    require(type(expected["bytes"]) is int and 0<=expected["bytes"]<=limit,"bounded input size required")
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(descriptor)
        require(before.st_size==expected["bytes"],"input extent changed")
        with os.fdopen(os.dup(descriptor),"rb") as stream:body=stream.read(limit+1)
        after=os.fstat(descriptor)
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"input changed while reading")
    finally:os.close(descriptor)
    require(pin(body)=={key:expected[key] for key in ("bytes","sha256")},"input content identity changed")
    return body


def save(path,value):
    body=value if type(value) is bytes else canonical(value)
    with path.open("xb") as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    return pin(body)


def validate_head(root_number,head,parts):
    require(head.get("schema")=="hepta-alpha33-Q48-head-v2" and head.get("completed") is True,"incomplete alpha head")
    require(head.get("all_vectors_exported") is True and head["scale"]==Q and head["dimensions"]==DIM
            and head["endpoints"]==2 and len(head["parts"])==3,"wrong alpha endpoint schema")
    require(all(type(head[name]) is int for name in ("scale","dimensions","endpoints")),"typed alpha dimensions required")
    require(type(head["total_vectors"]) is int and 0<head["total_vectors"]<=16384,"invalid complete vector count")
    offset=0;raw_tensor=bytearray();part_pins=[]
    names=[part["file"] for part in head["parts"]]
    require(names==["ROOT%d_PART%d.q48le"%(root_number,index) for index in range(3)],"missing, duplicate or reordered coefficient part")
    require(set(parts)==set(names),"coefficient part set differs")
    for index,part in enumerate(head["parts"]):
        count=part["vectors"]
        require(type(count) is int and 0<=count<=5900 and type(part["first_vector"]) is int
                and part["first_vector"]==offset,"noncontiguous coefficient part")
        require(count==min(5900,max(0,head["total_vectors"]-5900*index)),"coefficient parts use a different fixed split")
        body=parts[part["file"]]
        require(pin(body)=={key:part[key] for key in ("bytes","sha256")},"coefficient part digest changed")
        require(len(body)==16+count*VECTOR_BYTES and PART_HEADER.unpack(body[:16])==(b"HPTA48V2",count,33,2),"invalid coefficient part header")
        raw_tensor.extend(body[16:]);offset+=count
        part_pins.append(dict(ordinal=index,**part))
    require(type(head["total_vectors"]) is int and 0<offset==head["total_vectors"]<=16384,"incomplete coefficient tensor")
    require(head["exact_fraction_statistics"]["coefficients"]==offset*DIM,"coefficient count disagreement")
    return bytes(raw_tensor),part_pins


def validate_partition(head,world,root_specification):
    previous=None;cursor=0;selected=[]
    require(type(head["nodes"]) is list and 0<len(head["nodes"])<=4096,"bounded node list required")
    for node in head["nodes"]:
        state,depth=node["state"],node["depth"]
        require(type(state) is int and 0<=state<len(world["states"]) and type(depth) is int and 0<=depth<=2,"invalid observable node")
        require(type(node["fee"]) is str and len(node["fee"])<=128,"bounded exact fee required")
        fee=Fraction(node["fee"])
        require(str(fee)==node["fee"] and 0<=fee<=2,"noncanonical or invalid cumulative fee")
        token=(state,fee,depth)
        require(previous is None or previous<token,"duplicate or reordered observable node")
        previous=token
        actions={str(index) for index,allowed in enumerate(world["masks"][state]) if allowed and (depth or index in (0,4,5))}
        require(set(node["actions"])==actions,"observable node action coverage differs")
        node_vectors=0
        for action in sorted(node["actions"],key=int):
            group=node["actions"][action]
            require(type(group["first_vector"]) is int and group["first_vector"]==cursor
                and type(group["vectors"]) is int and 0<group["vectors"]<=4096,"missing, duplicate or reordered vector group")
            cursor+=group["vectors"];node_vectors+=group["vectors"]
        require(node_vectors<=4096,"node vector limit exceeded")
        if (state,fee,depth)==(root_specification["state"],Fraction(root_specification["fee"]),2):selected.append(node)
    require(cursor==head["total_vectors"] and len(selected)==1,"root or complete tensor partition missing")
    require(head["root_index"]==root_specification["state"] and head["root_fee"]==root_specification["fee"] and head["depth"]==2,"root identity differs")
    return selected[0]


def prepare(options):
    started,cpu=time.monotonic(),time.process_time()
    options.private_output.mkdir(parents=True,exist_ok=False)
    options.receipt_output.mkdir(parents=True,exist_ok=False)
    intent=dict(schema="hepta.wsp.alpha48-source-preparation.v1",completed=False,
        scientific_protocol_sha256=SCIENTIFIC_PROTOCOL_SHA,native_profile_sha256=PROFILE_SHA,
        new_Actor_calls=0,new_Bayes_qualifications=0,new_alpha_compilations=0,new_worlds=0,
        new_native_calls=0,original_E6_weight_updates=0)
    save(options.receipt_output/"INTENT.json",intent)
    protocol_raw=read(options.protocol,dict(bytes=3662,sha256=SCIENTIFIC_PROTOCOL_SHA),4*1024**2)
    protocol=json.loads(protocol_raw)
    result_raw=read(options.source_root/"RESULT.json",dict(bytes=options.result_bytes,sha256=options.result_sha256),4*1024**2)
    result=json.loads(result_raw)
    require(result.get("completed") is True and result["protocol"]==pin(protocol_raw),"complete frozen scientific result required")
    require(len(result["roots"])==3 and result["counts"]["verified_beliefs"]==105,"complete three-root qualification required")
    archive_raw=read(options.input_archive,protocol["input_archive"],4*1024**2)
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
        manifest_raw=archive.read("MANIFEST.json")
        require(pin(manifest_raw)==protocol["input_manifest"],"source closure manifest changed")
        manifest=json.loads(manifest_raw)["files"]
        names=archive.namelist()
        require(len(names)==len(set(names)) and set(names)==set(manifest)|{"MANIFEST.json"},"source closure member set differs")
        def member(name):
            body=archive.read(name)
            require(pin(body)==manifest[name],"source closure member changed")
            return body
        metadata=json.loads(member("INPUT_METADATA.private.json"))
        world_raw=member("world.json.gz")
        require(pin(world_raw)==metadata["world"] and metadata["model"]==protocol["model"],"model/world source identity differs")
        world=json.loads(gzip.decompress(world_raw))
    require([root["state"] for root in metadata["roots"]]==[0,1,5],"fixed root order differs")
    roots=[];chunks=[];conversion_records=[];public_roots=[]
    for number,root_spec in enumerate(metadata["roots"]):
        entry=result["roots"][number]
        require(entry["physical_state"]==root_spec["state"] and entry["depth"]==2 and entry["verified_beliefs"]==35
                and entry["all_exact_values_and_actions_equal"] is True,"root qualification differs")
        name="HEAD_ROOT%d.private.json"%number
        require(entry["artifact"]["file"]==name,"root metadata artifact identity differs")
        head_raw=read(options.source_root/name,entry["artifact"],3*1024**2)
        head=json.loads(head_raw)
        expected_names=["ROOT%d_PART%d.q48le"%(number,index) for index in range(3)]
        require([part["file"] for part in head["parts"]]==expected_names,"complete fixed coefficient parts required before any read")
        parts={part["file"]:read(options.source_root/part["file"],part,PART_LIMIT) for part in head["parts"]}
        tensor,part_pins=validate_head(number,head,parts)
        node=validate_partition(head,world,root_spec)
        encoded=bytearray()
        for offset in range(0,len(tensor),MAX_VECTORS*VECTOR_BYTES):
            body,receipt=convert(tensor[offset:offset+MAX_VECTORS*VECTOR_BYTES])
            encoded.extend(body);conversion_records.append(receipt)
        require(len(encoded)==len(tensor),"F64 coefficient tensor extent differs")
        chunk_ids=[]
        for action in sorted(node["actions"],key=int):
            group=node["actions"][action]
            for offset in range(0,group["vectors"],MAX_VECTORS):
                first=group["first_vector"]+offset;count=min(MAX_VECTORS,group["vectors"]-offset)
                identity="r%d-a%s-v%05d"%(number,action,first)
                body=bytes(encoded[first*VECTOR_BYTES:(first+count)*VECTOR_BYTES])
                artifact=save(options.private_output/(identity+".private.f64le"),body)
                spec=dict(profile_sha256=PROFILE_SHA,source_head_sha256=sha(head_raw),weights_sha256=artifact["sha256"],
                    root=number,node=root_spec["state"],action=int(action),first_vector=first,vectors=count)
                chunks.append(dict(id=identity,file=identity+".private.f64le",artifact=artifact,specification=spec))
                chunk_ids.append(identity)
        records=head["qualification"]
        require(len(records)==35 and all(type(record["belief"]) is int and record["belief"]==index
                for index,record in enumerate(records)),"fixed belief sequence differs")
        for record in records:
            require(type(record["action"]) is int and str(record["action"]) in node["actions"]
                    and set(record["values"])==set(node["actions"]),"reference action coverage differs")
            for value in record["values"].values():
                pair=value["Q48"]
                require(len(pair)==2 and all(type(word) is int for word in pair)
                    and -24*Q<=pair[0]<=pair[1]<=Q and pair[1]-pair[0]<=1,"invalid exact-reference enclosure")
        belief=head["root_belief_Q48"]
        require(len(belief)==DIM and all(len(pair)==2 and all(type(word) is int for word in pair)
            and 0<=pair[0]<=pair[1]<=Q and pair[1]-pair[0]<=1 for pair in belief),"invalid historical belief enclosure")
        require(sum(pair[0] for pair in belief)<=Q<=sum(pair[1] for pair in belief),"historical belief normalization enclosure failed")
        tick=world["states"][root_spec["state"]]["tick"]
        mask=sum(1<<index for index,allowed in enumerate(world["masks"][root_spec["state"]]) if allowed)
        roots.append(dict(number=number,state=root_spec["state"],fee=root_spec["fee"],depth=2,tick=tick,mask=mask,
            head=pin(head_raw),parts=part_pins,groups=node["actions"],chunk_ids=chunk_ids,
            root_belief_Q48=belief,reference=records,exact_belief_stream_sha256=head["exact_root_belief_stream_sha256"],
            exact_coefficient_stream_sha256=head["exact_coefficient_stream_sha256"]))
        minimum=min(word for (word,) in struct.iter_unpack("<q",tensor))
        maximum=max(word for (word,) in struct.iter_unpack("<q",tensor))
        public_roots.append(dict(root=number,state=root_spec["state"],complete_compiled_vectors=head["total_vectors"],
            root_vectors_by_action={action:group["vectors"] for action,group in node["actions"].items()},
            root_chunks=len(chunk_ids),complete_f64_tensor=pin(bytes(encoded)),original_i64_tensor=pin(tensor),
            observed_scaled_endpoint_range=[minimum,maximum],observed_physical_endpoint_range=[str(Fraction(minimum,Q)),str(Fraction(maximum,Q))],
            observed_scaled_endpoint_max_bits=max(abs(minimum),abs(maximum)).bit_length(),
            producer_reported_exact_fraction_statistics=head["exact_fraction_statistics"],parts=part_pins))
    require(len({chunk["id"] for chunk in chunks})==len(chunks),"duplicate native coefficient chunk")
    checked=sum(record["endpoint_words"] for record in conversion_records)
    require(checked==2*result["counts"]["exact_coefficient_Q48_enclosure_checks"],"full coefficient conversion count differs")
    binding=dict(schema="hepta.wsp.alpha48-source-binding.v1",profile_sha256=PROFILE_SHA,
        scientific_protocol=pin(protocol_raw),scientific_result=pin(result_raw),input_archive=pin(archive_raw),
        model=protocol["model"],dataset=protocol["first_world"],roots=roots,chunks=chunks,
        control=dict(reference_law=protocol["reference_law"],eta=protocol["eta"],lambda_hinge="5",
            cost_per_inclusive_decision="1/100",depth=2,target_tick=6,raw_absolute_value=True),
        scope="complete endpoint conversion for all compiled nodes; native observations only the three fixed depth2 roots",
        root_queries=105,reference_action_values=sum(len(record["values"]) for root in roots for record in root["reference"]))
    binding_pin=save(options.private_output/"SOURCE_BINDING.private.json",binding)
    intent.update(completed=True,source_binding=binding_pin,roots=public_roots,
        complete_endpoint_words_checked=checked,integer_roundtrip_equalities=checked,independent_exact_F64_value_equalities=checked,
        retained_root_chunks=len(chunks),retained_root_endpoint_words=sum(chunk["specification"]["vectors"]*66 for chunk in chunks),
        scientific_result=pin(result_raw),source_files={name:pin((Path(__file__).parent/name).read_bytes())
            for name in ("prepare_source.py","endpoint_codec.py","dot_contract.py")},
        original_exact_fraction_checks_reexecuted=False,CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started)
    save(options.receipt_output/"RESULT.json",intent)
    return intent


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("source-root","protocol","input-archive","private-output","receipt-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--result-bytes",type=int,required=True)
    parser.add_argument("--result-sha256",required=True)
    options=parser.parse_args()
    try:
        result=prepare(options)
        print(json.dumps({key:result[key] for key in ("completed","complete_endpoint_words_checked","retained_root_chunks","CPU_seconds")},sort_keys=True))
    except BaseException as error:
        if options.receipt_output.is_dir() and not (options.receipt_output/"FAILED.json").exists():
            save(options.receipt_output/"FAILED.json",dict(completed=False,error_type=type(error).__name__,
                error=str(error),native_calls=0,new_Actor_calls=0,new_Bayes_qualifications=0,new_worlds=0,
                partial_endpoint_conversion_count="unknown; inspect retained intent and private artifacts"))
        raise
