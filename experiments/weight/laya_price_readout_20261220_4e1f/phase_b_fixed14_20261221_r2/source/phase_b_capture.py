"""Frozen other480 subset loader; no numerical framework or model import."""
from pathlib import Path
import math,struct
from capture_contract import read_pin,unique_json,member,LATEST_ADAPTER_SHA,BASE_ID
MANIFEST_SHA="137ffc6f3bc65253f8e7bcec0f9206c2f1f94f555fc771336d4989cceee23cb5"
def load_other480(root,manifest_sha,binding_pin,old72):
 if manifest_sha!=MANIFEST_SHA:raise ValueError("ORIGINAL480_MANIFEST_IDENTITY")
 root=Path(root);doc=unique_json(read_pin(root/"MANIFEST.json",manifest_sha))
 if doc.get("schema")!="wsp.laya.price480.activation_capture.v1" or doc.get("status")!="CAPTURE_COMPLETE_NOT_REPAIR" or doc.get("complete_row_receipts")!=480:raise ValueError("ORIGINAL480_TERMINAL")
 if doc.get("model_forwards_started")!=480 or doc.get("model_forwards_returned")!=480 or doc.get("training_steps")!=0 or doc.get("parameter_writes")!=0:raise ValueError("ORIGINAL480_SCOPE")
 records={x["name"]:x for x in doc["records"]}
 if len(records)!=6241 or len(records)!=len(doc["records"]):raise ValueError("ORIGINAL480_RECORD_DOMAIN")
 read_names=set()
 def record(name):
  x=records[name];b=read_pin(member(root,name),x["sha256"])
  if len(b)!=x["bytes"]:raise ValueError("ORIGINAL480_EXTENT")
  read_names.add(name);return b
 started=unique_json(record("STARTED.json"));binding=started["binding"]
 read_pin(binding_pin["path"],binding_pin["sha256"])
 if binding["immutable_input_manifest_sha256"]!=binding_pin["sha256"] or binding["adapter_sha256"]!=LATEST_ADAPTER_SHA or binding["base_id"]!=BASE_ID:raise ValueError("ORIGINAL480_SOURCE_MODEL")
 if len(binding["ordered_rows"])!=480:raise ValueError("ORIGINAL480_ORDER")
 old_ids={x["metadata"]["row_id"] for x in old72["rows"][:32]};ids=set();rows=[]
 shapes={"scorer3_input":([1,7,768],21504),"act_input":([1,772],3088),
         "price_logits":([1,7],28),"action_logits":([1,2],8)}
 for i in range(480):
  row=unique_json(record(f"{i:03d}_receipt.json"))
  if row["index"]!=i or row["kind"]!="PRICE" or type(row["target_class"]) is not int or not 0<=row["target_class"]<7:raise ValueError("ORIGINAL480_ROW_SCHEMA")
  if row["row_id"] in old_ids or row["row_id"] in ids:raise ValueError("ORIGINAL480_OLD32_EXCLUSION_OR_DUPLICATE")
  ids.add(row["row_id"])
  for key in ("row_id","input_id","kind"):
   if row[key]!=binding["ordered_rows"][i][key]:raise ValueError("ORIGINAL480_ROW_BINDING")
  if row.get("parent_correct") is not None or row.get("frozen_parent_probs") is not None or row.get("parent_prediction_status")!="UNAVAILABLE_NOT_COMPUTED":raise ValueError("NO_PARENT480_LABEL_AUTHORITY")
  if row.get("current_forward_candidate_id")!=binding["candidate_id"]:raise ValueError("ORIGINAL480_CANDIDATE")
  tensors={}
  for name,(shape,size) in shapes.items():
   x=row["tensors"][name]
   if x["shape"]!=shape or x["dtype"]!="torch.float32" or x["byte_order"]!="little":raise ValueError("ORIGINAL480_F32_SHAPE")
   raw=record(x["name"])
   if len(raw)!=size or x["sha256"]!=records[x["name"]]["sha256"] or not all(math.isfinite(v[0]) for v in struct.iter_unpack("<f",raw)):raise ValueError("ORIGINAL480_F32_WORDS")
   tensors[name]=raw
  if record(row["tensors"]["input_marker_mask"]["name"])!=b"\x01"*7:raise ValueError("ORIGINAL480_FULL_MASK")
  if record(row["tensors"]["input_qtype"]["name"])!=struct.pack("<q",0):raise ValueError("ORIGINAL480_QTYPE")
  rows.append({"metadata":row,"tensors":tensors})
 if len(read_names)!=3361:raise ValueError("FROZEN_480_READ_SET")
 return {"rows":rows,"binding":binding,"manifest_sha256":manifest_sha,"record_files_read":len(read_names),
         "parent480_available":False,"encoder_calls":0,"historically_exposed":True}
