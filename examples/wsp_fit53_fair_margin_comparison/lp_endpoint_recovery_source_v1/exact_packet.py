"""Independent stdlib decoder for the already-sealed common affine packet."""
from fractions import Fraction as F
import io,struct,zipfile
from common import Refusal,identity,parse,sha
from exact import fraction_text,pack_words,unpack_words

NAMES={"HEADER.json","A.f64","B64.f64","B_EXACT.json","ROWS.json","PARENT_Q.f64"}

def load(raw,old_protocol,old_seal,counters):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if len(z.namelist())!=6 or set(z.namelist())!=NAMES:
            raise Refusal("original common packet member set")
        if any(x.is_dir() or x.compress_type!=zipfile.ZIP_STORED or x.file_size>4*1024*1024 for x in z.infolist()):
            raise Refusal("common packet member extent/type")
        members={n:z.read(n) for n in z.namelist()}
    counters["packet_members_verified"]+=6
    header=parse(members["HEADER.json"])
    expected={
        "schema":"fair-margin-common-packet-v1","source_seal_sha256":old_seal,
        "source_protocol_sha256":old_protocol["sha256"],
        "snapshot_sha256":old_protocol["parsed"]["input"]["snapshot_archive"]["sha256"],
        "parent_gzip_sha256":old_protocol["parsed"]["input"]["parent"]["gzip_sha256"],
        "parent_canonical_sha256":old_protocol["parsed"]["input"]["parent"]["canonical_sha256"],
        "work_box":old_protocol["parsed"]["problem"]["work_box"],
        "actual_box":old_protocol["parsed"]["problem"]["actual_box"],
        "required_margin":old_protocol["parsed"]["problem"]["required_exact_affine_margin"],
        "row_count":1500,"width":147,
        "target_world_ids":[w["world_id"] for w in old_protocol["parsed"]["input"]["worlds"]]}
    if any(header[k]!=v for k,v in expected.items()) or set(header["files"])!=NAMES-{"HEADER.json"}:
        raise Refusal("original packet/source/domain binding")
    for name,pin in header["files"].items():
        if identity(members[name])!=pin:raise Refusal("packet member identity")
    actual={"A_sha256":sha(members["A.f64"]),"exact_rhs_sha256":sha(members["B_EXACT.json"]),
            "row_metadata_sha256":sha(members["ROWS.json"])}
    fixed=old_protocol["parsed"]["input"]["current_affine_identity"]
    if actual!=header["problem_identity"] or any(actual[k]!=fixed[k] for k in actual):
        raise Refusal("original current-H affine identity")
    if len(members["A.f64"])!=1500*147*8:raise Refusal("A byte length")
    rows=[]
    for packed in struct.iter_unpack("<147d",members["A.f64"]):
        row=[]
        for j,x in enumerate(packed):
            if not (-1<=x<=1):raise Refusal("finite bounded coefficient")
            if x!=0:row.append((j,F(x)))
        if len(row)>98:raise Refusal("row support cap")
        rows.append(tuple(row))
    counters["A_words_decoded"]+=1500*147
    texts=parse(members["B_EXACT.json"],4*1024*1024)
    if not isinstance(texts,list) or len(texts)!=1500:raise Refusal("RHS extent")
    rhs=[fraction_text(x) for x in texts]
    counters["exact_RHS_terms_decoded"]+=1500
    b64=unpack_words(members["B64.f64"],1500)
    counters["b64_words_decoded"]+=1500
    if pack_words([float(x) for x in rhs])!=pack_words(b64):raise Refusal("shared rounded RHS")
    meta=parse(members["ROWS.json"])
    if not isinstance(meta,list) or len(meta)!=1500:raise Refusal("row metadata extent")
    for r in meta:
        if set(r)!={"world","state","target","competitor","strict"}:raise Refusal("row metadata fields")
        wi,si,a,b=r["world"],r["state"],r["target"],r["competitor"]
        if (type(wi)is not int or wi not in (0,1) or type(si)is not int
            or not 0<=si<old_protocol["parsed"]["input"]["worlds"][wi]["states"]
            or type(a)is not int or type(b)is not int or a not in range(6) or b not in range(6)
            or a==b or type(r["strict"])is not bool or r["strict"]!=(a>b)):
            raise Refusal("row metadata domain")
    if sum(r["strict"] for r in meta)!=723:raise Refusal("strict row count")
    theta=unpack_words(members["PARENT_Q.f64"],147);counters["parent_Q_words_decoded"]+=147
    return {"header":header,"rows":rows,"rhs":rhs,"parent_q":theta,"R":F(header["work_box"]),
            "R0":F(header["actual_box"]),"required":F(header["required_margin"])}
