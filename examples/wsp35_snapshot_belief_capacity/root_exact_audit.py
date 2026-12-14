"""Independent WSP35 byte/Fraction audit. Standard library only; no model or optimizer."""
from pathlib import Path
from fractions import Fraction as F
import ast,datetime,gzip,hashlib,io,json,math,os,struct,time,zipfile

ROOT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery")
ARCHIVE=ROOT/"wsp35_current_snapshot_science_attempt_v1/wsp35_capacity_evidence_private.zip"
SNAPSHOT=Path("/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip")
MOTHER=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research/fit53_historical/value_edit/inputs/fit_53_A.json.gz")
OUTPUT=ROOT/"wsp35_root_exact_audit_v2"
ARCHIVE_SHA="dea6ed7fdba3f8d6f9e03d6d8039686718c65f05408b382343524cc06ff88185"
SNAPSHOT_SHA="3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f"
MOTHER_SHA="f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"
PROTOCOL="b6bb07fa609e5317d9b03e98b0725b7182dd25a190fb99ca00f23b25998fd119"
H_SHAS=["600db1833111afe8b4fbc4bf0e4b69eed2f5c06acce7d453fde165c6c1543b2e",
        "e79a9bd37b4a05283f83d0d696d593bbf1636f4c1dc2b0cb6e823ef5a4c83dbe"]
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def qsha(values):return sha(canonical([str(v) for v in values]))
def require(value,message):
    if not value:raise ValueError(message)
def checked(path,size,digest):
    require(path.is_file() and not path.is_symlink(),"regular input")
    b=path.read_bytes();require(len(b)==size and sha(b)==digest,"input identity "+path.name);return b
def js(z,n):
    b=z.read(n);return json.loads(gzip.decompress(b) if n.endswith(".gz") else b)
def array(z,n,shape,dtype):
    b=z.read(n+".npy");require(b[:6]==b"\x93NUMPY","NPY magic")
    v=b[6];require(v in (1,2,3),"NPY version")
    start=10 if v==1 else 12
    length=int.from_bytes(b[8:start],"little")
    header=ast.literal_eval(b[start:start+length].decode("utf-8" if v==3 else "latin1"))
    require(header["descr"]==dtype and header["shape"]==shape and header["fortran_order"] is False,"NPY header "+n)
    raw=b[start+length:];size=math.prod(shape)
    require(len(raw)==size*(8 if dtype=="<f8" else 1),"NPY payload size")
    values=struct.unpack("<"+("d" if dtype=="<f8" else "?")*size,raw)
    if dtype=="<f8":require(all(math.isfinite(v) for v in values),"NPY finite")
    return raw,values
def statistics(margins):
    return dict(positive=sum(v>0 for v in margins),negative=sum(v<0 for v in margins),
                zero=sum(v==0 for v in margins),minimum_exact=str(min(margins)),sha256=qsha(margins))
def put(name,value):
    body=(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    with (OUTPUT/name).open("xb") as f:f.write(body);f.flush();os.fsync(f.fileno())
    return dict(bytes=len(body),sha256=sha(body))
def run():
    started=time.perf_counter();os.umask(0o077);OUTPUT.mkdir(mode=0o700,exist_ok=False)
    put("ATTEMPT.json",dict(schema="wsp35-root-independent-exact-attempt-v1",utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        input_sha256=ARCHIVE_SHA,scope="read bound archives and exact certificates; no model, solver, native or parameter write"))
    checked(ARCHIVE,1387641,ARCHIVE_SHA);checked(SNAPSHOT,440923,SNAPSHOT_SHA)
    parent=json.loads(gzip.decompress(checked(MOTHER,162370,MOTHER_SHA)))
    with zipfile.ZipFile(ARCHIVE) as z:
        require(len(z.namelist())==20 and len(set(z.namelist()))==20 and z.testzip() is None,"archive count/CRC")
        inventory=[dict(name=i.filename,bytes=i.file_size,sha256=sha(z.read(i.filename))) for i in z.infolist()]
        for m,prefix in [("evidence/MANIFEST.json","evidence/"),("private/MANIFEST.json","private/")]:
            for n,item in js(z,m)["files"].items():
                b=z.read(prefix+n);require(len(b)==item["bytes"] and sha(b)==item["sha256"],"manifest "+n)
        complete=js(z,"evidence/COMPLETE.json")
        for key,n in [("results_sha256","evidence/RESULTS.json"),("public_manifest_sha256","evidence/MANIFEST.json"),("private_manifest_sha256","private/MANIFEST.json")]:
            require(sha(z.read(n))==complete[key],"complete chain")
        data=js(z,"private/DATASET.json.gz");inp=js(z,"private/INPUT_independent.json.gz")
        witness=js(z,"private/WITNESS_independent.json.gz");oldw=js(z,"private/WITNESS_original_B.json.gz")
        numeric=js(z,"private/NUMERIC_independent.json");cap=js(z,"evidence/INDEPENDENT_CAPACITY.json")
        oldpub=js(z,"evidence/ORIGINAL_B.json");pop=js(z,"evidence/POPULATION.json")
        results=js(z,"evidence/RESULTS.json")
        require(all(v["protocol_sha256"]==PROTOCOL for v in (inp,witness,oldw,numeric,results)),"protocol chain")
        require(numeric["input_sha256"]==sha(z.read("private/INPUT_independent.json.gz")),"numeric input SHA")
    parent_b=parent["network"]["w2"][3]+[parent["network"]["b2"][3]]
    oldbytes=struct.pack("<49d",*parent_b)
    require(oldbytes.hex()==data["parent_b_binary64_le_hex"],"mother physical B mapping")
    require(sha(oldbytes)==pop["parent_B_binary64_sha256"],"mother B SHA")
    old=list(map(F,parent_b));newpacket=witness["returned_beta"]
    newbytes=b"".join(bytes.fromhex(v) for v in newpacket["beta_binary64_hex"])
    require(len(newbytes)==392,"new 49 words")
    new=list(map(F,struct.unpack("<49d",newbytes)))
    require([str(v) for v in new]==newpacket["beta_exact"],"new exact words")
    require(newbytes==struct.pack("<49d",*[float.fromhex(v) for v in numeric["beta_hex"]]),"numeric versus certificate words")
    require(max(map(abs,new))<=1 and F(newpacket["normalization_scale_exact"])==1,"unit box without scaling")
    require(sha(newbytes)==cap["positive_certificate"]["beta_binary64_sha256"],"new beta SHA")
    require(len(data["states"])==1004 and inp["width"]==49 and len(inp["G"])==1004,"population dimensions")
    features=[];labels={law:[] for law in ("learned","independent")};perworld=[];hbytes=[]
    with zipfile.ZipFile(SNAPSHOT) as sz:
        require(sz.testzip() is None,"snapshot CRC")
        offset=0
        for wi,n in enumerate((459,545)):
            graph=js(sz,f"private/GRAPH_{wi}.json.gz")
            require(graph["public"]==data["public_worlds"][wi] and len(graph["states"])==n,"graph world binding")
            with zipfile.ZipFile(io.BytesIO(sz.read(f"private/WORLD_{wi}.npz"))) as nz:
                hb,hv=array(nz,"H",(n,49),"<f8");mb,mv=array(nz,"masks",(n,6),"|b1")
                require(sha(hb)==H_SHAS[wi],"current H pin")
                hbytes.append(hb)
                reward={law:array(nz,law+"__terminal_rewards",(n,6),"<f8")[1] for law in labels}
            for i in range(n):
                si=offset+i;state=data["states"][si];rowbytes=hb[i*392:(i+1)*392]
                row=list(map(F,hv[i*49:(i+1)*49]));features.append(row)
                mask=list(mv[i*6:(i+1)*6])
                require(row[-1]==1 and state["global_state_index"]==si and state["world_index"]==wi and state["state_index"]==i,"state index/affine intercept")
                require(state["state"]==graph["states"][i] and state["mask"]==mask,"state/mask identity")
                require(state["world_id"]==graph["public"]["id"],"world id")
                require(rowbytes.hex()==state["feature_binary64_le_hex"] and sha(rowbytes)==state["feature_binary64_sha256"],"state feature bytes")
                require(qsha(row)==state["feature_mathematical_sha256"],"state rational features")
                for law in labels:
                    r={a:F(reward[law][i*6+a]) for a in (0,4,5) if mask[a]}
                    require(4 in r and 5 in r,"submit legal")
                    gap=r[5]-r[4];label=(gap>0)-(gap<0)
                    require(label in (-1,1),"strict state")
                    labels[law].append(label);rec=state["labels"][law]
                    require(rec["label"]==label and F(rec["gap_exact"])==gap,"terminal label")
                    require(rec["all_legal_terminal_rewards"]=={str(a):str(v) for a,v in r.items()},"terminal rewards")
                    require(rec["optimal_submit_set"]==[a for a in (4,5) if r[a]==max(r[4],r[5])],"submit optimum")
                    require(rec["terminal_optimal_set"]==[a for a in sorted(r) if r[a]==max(r.values())],"terminal optimum")
                    metadata=data["strict_problem_rows"][law][si]
                    require(metadata==oldw["rows"][law][si] and metadata["global_state_index"]==si and metadata["label"]==label,"row metadata")
                    require(F(metadata["gap_exact"])==gap,"row gap")
            perworld.append(dict(world_index=wi,states=n,H_sha256=sha(hb)))
            offset+=n
    require(sha(b"".join(hbytes))==pop["feature_binary64_sha256"],"whole feature bytes")
    require(sha(canonical([[str(v) for v in row] for row in features]))==pop["feature_mathematical_sha256"],"whole feature rationals")
    G=[[label*v for v in row] for row,label in zip(features,labels["independent"])]
    require([[str(v) for v in row] for row in G]==inp["G"],"all exact signed rows")
    gd=sha(canonical(inp["G"]));require(gd==inp["exact_G_sha256"]==cap["exact_G_sha256"]==numeric["exact_G_sha256"],"exact matrix SHA")
    require(witness["row_metadata"]==data["strict_problem_rows"]["independent"],"witness row order")
    newm=[sum((a*b for a,b in zip(row,new)),F(0)) for row in G]
    require([str(v) for v in newm]==newpacket["margin_exact"],"all positive margins")
    ns=statistics(newm);require(ns["positive"]==1004 and ns["zero"]==0 and ns["negative"]==0,"positive certificate")
    require(str(min(newm))==cap["normalized_lower_exact"]==cap["positive_certificate"]["minimum_margin_exact"],"minimum margin")
    require(ns["sha256"]==cap["positive_certificate"]["signed_margin_vector_sha256"],"new margin digest")
    oldstats={};newstats={}
    for law in labels:
        exactscores=[sum((a*b for a,b in zip(row,old)),F(0)) for row in features]
        margins=[s*l for s,l in zip(exactscores,labels[law])]
        require([str(v) for v in margins]==oldw["laws"][law]["margin_exact"],"old exact margins "+law)
        require(b"".join(bytes.fromhex(v) for v in oldw["laws"][law]["beta_binary64_hex"])==oldbytes,"old witness words")
        require([str(v) for v in old]==oldw["laws"][law]["beta_exact"],"old witness exact beta")
        st=statistics(margins);pub=oldpub[law]["exact"]
        require(st["negative"]==pub["negative_rows"] and st["positive"]==pub["positive_rows"] and st["zero"]==pub["zero_rows"],"old counts")
        require(st["minimum_exact"]==pub["minimum_margin_exact"] and st["sha256"]==pub["signed_margin_vector_sha256"],"old margin summary")
        oldstats[law]=st
        nm=[sum((a*b for a,b in zip(row,new)),F(0))*l for row,l in zip(features,labels[law])]
        newstats[law]=statistics(nm)
    conflicts=sum(a!=b for a,b in zip(labels["learned"],labels["independent"]))
    require(conflicts==73 and newstats["learned"]["negative"]==73,"law-conflict algebra")
    rawlambda=[max(F(0),-F(float.fromhex(x))) for x in numeric["marginals_hex"]]
    mass=sum(rawlambda,F(0));require(mass>0,"dual mass")
    lam=[v/mass for v in rawlambda]
    require([str(v) for v in lam]==witness["approximate_lambda"] and sum(lam,F(0))==1,"independent dual normalization")
    require([i for i,v in enumerate(lam) if v]==witness["exact_support"],"exact support indices")
    stationarity=[sum((lam[i]*G[i][j] for i in range(1004)),F(0)) for j in range(49)]
    upper=sum(map(abs,stationarity),F(0));lower=min(newm);gap=upper-lower
    dv=cap["approximate_dual_verification"]
    require(str(upper)==cap["normalized_upper_exact"]==dv["normalized_upper_exact"],"dual upper")
    require(str(gap)==cap["normalized_gap_exact"] and gap>=0,"primal dual gap")
    require(qsha(lam)==dv["lambda_sha256"] and qsha(stationarity)==dv["stationarity_sha256"],"dual digests")
    require(sum(v>0 for v in lam)==28 and upper>0,"dual support/nonzero stationarity")
    delta=[a-b for a,b in zip(new,old)]
    summary=dict(schema="wsp35-root-independent-exact-audit-v1",status="PASS",utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        archive=dict(bytes=1387641,sha256=ARCHIVE_SHA,members=20,all_crc_and_manifest_chains_match=True),
        snapshot=dict(bytes=440923,sha256=SNAPSHOT_SHA,worlds=perworld,H_and_terminal_reward_arrays_decoded=8),
        mother=dict(bytes=162370,sha256=MOTHER_SHA,physical_B_words=49,B_sha256=sha(oldbytes)),
        source_protocol_sha256=PROTOCOL,new_beta_sha256=sha(newbytes),exact_signed_matrix_sha256=gd,
        states=1004,coordinates=49,old_B=oldstats,new_B=newstats,opposite_law_rows=conflicts,
        unit_box_capacity_certificate=dict(lower_exact=str(lower),upper_exact=str(upper),gap_exact=str(gap),dual_nonzero_entries=28),
        physical_B_replacement_diagnostic=dict(changed_words=sum(oldbytes[i:i+8]!=newbytes[i:i+8] for i in range(0,392,8)),
            linf_delta_exact=str(max(map(abs,delta))),squared_frobenius_delta_exact=str(sum((v*v for v in delta),F(0)))),
        new_forward_calls=0,new_hidden_recomputations=0,new_solver_calls=0,new_native_calls=0,
        parameter_writes=0,live_writes=0,private_raw_values_published=False,
        scope="Exact stored-current-H affine capacity and dual; not serialized candidate forward, calibration, policy value, unseen generalization or profit",
        original_transport_history="unknown and fenced; this audit does not change possible campaign LP count",
        wall_seconds=time.perf_counter()-started)
    put("ARCHIVE_MEMBER_IDENTITIES.json",inventory)
    identity=put("ROOT_EXACT_AUDIT.json",summary)
    print(json.dumps(dict(status="PASS",result=identity,wall_seconds=summary["wall_seconds"],states=1004,old_negative={k:v["negative"] for k,v in oldstats.items()},new_negative={k:v["negative"] for k,v in newstats.items()},new_solver_calls=0,new_forward_calls=0),sort_keys=True))
if __name__=="__main__":
    run()
