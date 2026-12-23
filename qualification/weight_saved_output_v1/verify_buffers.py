"""Inspect complete saved allocations and the new native witness. No execution.
The existing owner binds normal processes, image/source identity, and limits.
This module cannot establish those facts from buffers alone.
"""
import hashlib,struct
N=9988
Q_START=30092
OUTPUT_BYTES=30220
SOURCE_BYTES=28800
def need(v,m):
    if not v:raise ValueError(m)
def digest(b):return hashlib.sha256(b).hexdigest()
def verify_saved_allocations(source,initial,workspace_initial,captures):
    payloads={"source":source,"output":initial,"workspace":workspace_initial}
    guards={"source":(0x13,0x31),"output":(0x27,0x72),"workspace":(0x49,0x94)}
    need(set(captures)==set(payloads),"EXACT_THREE_FULL_ALLOCATIONS")
    after={}
    for name,value in payloads.items():
        row=captures[name];need(set(row)=={"before","after"},"FULL_BEFORE_AFTER_KEYS")
        before,end=row["before"],row["after"];lo,hi=guards[name]
        expected=bytes([lo])*64+(value or b"\x6d")+bytes([hi])*64
        need(before==expected and len(end)==len(expected),"FULL_ALLOCATION_EXTENT")
        storage=max(1,len(value))
        need(end[:64]==before[:64] and end[64+storage:]==before[64+storage:]
             and (len(value)>0 or end[64]==before[64]),"ALL_128_GUARD_BYTES")
        if name=="source":need(end==before,"ALL_SOURCE_BYTES_READONLY")
        after[name]=end[64:64+len(value)]
    return after["output"],after["workspace"],{
        "all_full_allocations_verified":True,"all_guards_unchanged":True,
        "source_unchanged":True,"normal_native_event_verified_by_this_helper":False,
        "source_image_custody_verified_by_this_helper":False,
        "disjoint_actual_addresses_checked_by_existing_owner":True}
def decode_saved_quality(source,initial,workspace_initial,output,workspace_after,returned_u64):
    need(type(returned_u64) is int and 0<=returned_u64<=0xffffffff,"ZERO_EXTENDED_U32")
    need(len(output)==len(initial) and len(workspace_after)==len(workspace_initial),"FULL_MUTABLE_EXTENTS")
    base={"core_u32":returned_u64,"full_quality_established":False,"automatic_adoption":False,
          "native_model_reexecution":False,"native_NDU_reexecution":False,
          "positive_retain_reachable":False,"write_phase_entered":False,
          "complete_workspace_preserved":workspace_after==workspace_initial,
          "all_mutable_payload_bytes_unchanged":output==initial and workspace_after==workspace_initial}
    if returned_u64 not in (8,14):
        need(base["all_mutable_payload_bytes_unchanged"],"EARLY_REJECTION_BEFORE_ANY_STORE")
        base["quality"]=None;return base
    need(len(source)==SOURCE_BYTES and len(initial)==OUTPUT_BYTES and len(workspace_initial)==N,
         "VALID_PROFILE_EXTENTS")
    q=struct.unpack("<16Q",output[Q_START:])
    need(q[0]==int.from_bytes(b"QSGATE01","little") and q[1]==1 and q[15]==0
         and q[13:15]==(1728,640),"EXACT_NECESSARY_PROFILE_ONLY")
    passed,bc,cc,gain,guard=q[2:7]
    need(passed in (0,1) and 0<=bc<=32 and 0<=cc<=32
         and gain==int(cc>bc) and guard in (0,1) and passed==int(bool(gain and guard)),"NATIVE_COUNTS_AND_BOOLEAN_WITNESS")
    first,row,channel,index,bb,cb=q[7:13]
    if guard:
        need((first,row,channel,index,bb,cb)==(640,72,3,7,0,0),"NO_DIFFERENCE_SENTINELS")
    else:
        need(0<=first<640 and row==32+first//16,"FIRST_GUARD_ROW")
        within=first%16;ch=0 if within<7 else 1 if within<14 else 2
        word=within-(0 if ch==0 else 7 if ch==1 else 14)
        need(channel==ch and index==word and bb!=cb and bb<=0xffffffff and cb<=0xffffffff,"FIRST_GUARD_WORD")
        at=22720+(row-32)*152+24+within*4
        need(bb==int.from_bytes(source[at:at+4],"little")
             and cb==int.from_bytes(source[at+64:at+68],"little"),"WITNESS_IS_ACTUAL_SOURCE_WORDS")
    base["quality"]={"subset_pass":bool(passed),"baseline_correct":bc,"candidate_correct":cc,
         "fit_gain":bool(gain),"guard_equal":bool(guard),"first_guard_flat":first,
         "first_guard_row":row,"first_guard_channel":channel,"first_guard_word":index,
         "first_guard_baseline_bits":bb,"first_guard_candidate_bits":cb,
         "finite_F32_words_checked":1728,"guard_word_pairs_compared":640,
         "full_quality_established":False}
    if returned_u64==14:
        need(passed==1 and output[:Q_START]==initial[:Q_START] and workspace_after==workspace_initial,
             "SUBSET_PASS_ONLY_FOOTER_NO_WORKSPACE_OR_PREFIX_WRITE")
        base["subset_status"]="SUBSET_PASS_FULL_QUALITY_UNKNOWN";return base
    need(passed==0,"RESTORE_REQUIRES_NATIVE_SUBSET_FAILURE")
    original,candidate=source[:N],source[N:2*N]
    changed=sum(original[j:j+4]!=candidate[j:j+4] for j in range(6912,9984,4))
    norm=int.from_bytes(source[19976:19980],"little")
    need(norm in (0,1),"CANONICAL_NORM_OBSERVATION_ONLY")
    wanted=(int.from_bytes(b"W3ATXN01","little"),8,15,norm,changed,N,3072,N,N,N,N,N,6912,3072,SOURCE_BYTES,N)
    need(struct.unpack("<16Q",output[:128])==wanted,"ALL_TRANSACTION_PHASE_AND_COUNTER_WORDS")
    need(original[:6912]==candidate[:6912] and original[9984:]==candidate[9984:],"ONLY_SUPPORTED_A_CHANGE")
    need(output[128:10116]==original and output[10116:20104]==candidate
         and output[20104:30092]==original and workspace_after==original,"THREE_COMPLETE_SNAPSHOTS_AND_ACTUAL_RESTORE")
    need(workspace_initial!=original,"WORKSPACE_INITIAL_POISON_DIFFERS")
    base.update(write_phase_entered=True,subset_status="NATIVE_SUBSET_FAIL_APPLY_THEN_FULL_RESTORE",
        changed_A_words=changed,workspace_initial_differs_from_original=True,
        applied_image_differs_from_original=candidate!=original,full_9988_final_image_matches_policy=True,
        complete_workspace_preserved=False,all_mutable_payload_bytes_unchanged=False)
    return base
