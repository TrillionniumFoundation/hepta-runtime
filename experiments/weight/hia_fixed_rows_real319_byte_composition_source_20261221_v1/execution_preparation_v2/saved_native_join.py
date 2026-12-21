"""SOURCE_ONLY byte joins to completed18117/9093 outputs; no ELF/reference.

All prior physical objects are separately full-SHA-bound. Their original
workspace qualification is not repeated here. This reader connects only the
already returned words to the same current constructor products/prefixes/cuts.
The midpoint-to-N conversion remains an explicitly retained host component.
"""
import hashlib
import struct
from row_codec import decode_complete_output, need

TOTAL_INVERSE, TOTAL_PROJECT = 18117, 9093
EMPTY = (1 << 32) - 1

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def inverse_axis(saved, actual):
    """Fixed old operation axis. Thresholds are saved words, never recomputed."""
    ordinal = 0
    for state in actual:
        s = state.index
        for row in state.rows:
            suffix = saved["suffixes"].get((s, row.row))
            if suffix is not None:
                yield (ordinal,s,row.row,0,48,row.threshold,row.bias,suffix[47])
                ordinal += 1
                for feature in range(47,0,-1):
                    yield (ordinal,s,row.row,1,feature,suffix[feature],
                           row.products[feature],suffix[feature-1])
                    ordinal += 1
            for coordinate in saved["active"]:
                if coordinate // 49 != row.row:
                    continue
                _, record = saved["family_records"][(s,coordinate)]
                _, kind, _ = struct.unpack_from("<HBB",record)
                if kind in (1,2):
                    feature = coordinate % 49
                    prefix,q = struct.unpack_from("<QQ",record,28)
                    need(suffix is not None and prefix == row.prefixes[feature],
                         "same original prefix and actual current row")
                    yield (ordinal,s,row.row,2,feature,suffix[feature],prefix,q)
                    ordinal += 1
    need(ordinal == TOTAL_INVERSE,"one complete original18117 axis")

def join_inverse(saved,actual,parts,prior_protocol_sha):
    need(len(parts) == 5,"five original inverse parts")
    axis = iter(inverse_axis(saved,actual))
    result = bytearray(struct.pack("<8s3Q32s",b"ROWI1811",1,TOTAL_INVERSE,128,
                                   bytes.fromhex(prior_protocol_sha)))
    returned_suffix,ordinal = {},0
    counts = {"old_records_read":0,"suffix_bias":0,"suffix_product":0,"prefix":0,
              "actual_previous_suffix_inputs":0,"new_inverse_calls":0,
              "old_workspace_mathematics_reexecuted":0}
    for part,raw in enumerate(parts):
        n = min(4095,TOTAL_INVERSE-part*4095)
        need(raw[:64] == struct.pack("<8s5Q16x",b"I64PART1",1,part,part*4095,n,1024)
             and len(raw) == 64+n*1024,"complete unchanged inverse physical part")
        for within in range(n):
            record = raw[64+within*1024:64+(within+1)*1024]
            magic,version,index,state,row,phase,feature,t,c,want,returned,width = \
                struct.unpack_from("<8s11Q",record)
            expected = next(axis)
            need((magic,version,width) == (b"I64CMP01",1,12352) and
                 (index,state,row,phase,feature,t,c,want) == expected and
                 index == ordinal and returned == 0,
                 "old actual wire equals current row/retained suffix operand words")
            out = struct.unpack_from("<8Q",record,128)
            need(out[:3] == (0x0031523436414948,1,1) and out[3] == want,
                 "retained complete native return agrees with saved threshold")
            q = out[3]
            if phase:
                need(returned_suffix[(state,row,feature)] == t,
                     "later t is the earlier actual returned q, not a newly simulated suffix")
                counts["actual_previous_suffix_inputs"] += 1
            if phase == 0:
                returned_suffix[(state,row,47)] = q
                counts["suffix_bias"] += 1
            elif phase == 1:
                need((state,row,feature-1) not in returned_suffix,"one old suffix return per slot")
                returned_suffix[(state,row,feature-1)] = q
                counts["suffix_product"] += 1
            else:
                need(phase == 2,"old original prefix branch")
                counts["prefix"] += 1
            source_sha = saved["states"][state]["source_sha256"]
            result += struct.pack("<8Q32s32s",index,state,row,phase,feature,t,c,q,
                                  bytes.fromhex(source_sha),hashlib.sha256(record).digest())
            ordinal += 1
            counts["old_records_read"] += 1
    need(next(axis,None) is None and ordinal == TOTAL_INVERSE and len(returned_suffix) == 9216
         and (counts["suffix_bias"],counts["suffix_product"],counts["prefix"],
              counts["actual_previous_suffix_inputs"]) == (192,9024,8901,17925),
         "whole original chain, no skipped or duplicated branch")
    need(len(result) == 2319040,"complete fixed128-byte inverse join evidence")
    return bytes(result),counts

def projection_axis(saved,actual):
    ordinal = product = bias = constants = 0
    for state in actual:
        s = state.index
        for coordinate in saved["active"]:
            family_index,record = saved["family_records"][(s,coordinate)]
            _,kind,flags = struct.unpack_from("<HBB",record)
            if kind not in (1,3):
                constants += 1
                continue
            row,feature = divmod(coordinate,49)
            native_row = state.rows[row]
            prefix,cut = struct.unpack_from("<QQ",record,28)
            need(native_row.target_legal and native_row.threshold is not None and
                 prefix == native_row.prefixes[feature],"projection joins the actual fixed prefix")
            nbytes = record[44:247]+bytes(5)
            sign = record[247]
            need(sign in (0,1) and (any(nbytes) or sign == 0),"canonical retained numerator sign")
            if kind == 1:
                need(feature < 48 and flags <= 3,"original variable-product record")
                h = saved["states"][s]["hidden"][feature]
                exponent,fraction = (h >> 52)&2047,h&((1 << 52)-1)
                need(exponent != 2047 and (h&((1 << 63)-1)) != 0 and
                     bool(flags&2) == bool(h >> 63),"same finite nonzero-H direction")
                # Exact word serialization, no inverse/midpoint/projection.
                d = 2*fraction if exponent == 0 else ((1 << 52)|fraction) << exponent
                product += 1
            else:
                need(feature == 48 and flags <= 1 and cut == native_row.threshold,
                     "bias direct cut uses the actual row threshold and prefix48")
                d = 1 << 1075
                bias += 1
            control = sign | ((flags&1) << 1) | ((flags&2) << 1)
            lo,hi = saved["geometry"][coordinate]["original_rank_interval"]
            wire = struct.pack("<8Q",0x0031563632504648,1,480,26,control,lo,hi,0)
            wire += nbytes+d.to_bytes(208,"little")
            winlo,winhi = struct.unpack_from("<II",record,4)
            packed = 1 if (winlo,winhi) == (EMPTY,EMPTY) else (winhi << 32)|winlo
            yield (ordinal,s,coordinate,kind,control,packed,lo,hi,
                   saved["states"][s]["source_sha256"],record,wire,family_index)
            ordinal += 1
    need((ordinal,product,bias,constants) == (9093,8901,192,21212),
         "same complete9093 projection axis and21212 nonprojection records")

def join_projection(saved,actual,parts,prior_protocol_sha):
    need(len(parts) == 5,"five original H26 parts")
    axis = iter(projection_axis(saved,actual))
    result = bytearray(struct.pack("<8s3Q32s",b"ROWP9091",1,TOTAL_PROJECT,128,
                                   bytes.fromhex(prior_protocol_sha)))
    ordinal = 0
    for part,raw in enumerate(parts):
        n = min(2048,TOTAL_PROJECT-part*2048)
        need(raw[:64] == struct.pack("<8sIIII32s8x",b"H26PRT01",1,1648,part*2048,n,
                                    bytes.fromhex(prior_protocol_sha)) and len(raw) == 64+n*1648,
             "whole unchanged H26 physical part")
        for within in range(n):
            frame = raw[64+within*1648:64+(within+1)*1648]
            item = next(axis)
            index,s,coord,kind,control,packed,lo,hi,state_sha,record,wire,_ = item
            need(index == ordinal and frame[:64] == struct.pack("<8sQHHBBHQ32s",b"H26R1471",index,
                s,coord,kind,control,0,0,bytes.fromhex(state_sha)) and frame[64:544] == wire,
                "old actual full H26 wire and same state/family/threshold source")
            output = struct.unpack_from("<8Q",frame,544)
            need(output[:4] == (0x0031523632504648,1,1,packed) and output[7] == 0,
                 "same retained actual projection output and original expected interval")
            need(frame[608:1024] == wire[64:] and len(frame[1024:]) == 624,
                 "complete old workspace retained; no new workspace oracle")
            result += struct.pack("<8Q32s32s",index,s,coord,kind,control,packed,lo,hi,
                                  hashlib.sha256(record).digest(),hashlib.sha256(frame).digest())
            ordinal += 1
    need(next(axis,None) is None and ordinal == TOTAL_PROJECT and len(result) == 1163968,
         "all9093 old projections joined once")
    return bytes(result),{"old_frames_read":9093,"product_denominator_word_encodings":8901,
        "bias_denominator_word_encodings":192,"new_midpoint_calls":0,
        "new_projection_or_reference_calls":0,"new_native_calls":0,
        "N_values_copied_from_qualified_original_STATE_records":9093,
        "N_generation_is_not_newly_native_qualified":True}

def join_all(saved,actual_output,header,inverse_parts,project_parts,old_protocols):
    need(actual_output == saved["expected"],"all constructor output bytes must match before composition")
    actual = decode_complete_output(actual_output,header)
    need(len(actual) == 319,"same full actual319 axis")
    inverse,ic = join_inverse(saved,actual,inverse_parts,old_protocols["inverse18117"])
    project,pc = join_projection(saved,actual,project_parts,old_protocols["project9093"])
    return inverse,project,{"all_joined":True,"inverse":ic,"projection":pc,
        "retained_native_calls_reexecuted":0,"new_native_calls_by_join":0,
        "saved_midpoint_numerator_generation_remains_host":True,
        "global_interval_aggregation_remains_host":True,
        "full_planner_or_body_native":False,"new_quality_or_NDU_admission":False}
