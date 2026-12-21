"""SOURCE_ONLY saved-word serialization; no dot, inverse, midpoint or projection.

STATE Q1..3 belong to the common563a software-RN64 computation. Only actions
0/4/5 come from the retained e6 Actor forward. This is not a new oracle.
"""
import hashlib
import json
import struct
import zlib
from row_codec import make_wire, need
from row_layout import OUTPUT_MAGIC, VERSION, STATE_OUTPUT, OUTPUT_HEADER

STATES, STATE_BYTES, FAMILY_BYTES = 319,28416,256
SHARED_BYTES, ACTIVE = 4096,95
U64_MAX, EMPTY = (1 << 64)-1,(1 << 32)-1
MAX_RANK = 0xFEFFFFFE
GEOMETRY_SHA = "e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def metadata(raw):
    def pairs(items):
        result = {}
        for key,value in items:
            need(key not in result,"unique original JSON key")
            result[key] = value
        return result
    return json.loads(raw,object_pairs_hook=pairs,parse_float=str,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def lift32(word):
    """Exact storage-bit widening, preserving both zero signs; no RN call."""
    need(type(word) is int and 0 <= word < 1 << 32,"original F32 word")
    sign,exponent,fraction = (word >> 31) << 63,(word >> 23)&255,word&0x7FFFFF
    need(exponent != 255,"finite original F32")
    if exponent:
        return sign | ((exponent+896) << 52) | (fraction << 29)
    if not fraction:
        return sign
    k = fraction.bit_length()-1
    return sign | ((k+874) << 52) | ((fraction-(1 << k)) << (52-k))

def words(raw):
    need(type(raw) is bytes and len(raw)%8 == 0,"whole original words")
    return struct.unpack("<"+"Q"*(len(raw)//8),raw)

def finite(word):
    return type(word) is int and 0 <= word <= U64_MAX and ((word >> 52)&2047) != 2047

def interval(raw):
    pair = struct.unpack("<II",raw)
    need(pair == (EMPTY,EMPTY) or 0 <= pair[0] <= pair[1] <= MAX_RANK,
         "stored finite numeric interval or complete empty sentinel")
    return pair

def bind_saved_rows(raw,commitments):
    """Complete byte decode; caller first authenticates every supplied value."""
    need(set(raw) == {"geometry","state_index","parent_q32","hidden","forward50","world"}
         | {"state_%02d"%i for i in range(10)},"exact decoder inputs")
    need(sha(raw["geometry"]) == GEOMETRY_SHA,"same completed original geometry")
    geometry,index = metadata(raw["geometry"]),metadata(raw["state_index"])
    families = geometry["families"]
    need(len(families) == 147 and all(r["coordinate"] == i for i,r in enumerate(families)),
         "all147 original axes")
    active = tuple(i for i,r in enumerate(families) if r["original_rank_interval"] is not None)
    need(len(active) == ACTIVE and active == tuple(c for c in range(98) if c not in (25,29,78)),
         "exact original95 active coordinates; row counts47,48,0")
    need(index["schema"] == "hepta.shared147.fixed-size-state-pages.v1"
         and index["complete_full_state_axis"] is True and
         index["completed_state_records"] == index["full_state_count"] == STATES and
         index["state_record_bytes"] == STATE_BYTES and index["family_record_bytes"] == FAMILY_BYTES
         and index["shared_header_bytes"] == SHARED_BYTES and
         index["nonempty_families_per_state"] == ACTIVE and
         index["geometry_sha256"] == GEOMETRY_SHA and len(index["pages"]) == 10 and
         len(index["locations"]) == STATES,"complete saved page declaration")
    need(len(raw["parent_q32"]) == 588 and len(raw["hidden"]) == STATES*384 and
         len(raw["forward50"]) == STATES*400,"complete original storage axes")
    q147 = tuple(lift32(v) for v in struct.unpack("<147I",raw["parent_q32"]))
    need(all((v&((1 << 63)-1)) < 0x5F30000000000000 for v in q147),
         "same actual Q storage fits the strict qualified |Q|<2^500 domain")
    dec = zlib.decompressobj(16+zlib.MAX_WBITS)
    world_bytes = dec.decompress(raw["world"],1 << 20)
    need(dec.eof and not dec.unused_data and not dec.unconsumed_tail and len(world_bytes) < 1 << 20,
         "one bounded complete original world gzip")
    world = metadata(world_bytes)
    need(world["root"] == 0 and len(world["states"]) == STATES and len(world["masks"]) == STATES,
         "original saved319 state order")
    masks = []
    for m in world["masks"]:
        need(type(m) is list and len(m) == 6 and
             all(type(v) is bool or (type(v) is int and v in (0,1)) for v in m),"six legal bits")
        mask = sum(int(v) << a for a,v in enumerate(m))
        need(1 <= mask <= 63,"nonempty original legal mask")
        masks.append(mask)
    for page,saved in enumerate(index["pages"]):
        block = raw["state_%02d"%page]
        n = min(32,STATES-page*32)
        expected_header = struct.pack("<8sHHII32s12x",b"S147PG01",1,page,page*32,n,
                                      bytes.fromhex(GEOMETRY_SHA))
        need(saved["path"] == "STATE_%02d.bin"%page and
             saved["completed_state_records"] == saved["declared_states"] == n and
             saved["declared_first_state"] == page*32 and
             saved["actual_prefix_pin"] == saved["pin"] == {"bytes":len(block),"sha256":sha(block)}
             and len(block) == 64+n*STATE_BYTES and block[:64] == expected_header,
             "complete fixed original page bytes")
    states,inputs,suffixes,family_records = [],[],{},{}
    output = bytearray(struct.pack("<8Q",OUTPUT_MAGIC,VERSION,STATES,STATE_OUTPUT,
                                   OUTPUT_HEADER,0,STATES,1))
    source_index = []
    counters = {"state_records":0,"cache_rows":0,"original_F32_bit_lifts":147,
        "hidden_words_bound":0,"fixed_terminal_words_bound":0,"saved_score_words":0,
        "product_words_copied":0,"prefix_words_copied":0,"stored_threshold_rows":0,
        "stored_suffix_rows":0,"family_records":0,"e6_Q123_storage_differences":0,
        "new_host_dot_mul_add_inverse_midpoint_projection_reference_calls":0}
    for s,loc in enumerate(index["locations"]):
        page,within = divmod(s,32)
        offset = 64+within*STATE_BYTES
        block = raw["state_%02d"%page][offset:offset+STATE_BYTES]
        need(loc == {"state":s,"path":"STATE_%02d.bin"%page,"offset":offset,
                     "bytes":STATE_BYTES,"sha256":sha(block)},"same complete saved state")
        magic,version,sid,count,legal,inner,outer,digest = struct.unpack_from("<8sHHHBBB15x32s",block)
        need((magic,version,sid,count) == (b"S147STA1",1,s,ACTIVE) and
             digest.hex() == GEOMETRY_SHA and block[17:32] == bytes(15) and
             legal == masks[s] and 1 <= inner <= 63 and inner&outer == inner and outer&legal == outer,
             "full original state header/action masks")
        scores,hidden = words(block[64:112]),words(block[112:496])
        fixed_bytes = b"".join(raw["forward50"][s*400+a*8:s*400+(a+1)*8] for a in (0,4,5))
        fixed = words(fixed_bytes)
        need(block[112:496] == raw["hidden"][s*384:(s+1)*384] and
             (scores[0],scores[4],scores[5]) == fixed and fixed[0] == 0 and
             all(finite(w) for w in scores+hidden) and
             all((w&((1 << 63)-1)) <= 0x3FF0000000000000 for w in hidden) and
             all((w&((1 << 63)-1)) < 0x5F30000000000000 for w in fixed),
             "literal same-call H48 and fixed0/4/5 words, within qualified domains")
        counters["e6_Q123_storage_differences"] += sum(
            block[64+a*8:64+(a+1)*8] != raw["forward50"][s*400+a*8:s*400+(a+1)*8] for a in (1,2,3))
        inputs.append((hidden,fixed,legal))
        output += struct.pack("<8Q",s,legal,*scores)
        rows = []
        for row in range(3):
            off = 496+row*1176
            axis,target,winner,allowed,present,has_suffix,r0,r1 = struct.unpack_from("<8B",block,off)
            threshold = struct.unpack_from("<Q",block,off+8)[0]
            products,prefixes = words(block[off+16:off+400]),words(block[off+400:off+792])
            suffix = words(block[off+792:off+1176])
            comp = None if winner == 255 else winner
            need((axis,target,r0,r1) == (row,row+1,0,0) and allowed in (0,1) and
                 present in (0,1) and has_suffix in (0,1) and
                 allowed == bool(legal&(1 << target)) and
                 (comp is None or (0 <= comp < 6 and comp != target and legal&(1 << comp))) and
                 present == bool(allowed and comp is not None) and
                 (present or threshold == 0) and (has_suffix or suffix == (0,)*48) and
                 has_suffix == bool(present and any(c//49 == row and c%49 < 48 for c in active)) and
                 prefixes[0] == 0 and all(finite(w) for w in (threshold,)+products+prefixes+suffix),
                 "complete retained cache structure, without recomputing its mathematics")
            bias = q147[row*49+48]
            strict = int(bool(present) and target > comp)
            output += struct.pack("<8Q",row,target,U64_MAX if comp is None else comp,
                                  allowed,present,threshold,strict,0)
            output += block[off+16:off+792]+struct.pack("<Q",bias)
            rows.append({"row":row,"target":target,"competitor":comp,"target_legal":bool(allowed),
                "threshold":threshold if present else None,"products":products,"prefixes":prefixes,"bias":bias})
            if has_suffix:
                suffixes[(s,row)] = suffix
            counters["stored_threshold_rows"] += present
            counters["stored_suffix_rows"] += has_suffix
            counters["cache_rows"] += 1
            counters["product_words_copied"] += 48
            counters["prefix_words_copied"] += 49
        need(block[4024:4096] == bytes(72),"shared reserved tail")
        for number,coordinate in enumerate(active):
            fr = block[4096+number*256:4096+(number+1)*256]
            axis,kind,flags = struct.unpack_from("<HBB",fr)
            need(axis == coordinate and kind in (1,2,3,4,5) and flags <= 7 and
                 fr[248:] == bytes(8),"full original family record layout")
            for off in (4,12,20):
                interval(fr[off:off+8])
            need(fr[247] in (0,1) and (any(fr[44:247]) or fr[247] == 0),"canonical numerator sign")
            family_records[(s,coordinate)] = (number,fr)
            counters["family_records"] += 1
        states.append({"index":s,"legal_mask":legal,"scores":scores,"rows":tuple(rows),
                       "hidden":hidden,"source_sha256":loc["sha256"]})
        source_index.append({"state":s,"sha256":loc["sha256"],"mask":legal,
                             "saved_cache_rows":3,"saved_family_records":95})
        counters["state_records"] += 1
        counters["hidden_words_bound"] += 48
        counters["fixed_terminal_words_bound"] += 3
        counters["saved_score_words"] += 6
    need((len(states),len(suffixes),len(family_records)) == (319,192,30305) and
         counters["stored_threshold_rows"] == 216 and len(output) == 832016,
         "complete original real319 cache and expected-output axis")
    wire,trusted = make_wire(q147,tuple(inputs),commitments=tuple(commitments),
                              first=0,total=319,generation=0)
    need(len(wire) == 134136 and len(trusted) == 256,"qualified three-buffer extents")
    return {"wire":wire,"trusted":trusted,"expected":bytes(output),"states":tuple(states),
            "suffixes":suffixes,"family_records":family_records,"active":active,
            "geometry":families,"source_index":source_index,"counts":counters}
