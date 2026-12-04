"""Build-time constants for the HIA owner and its mechanical syscall carrier."""
from pathlib import Path

HEAD = (
    "PHASE", "RESULT", "UID", "PID", "REQUEST_FD", "HANDOFF_FD", "CONTROL_FD", "CONNECTION",
    "COMMITTED", "OWNED_VALID", "REQUEST_SIZE", "PACKET_SIZE", "REQUEST_JSON_SIZE", "PACKET_JSON_SIZE",
    "IN_COUNT", "ROLE_MASK", "INDEX", "REASON", "RECOVERING", "CONTROL_CONNECTION", "OFFSET", "LIMIT",
    "IDS_START", "IDS_END", "SENDER_START", "SENDER_END", "DESC_START", "DESC_END",
    "IDENTITY_CURSOR", "IDENTITY_END", "CHECK_PID", "CHECK_TICKS", "APPLICATION_COUNT", "RETURN_PHASE",
    "FILE_FD", "FILE_SIZE", "FILE_OFFSET", "FILE_NAME", "WRITE_OFFSET", "WRITE_SIZE",
    "RECEIPT_SIZE", "STATE_SIZE", "ORIGINAL_SENDER_SIZE", "ORIGINAL_DESC_SIZE", "SELF_TICKS", "DEADLINE",
    "HISTORY_ROLE", "HISTORY_TARGET", "HISTORY_REUSED", "TEMP_OWNED", "SEED_OUT", "SEED_ERR",
    "STATE_PERSISTED", "IO_COUNT", "OBS_STAT_A", "OBS_STAT_B", "OBS_STATUS", "SELF_JSON_SIZE",
    "ACCEPTED_MS", "SESSION_SIZE", "SOCKET_ROOT_SIZE", "RECEIPT_PUBLISHED", "TEMP_KIND", "IO_RETURN",
)

CONSTANTS = {name: i * 8 for i, name in enumerate(HEAD)}
CONSTANTS.update(
    WORK=4*1024*1024, MAX_RECORD=256*1024, PACKET_CAP=128*1024, CHUNK=65536,
    MAX_TOTAL=(1 << 61)-1, MAX_OFFSET=(1 << 63)-1, BAD=(1 << 64)-1,
    MISSING=(1 << 64)-2, INTR=(1 << 64)-4, AGAIN=(1 << 64)-11,
    JOB_STAT=512, ENDPOINT_STAT=656, REQUEST_STAT=800, POST_STAT=944, SOCKET_STAT=1088,
    CREDENTIALS=1280, CLOCK=1312, POLL=34816, POLL_TIME=34880, SOCKET_ADDRESS=1408,
    CMSG=1536, MSG=1600, BOOT=1700, PATH_LINK=1800, SESSION=2000, SOCKET_ROOT=2080,
    SELF_JSON=2304, DIGEST=2816, RECEIPT_DIGEST=2848, PROC_PATH=2880,
    APP_FIRST=2944, PROC_CONT=2952, IDENTITY_FOR=2960, ACK_SIZE=2968, LAST_MODE=2976,
    BOOT_COUNT=2984, OWNER_MASK=2992, HISTORY_FINALIZED=3000, OWN_HISTORY_FINALIZED=3008,
    CURRENT_NAME=3016, PACKET_END=3024, CONNECT_DEADLINE=3032, ERROR_RETURN=3040,
    FDINFO_LEN=3048, STDIO_TARGET=3056, OBS_ROOT_LENGTH=3064, PUBLICATION_START=3072,
    NONBLOCK_MASK=3080, CLEANUP_STAGE=3088, CLEANUP_RETURN=3096, STATE_OWNER=3104,
    FILE_META_VALID=3112, FD_TO_CLOSE=3120, PROOF_RETURN=3128, PROOF_INDEX=3136,
    HISTORY_RETURN=3144, IDENTITY_RETURN=3152, PENDING_RETURN=3160, PENDING_PUBLICATION=3168,
    HISTORY_MODE=3176, HISTORY_WRITE=3184, RECEIPT_VERIFIED=3192,
    RECEIPT_STAT=33024, READY_STAT=33168, STATE_STAT=33312, TEMP_STAT=33456,
    HANDOFF_STAT=33600, CONTROL_STAT=33744, HISTORY_STAT=33888,
    IN_BASE=4096, OWN_BASE=6144, ROW=256, ROW_FD=0, ROW_ROLE=8, ROW_DEV=16,
    ROW_INO=24, ROW_ACCESS=32, ROW_SIZE=40, ROW_HASH=48, ROW_STAT=80, ROW_FLAGS=224,
    ROW_START=232, ROW_END=240, ROW_PRESENT=248,
    LITERALS=8192, PROC_STAT_A=16384, PROC_STAT_B=20480, PROC_STATUS=24576,
    PROC_FDINFO=28672, PROC_STDIO_STAT=32768,
    REQUEST_RAW=65536, REQUEST_JSON=327712,
    PACKET_RAW=600000, PACKET_JSON=800000,
    RECEIPT=1100000, RECEIPT_CAP=512*1024, STATE_BODY=1700000,
    ORIGINAL_SENDER=2000000, ORIGINAL_DESC=2004096,
    COPY_BUFFER=2600000,
    START_MAGIC=int.from_bytes(b"HIHHOQ01", "little"), JSON_REQUEST=int.from_bytes(b"HJSMS002", "little"),
    RESULT_MAGIC=int.from_bytes(b"HIHHOR01", "little"),
    SESSION_PREFIX=int.from_bytes(b"stream-", "little"),
    PROC_UID=int.from_bytes(b"Uid:", "little"), PROC_FLAGS=int.from_bytes(b"flags:", "little"),
    JSON_REPLY=int.from_bytes(b"HJSVR002", "little"),
)

KEYS = (
    "schema", "session_id", "application_identities", "socket_root", "sender_identity",
    "sender_io_quiesced", "handoff_id", "descriptors", "history_finalized", "pid", "uid",
    "start_ticks", "boot_id", "role", "identity", "device", "inode", "access", "size", "sha256", "op",
)
LITERALS = {"K_"+key: key.encode() for key in KEYS}
LITERALS.update({
    "V_SCHEMA": b'"native-stream-handoff-v1"', "V_TRUE": b'true', "V_STATUS": b'"status"',
    "V_STDIN": b'"stdin_writer"', "V_STDOUT": b'"stdout_reader"', "V_STDERR": b'"stderr_reader"',
    "V_OUT_HISTORY": b'"stdout_history"', "V_ERR_HISTORY": b'"stderr_history"',
    "T_SELF": b'{"boot_id":"', "T_SELF_PID": b'","pid":', "T_SELF_TICKS": b',"start_ticks":', "T_SELF_UID": b',"uid":',
    "T_RECEIPT": b'{"accepted_unix_ms":', "T_IDS": b',"application_identities":', "T_DESC": b',"descriptors":',
    "T_FINAL": b',"history_finalized":', "T_SEED_BEGIN": b',"history_seed":{', "T_SEED_OUT": b'"stdout":', "T_SEED_ERR": b'"stderr":',
    "T_SEED": b'{"reused":', "T_SHA": b',"sha256":"', "T_SIZE": b'","size":',
    "T_SAME": b'},"receiver_identity":', "T_SENDER": b',"same_pipe_objects":true,"sender_identity":',
    "T_SESSION": b',"session_id":"', "T_END": b'"}\n', "T_TRUE": b'true', "T_FALSE": b'false',
    "T_ACK": b'{"accepted":true,"handoff_id":"', "T_ACK_HASH": b'","receipt_sha256":"',
    "T_ACK_RECOVER": b'","recovered":true}', "T_ACK_END": b'"}',
    "T_ERROR": b'{"error":"native handoff outcome uncertain; retain the same identity and quiesced I/O"}',
    "T_STATE": b'{"application_identities":', "T_OWNER_TRUE": b',"output_complete":false,"owner_accepted":true,"owner_identity":',
    "T_OWNER_FALSE": b',"output_complete":false,"owner_accepted":false,"owner_identity":',
    "T_RECEIVER": b',"receiver_identity":', "T_STATE_END": b'","state":"accepted","stderr_eof":false,"stdin_closed":false,"stdout_eof":false}',
    "T_WAIT_END": b'","state":"waiting_for_owner","stderr_eof":false,"stdin_closed":false,"stdout_eof":false}',
    "T_NULL": b'null', "T_READY": b'{"receiver_identity":', "T_READY_END": b',"scope":"handoff_receiver_only"}\n',
})

def constants():
    result = dict(CONSTANTS)
    cursor = result["LITERALS"]
    for name, raw in LITERALS.items():
        result[name] = cursor + 8
        cursor += 8 + ((len(raw)+7)//8)*8
    assert cursor < result["PROC_STAT_A"]
    return result

def pool_source():
    result = ["def literal_pool(w:mutbuf) -> u64:"]
    for name, raw in LITERALS.items():
        at = constants()[name]
        result.append(f"    put(w,{at-8},{len(raw)})")
        for offset in range(0, len(raw), 8):
            result.append(f"    put(w,{at+offset},{int.from_bytes(raw[offset:offset+8], 'little')})")
    result.append("    return 0")
    return "\n".join(result)

def assembly_layout():
    return "\n".join(f".equ {name},{value}" for name, value in constants().items()) + "\n"
