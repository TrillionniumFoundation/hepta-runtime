"""Explicit hosted native observer for one f68 WCR1 development invocation.

The only subject computation is the supplied x86-64 image's six-argument call.
No HIA parser, emitter, interpreter, reference kernel, or numeric oracle is used.
All caller-owned allocation bytes, including guards, are captured before/after.
This observer is not self-hosted, is not a sandbox, and makes no cold claim.
"""
from pathlib import Path
import ctypes, fcntl, hashlib, json, mmap, os, resource, stat, sys, time

MAX_BYTES = 1 << 20
GUARD_BYTES = 64
IDENTITY = ("st_dev","st_ino","st_uid","st_gid","st_mode","st_nlink",
            "st_size","st_mtime_ns","st_ctime_ns")

def need(value, message):
    if not value:
        raise RuntimeError(message)

def identity(value):
    return {key:int(getattr(value,key)) for key in IDENTITY}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    result = {}
    for key,value in pairs:
        need(key not in result,"DUPLICATE_REQUEST_KEY")
        result[key] = value
    return result

def read_file(path, maximum, single=True):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and (not single or before.st_nlink == 1)
         and 0 <= before.st_size <= maximum,"REGULAR_BOUNDED_INPUT")
    fd = os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    parts = []
    count = 0
    try:
        need(identity(os.fstat(fd)) == identity(before),"INPUT_OPEN_IDENTITY")
        while True:
            chunk = os.read(fd,65536)
            if not chunk:
                break
            count += len(chunk)
            need(count <= maximum,"INPUT_READ_CAP")
            parts.append(chunk)
        need(count == before.st_size and identity(os.fstat(fd)) == identity(before)
             == identity(path.lstat()),"INPUT_CHANGED_DURING_READ")
    finally:
        os.close(fd)
    raw = b"".join(parts)
    return raw,{"path":str(path),"bytes":len(raw),"sha256":digest(raw),"identity":identity(before)}

def save(path, raw):
    path = Path(path)
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd,view)
            need(count > 0,"CAPTURE_SHORT_WRITE")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    reread,pin = read_file(path,max(1,len(raw)))
    need(reread == raw,"CAPTURE_FULL_READBACK")
    return pin

def allocation(payload, prefix_byte, suffix_byte):
    # A zero-length ABI slice still has one private sentinel storage byte.
    storage = max(1,len(payload))
    middle = payload if payload else b"\x6d"
    raw = bytes([prefix_byte])*GUARD_BYTES + middle + bytes([suffix_byte])*GUARD_BYTES
    array = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    address = ctypes.addressof(array)
    return {"array":array,"base":address,"pointer":address+GUARD_BYTES,
            "bytes":len(payload),"storage":storage,"allocation_bytes":len(raw),
            "initial":raw,"prefix_byte":prefix_byte,"suffix_byte":suffix_byte}

def memory_raw(region):
    return bytes(region["array"])

def mapped_files():
    paths = set()
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and fields[5].startswith("/"):
            path = fields[5]
            # Sealed generated image memfds have their own exact image binding.
            if path.startswith("/memfd:hia-wcr1-seed"):
                continue
            need(not path.endswith(" (deleted)"),"DELETED_SYSTEM_MAPPING")
            paths.add(str(Path(path).resolve(strict=True)))
    result = {}
    for path in sorted(paths):
        _,pin = read_file(path,128*MAX_BYTES,single=False)
        result[path] = pin
    return result

def main():
    need(len(sys.argv) == 2 and sys.flags.isolated and sys.flags.no_site
         and sys.dont_write_bytecode,"ISOLATED_FIXED_ENTRY")
    request_path = Path(sys.argv[1])
    request_raw,request_pin = read_file(request_path,8*MAX_BYTES)
    request = json.loads(request_raw,object_pairs_hook=unique,
        parse_constant=lambda value:(_ for _ in ()).throw(ValueError(value)))
    required = {"format","image","image_sha256","source","source_sha256",
                "capacity","workspace_size","workspace_fill","output"}
    need(set(request) in (required,required|{"output_initial_hex"}),"EXACT_REQUEST_KEYS")
    need(request["format"] in ("seed-shared","flat-x86-64"),"EXPLICIT_OBSERVER_PROFILE")
    need(request["output"] == str(request_path.with_suffix("").with_suffix(".output.bin")),
         "FIXED_CAPTURE_PREFIX")
    # The caller's request names are <label>.request.json and <label>.output.bin.
    label = request_path.name.removesuffix(".request.json")
    need(label and request_path.name == label+".request.json"
         and "/" not in label,"FIXED_REQUEST_BASENAME")
    destination = request_path.parent
    output_path = destination/(label+".output.bin")
    need(str(output_path) == request["output"],"OUTPUT_DESTINATION")

    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc = ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int]+[ctypes.c_ulong]*4
    libc.prctl.restype = ctypes.c_int
    need(libc.prctl(4,0,0,0,0) == 0 and libc.prctl(3,0,0,0,0) == 0,
         "DISABLE_CORE_DUMPS")
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_STACK,(8<<20,8<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20))
    resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))

    image,image_pin = read_file(request["image"],4*MAX_BYTES)
    source,source_pin = read_file(request["source"],MAX_BYTES)
    self_raw,self_pin = read_file(Path(__file__),MAX_BYTES)
    need(0 < len(image) <= 4*MAX_BYTES and digest(image) == request["image_sha256"]
         and digest(source) == request["source_sha256"],"COMPLETE_IMAGE_SOURCE_PIN")
    capacity,workspace_size = request["capacity"],request["workspace_size"]
    need(type(capacity) is int and 0 <= capacity <= MAX_BYTES
         and type(workspace_size) is int and 0 <= workspace_size <= MAX_BYTES
         and type(request["workspace_fill"]) is int
         and 0 <= request["workspace_fill"] <= 255,"BUFFER_LIMITS")
    output_initial = bytes.fromhex(request["output_initial_hex"]) if "output_initial_hex" in request else bytes([0xa5])*capacity
    need(len(output_initial) == capacity,"OUTPUT_PREIMAGE_LENGTH")
    workspace_initial = bytes([request["workspace_fill"]])*workspace_size
    regions = {"source":allocation(source,0x13,0x31),
               "output":allocation(output_initial,0x27,0x72),
               "workspace":allocation(workspace_initial,0x49,0x94)}
    ranges = sorted((row["base"],row["base"]+row["allocation_bytes"]) for row in regions.values())
    need(all(ranges[i][1] <= ranges[i+1][0] for i in range(len(ranges)-1)),
         "COMPLETE_PRIVATE_ALLOCATIONS_DISJOINT")
    captures = {}
    for name,row in regions.items():
        pin = save(destination/(label+"."+name+".allocation.before.bin"),row["initial"])
        captures[name] = {"before":pin,"payload_offset":GUARD_BYTES,"payload_bytes":row["bytes"],
            "storage_bytes":row["storage"],"allocation_bytes":row["allocation_bytes"],
            "base_address":row["base"],"payload_address":row["pointer"],
            "prefix_byte":row["prefix_byte"],"suffix_byte":row["suffix_byte"]}

    signature = [ctypes.c_void_p,ctypes.c_uint64]*3
    seal_observation = None
    flat_mapping = None
    if request["format"] == "seed-shared":
        fd = os.memfd_create("hia-wcr1-seed",os.MFD_ALLOW_SEALING)
        try:
            view = memoryview(image)
            while view:
                count = os.write(fd,view)
                need(count > 0,"SEED_SHORT_WRITE")
                view = view[count:]
            need(os.pread(fd,len(image)+1,0) == image,"SEED_COMPLETE_MEMFD_COPY")
            all_seals = 0x0f
            fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),all_seals)
            seals = fcntl.fcntl(fd,getattr(fcntl,"F_GET_SEALS",1034))
            need(seals & all_seals == all_seals,"SEED_SEALS")
            library = ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW)
            entry = library.f0
            entry.argtypes,entry.restype = signature,ctypes.c_uint64
            seal_observation = {"all_requested_seals":all_seals,"observed_seals":seals,
                                "complete_memfd_bytes_equal":True}
        finally:
            os.close(fd)
    else:
        flat_mapping = mmap.mmap(-1,len(image),flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                                 prot=mmap.PROT_READ|mmap.PROT_WRITE)
        flat_mapping.write(image)
        need(flat_mapping[:] == image,"FLAT_COMPLETE_COPY")
        address = ctypes.addressof(ctypes.c_char.from_buffer(flat_mapping))
        libc.mprotect.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        libc.mprotect.restype = ctypes.c_int
        need(libc.mprotect(address,len(image),mmap.PROT_READ|mmap.PROT_EXEC) == 0,
             "FLAT_RW_TO_RX")
        entry = ctypes.CFUNCTYPE(ctypes.c_uint64,*signature)(address)
    system_before = mapped_files()
    forbidden = sorted(name for name in sys.modules if name == "hepta"
        or name.startswith("hepta.") or name.startswith("generate_hia_"))
    need(forbidden == [],"NO_COMPILER_OR_INTERPRETER_MODULES")
    started = time.monotonic_ns()
    returned = entry(regions["source"]["pointer"],len(source),
                     regions["output"]["pointer"],capacity,
                     regions["workspace"]["pointer"],workspace_size)
    elapsed = time.monotonic_ns()-started
    for name,row in regions.items():
        after = memory_raw(row)
        record = captures[name]
        record["after"] = save(destination/(label+"."+name+".allocation.after.bin"),after)
        record["entire_allocation_unchanged"] = after == row["initial"]
        record["guards_unchanged"] = (after[:GUARD_BYTES] == row["initial"][:GUARD_BYTES]
            and after[GUARD_BYTES+row["storage"]:] == row["initial"][GUARD_BYTES+row["storage"]:]
            and (row["bytes"] != 0 or after[GUARD_BYTES] == row["initial"][GUARD_BYTES]))
    output_raw = memory_raw(regions["output"])[GUARD_BYTES:GUARD_BYTES+capacity]
    workspace_raw = memory_raw(regions["workspace"])[GUARD_BYTES:GUARD_BYTES+workspace_size]
    output_pin = save(output_path,output_raw)
    system_after = mapped_files()
    need(system_after == system_before,"MAPPED_SYSTEM_FILES_UNCHANGED")
    for path,raw,pin,cap in ((request_path,request_raw,request_pin,8*MAX_BYTES),
                           (Path(request["image"]),image,image_pin,4*MAX_BYTES),
                           (Path(request["source"]),source,source_pin,MAX_BYTES),
                           (Path(__file__),self_raw,self_pin,MAX_BYTES)):
        after,after_pin = read_file(path,cap)
        need(after == raw and after_pin == pin,"CALL_INPUT_FILE_CHANGED")
    if flat_mapping is not None:
        need(flat_mapping[:] == image,"EXECUTED_FLAT_IMAGE_UNCHANGED")
    result = {"status":"returned","result_u64":returned,"abi_status":returned>>32,
        "core_u32":returned&0xffffffff,
        "return_encoding":"packed-ABI-status-and-u32" if request["format"] == "seed-shared" else "zero-extended-u32",
        "source_sha256":digest(source),"image_sha256":digest(image),
        "output_sha256":digest(output_raw),
        "source_unchanged":memory_raw(regions["source"])[GUARD_BYTES:GUARD_BYTES+len(source)] == source,
        "output_unchanged":output_raw == output_initial,
        "workspace_header":{str(i):int.from_bytes(workspace_raw[i:i+8],"little")
             for i in (0,8,16,24,40,48,56,64,72,80,88,96,104,112,224,248,1024)
             if workspace_size >= i+8},
        "native_elapsed_ns":elapsed,"forbidden_compiler_modules_loaded":forbidden,
        "hosted_observer":True,"observer_self_hosted":False,"observer_version":"wcr1-guarded-v390",
        "observer_source":self_pin,"request":request_pin,"image_file":image_pin,
        "source_file":source_pin,"output_file":output_pin,"allocations":captures,
        "all_owned_allocations_disjoint":True,"complete_before_after_bytes_retained":True,
        "mapped_system_files_before":system_before,"mapped_system_files_after":system_after,
        "sealed_seed":seal_observation,
        "loader_operations":"copy; sealed shared loader or RW-to-RX mmap; fixed ABI call",
        "limits":{"cpu_seconds":10,"address_bytes":256<<20,"core_dumpable":False,
                  "stack_bytes":8<<20,"output_capacity":capacity,"workspace_bytes":workspace_size}}
    print(json.dumps(result,sort_keys=True),flush=True)

if __name__ == "__main__":
    main()
