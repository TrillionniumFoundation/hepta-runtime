"""Create an isolated, explicitly named research profile. No compiler invocation.

The original 52-file source closure is hash checked and never modified. Legacy
v1-v9 grammars keep rejecting the three new FP word operations. The reference
VM, LLVM backend and static resource certificates are NOT extended here.
"""
from pathlib import Path
import ast, difflib, hashlib, json

ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent/'hia_f64_argmax_20261218/compiler_reference_52'
CLOSURE=ROOT.parent/'hia_f64_argmax_20261218/qualified-public-recovered-v2/source/COMPILER_SOURCE_CLOSURE.json'
OUT=ROOT/'compiler_experimental'
SCHEMA='hepta.hia.program.fp64_words_research.v1'

def digest(b): return hashlib.sha256(b).hexdigest()
def replace_once(s,a,b):
    if s.count(a)!=1: raise ValueError(('source anchor count',a,s.count(a)))
    return s.replace(a,b)

def build():
    if OUT.exists(): raise ValueError('isolated source already exists; inspect instead of overwrite')
    pins=json.loads(CLOSURE.read_bytes()); old={}
    for pin in pins['files']:
        data=(BASE/pin['path']).read_bytes()
        if (len(data),digest(data))!=(pin['bytes'],pin['sha256']): raise ValueError(('base identity',pin['path']))
        old[pin['path']]=data
    new=dict(old)
    p='hepta/hia_schema.py';s=old[p].decode()
    s=replace_once(s,'PROFILE = "closed-ssa-integer-byte-resources-64-v1"',
        'SCHEMA_FP64_WORDS_RESEARCH = "'+SCHEMA+'"\nPROFILE_FP64_WORDS_RESEARCH = "closed-ssa-fp64-word-rne-sse2-research-v1"\nPROFILE = "closed-ssa-integer-byte-resources-64-v1"')
    s=replace_once(s,'SCHEMA_V7: PROFILE_V7, SCHEMA_V8: PROFILE_V8, SCHEMA_V9: PROFILE_V9,',
        'SCHEMA_V7: PROFILE_V7, SCHEMA_V8: PROFILE_V8, SCHEMA_V9: PROFILE_V9,\n    SCHEMA_FP64_WORDS_RESEARCH: PROFILE_FP64_WORDS_RESEARCH,')
    s=replace_once(s,'"parameter_loan_returns", "fixed_width_byte_memory")',
        '"parameter_loan_returns", "fixed_width_byte_memory", "fp64_word_rne_research")')
    new[p]=s.encode()

    p='hepta/hia_opcodes.py';s=old[p].decode()
    anchor='    assert len({row.name for row in rows}) == len(rows)'
    addition='''    # This research schema is explicit. Old v1-v9 profiles cannot admit these
    # operations. Values are IEEE words, NOT newly introduced scalar ABI types.
    for action in ("add", "mul"):
        rows.append(OpcodeSpec("f64.bits." + action + ".rne", ("u64", "u64"), ("u64",),
            since=10, semantic_rule="binary64_" + action + "_rne_gradual_canonical_nan_preserve_fenv"))
    rows.append(OpcodeSpec("f32.bits.widen.rne", ("u32",), ("u64",), since=10,
        semantic_rule="binary32_to_binary64_exact_finite_canonical_nan_preserve_fenv"))
'''
    s=replace_once(s,anchor,addition+anchor)
    new[p]=s.encode()

    p='hepta/hia_agent_assembly.py';s=old[p].decode()
    s=replace_once(s,'SCHEMA_V8, SCHEMA_V9, supports_feature','SCHEMA_V8, SCHEMA_V9, SCHEMA_FP64_WORDS_RESEARCH, supports_feature')
    s=replace_once(s,'CORE_SCHEMAS = frozenset({SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9})',
        'CORE_SCHEMAS = frozenset({SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9, SCHEMA_FP64_WORDS_RESEARCH})')
    s=s.replace('explicit primitive v6/v7/v8/v9 schema','explicit primitive v6/v7/v8/v9 or fp64_words_research schema')
    s=s.replace('explicit primitive v6/v7/v8/v9 Core','explicit primitive v6/v7/v8/v9 or fp64_words_research Core')
    new[p]=s.encode()

    p='hepta/hia_machine_x64.py';s=old[p].decode()
    addition='''    def fp_word_rne(self, operation, saved_base, saved_disp):
        """Real SSE2 on raw words in RAX/RCX; result word in RAX.

        Only XMM0/XMM1 (SysV caller-clobbered) are used. A 16-byte disjoint
        scratch region saves MXCSR and installs 0x1f80: RNE, gradual underflow,
        all exceptions masked. The original complete MXCSR word is restored
        before returning, including status flags, DAZ, FTZ and rounding mode.
        NaN canonicalization is subsequently performed by the Core lowerer.
        """
        if operation not in {"add", "mul", "widen"}:
            raise MachineEncodingError("unreviewed FP word operation")
        # STMXCSR m32 is /3; LDMXCSR m32 is /2. Register names below select
        # ModRM extension fields, not runtime integer register values.
        self._mem(b"\\x0f\\xae", "rbx", saved_base, saved_disp, wide=False)
        self.mov_imm("r11", 0x1f80)
        self.store(saved_base, saved_disp + 8, "r11")
        self._mem(b"\\x0f\\xae", "rdx", saved_base, saved_disp + 8, wide=False)
        # MOVQ xmm0,rax; MOVQ xmm1,rcx. Legacy prefix precedes REX.W.
        self.emit(b"\\x66"); self._rr(b"\\x0f\\x6e", "rax", "rax")
        if operation == "widen":
            self.emit(b"\\xf3\\x0f\\x5a\\xc0")  # CVTSS2SD xmm0,xmm0
        else:
            self.emit(b"\\x66"); self._rr(b"\\x0f\\x6e", "rcx", "rcx")
            self.emit(b"\\xf2\\x0f" + (b"\\x58" if operation == "add" else b"\\x59") + b"\\xc1")
        self._mem(b"\\x0f\\xae", "rdx", saved_base, saved_disp, wide=False)
        self.emit(b"\\x66"); self._rr(b"\\x0f\\x7e", "rax", "rax")  # MOVQ rax,xmm0

'''
    s=replace_once(s,'    def mov_rr(self, dst, src):',addition+'    def mov_rr(self, dst, src):')
    new[p]=s.encode()

    p='hepta/hia_program_native.py';s=old[p].decode()
    s=replace_once(s,'CORE_SCHEMAS = frozenset(f"hepta.hia.program.v{v}" for v in range(1, 10))',
        'CORE_SCHEMAS = frozenset(f"hepta.hia.program.v{v}" for v in range(1, 10)) | {"'+SCHEMA+'"}')
    s=replace_once(s,'}) | WORD_MEMORY\n_ARG_REGS',
        '}) | WORD_MEMORY | {"f64.bits.add.rne", "f64.bits.mul.rne", "f32.bits.widen.rne"}\n_ARG_REGS')
    anchor='        elif op.startswith("int.") and op.split(".")[1] in {"add", "sub", "mul"}:'
    addition='''        elif op in {"f64.bits.add.rne", "f64.bits.mul.rne", "f32.bits.widen.rne"}:
            self.load(args[0])
            if len(args) == 2:
                self.load(args[1], "rcx")
            action = "widen" if op == "f32.bits.widen.rne" else op.split(".")[2]
            c.fp_word_rne(action, "rbp", self.temporary)
            # All IEEE NaN payload/sign choices map to one explicitly specified
            # quiet NaN; signed zeros and infinities retain IEEE result words.
            done = self.label("fp_nan_done")
            c.mov_rr("rcx", "rax"); c.mov_imm("r11", 0x7ff0000000000000)
            c.and_("rcx", "r11"); c.cmp("rcx", "r11"); c.jcc("ne", done)
            c.mov_rr("rcx", "rax"); c.mov_imm("r11", 0x000fffffffffffff)
            c.and_("rcx", "r11"); c.test("rcx", "rcx"); c.jcc("e", done)
            c.mov_imm("rax", 0x7ff8000000000000)
            c.label(done); self.store(out[0])
'''
    s=replace_once(s,anchor,addition+anchor)
    new[p]=s.encode()

    changes=[];patch=[]
    for p,data in new.items():
        if p.endswith('.py'): ast.parse(data,filename=p)
        dest=OUT/p;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
        if data!=old[p]:
            changes.append({'path':p,'before_sha256':digest(old[p]),'after_sha256':digest(data),'before_bytes':len(old[p]),'after_bytes':len(data)})
            patch.extend(difflib.unified_diff(old[p].decode().splitlines(True),data.decode().splitlines(True),fromfile='base/'+p,tofile='experimental/'+p))
    (ROOT/'EXPERIMENTAL_BACKEND.patch').write_text(''.join(patch))
    manifest={'schema':'hepta.FP64_word_backend_isolated_source.v1','base_commit':pins['git_commit'],
      'core_schema':SCHEMA,'latest_core_default_unchanged':'hepta.hia.program.v9',
      'files':[{'path':p,'bytes':len(data),'sha256':digest(data)} for p,data in sorted(new.items())],
      'changes':changes,'native_compiler_calls':0,'native_calls':0,'Actor_calls':0,
      'not_extended':['reference VM','LLVM backend','static resource certificates','production tool registry']}
    (ROOT/'EXPERIMENTAL_COMPILER_MANIFEST.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'prepared_files':len(new),'changed_files':changes,'compile_calls':0,'native_calls':0}))

if __name__=='__main__': build()
