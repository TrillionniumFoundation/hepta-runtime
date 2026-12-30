# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expose supported source forms and evidence scopes to a new agent."""
FP = b"hia-asm.v1 hepta.hia.program.fp64_words_research.v1 "
RESEARCH = (
    "fb1ebf6b20c72edef76240dd5058cc603719b0d653cb19fff1688af1e0e720aa",
    "4914291fe312cee368597f8f2c36d72ce0e9046030e55e428453283807b32a04",
)
LEDGER = "ded3dab02a31689924cc2c9dac07c697f7faf59093cdc461469a680cbb73eae9"


def describe():
    return {
        "kind": "aarch64-linux-elf64-rel",
        "input": "Supply UTF-8 HIA assembly or supported Core JSON verbatim in source. Never send a path.",
        "public": "Check exports. An ELF object with only local symbols needs a separate explicit interface.",
        "agent": "Use hia_arm64_verify_calls only for the stated pure u32 subset. For other profiles keep "
                 "the original until a separate argument for correctness and measurements exist.",
        "limits": {"source_bytes":1048576, "json_bytes":262144, "fp_bytes":65536,
                   "object_bytes":4194304, "research_schema":FP.decode().split()[1]},
        "ledger": LEDGER,
        "fp": {"interface":"one (readbuf,mutbuf) -> u32 function, no exports directive",
               "ops":["f64.bits.mul.rne", "f64.bits.add.rne"], "input_type":"u64 bit patterns",
               "required":"binary64, non-fused, separate round-to-nearest ties-to-even, gradual underflow",
               "example": EXAMPLE, "allows_integer_wrap":False},
        "allocation": "A large owned program can reserve a 4 MiB arena plus frames. Supply stack and owner "
                      "budgets before any external execution. Allocation credit is cumulative.",
        "execution":False, "universal_proof":False,
    }


EXAMPLE = """hia-asm.v1 hepta.hia.program.fp64_words_research.v1 double_word
fn twice(v1:readbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(v1:readbuf,v2:mutbuf)
  v3:usize = const() {"value":0}
  v4:u64 = buffer.load.u64.le(v1,v3)
  v5:u64 = f64.bits.add.rne(v4,v4)
  _ = buffer.store.u64.le(v2,v3,v5)
  v6:u32 = const() {"value":0}
  ret(v6)
end
"""


def contract(raw, obj_hash, public):
    import json
    from pathlib import Path
    from hashlib import sha256
    origin = sha256(raw).hexdigest()
    row = json.loads(Path(__file__).with_name("evidence.json").read_bytes()).get(origin)
    if row and row[0] != obj_hash:
        raise ValueError("recorded object mismatch")
    fp = raw.startswith(FP)
    return {
        "profile":"fp64_words_research.v1" if fp else "core_json" if raw.lstrip().startswith(b"{") else "assembly",
        "ledger_sha256":LEDGER if row else None,
        "recorded_bytes":row is not None,
        "reference":row[1] if row else None,
        "public_symbols":len(public),
        "linkage":"has_global" if public else "local_only",
        "calling_convention":"AAPCS64 (readbuf,mutbuf) -> u32" if fp else "verify_each_declared_interface",
        "fp_sequence_match": (origin,obj_hash) == RESEARCH,
        "cumulative_arena_bytes":4194288 if row and row[1] == "owned" else None,
        "stack_analysis_required": True,
        "execution_verified":False, "program_proved":False,
    }
