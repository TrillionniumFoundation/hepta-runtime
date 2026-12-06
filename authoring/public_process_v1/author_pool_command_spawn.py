#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the fixed Linux std Command::spawn portion of Core::spawn."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
PREFIX='public_process_pool_command_spawn_v1'
PINS={
 'authoring/public_publication_v1/source_support.py':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
 'native/host_processes_config_native_jobs.hepta':'e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f',
 'native/host_processes_config_native_jobs_composition.json':'28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1',
 'src/mcp/runtime/ssh_observation_pool.rs':'6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a',
}
STD={
 'std/src/rt.rs':(7538,'f435576c645fb30eaca560e819c2a113b556452d79c0303f49ffd4487018c01f'),
 'std/src/sys/stdio/unix.rs':(2524,'c5b0a649c25c0db0bf85dcbe953f849fa14e5c64806e5991b5a4ccec8825b019'),
 'std/src/io/mod.rs':(115607,'6dc2214a87c8f1b1b90c99f1a447ce76e7dfcf0c762fc46b9432343525491fdf'),
 'std/src/sys/process/unix/unix.rs':(50224,'cabba94153bcdae7674f5743886d518db848710aee0ee20abfecf8bb159d3c4b'),
 'std/src/sys/process/unix/common.rs':(20660,'526cff19f04feca084bbda4f351253579e080f46574087ecf966b55edbb00645'),
 'std/src/sys/fs/unix.rs':(88655,'77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d'),
 'std/src/sys/fd/unix.rs':(21172,'2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a'),
}
LITERALS={
 'fatal':b'fatal runtime error: assertion failed: output.write(&bytes).is_ok(), aborting\n',
 'program':b'/usr/bin/ssh\0',
 'shell':b'/bin/sh\0',
 'lang':b'LANG=C\0',
 'path':b'PATH=/usr/bin:/bin\0',
 'shell_env':b'SHELL=/bin/sh\0',
 'agent':b'SSH_AUTH_SOCK=',
}
def literals():
    functions=[]
    for name,raw in LITERALS.items():
        lines=[f'def literal_{name}(o:mutbuf,at:u64) -> u64:']
        at=0
        while at+8<=len(raw):
            lines.append(f'    put(o,at+{at},{int.from_bytes(raw[at:at+8],"little")})')
            at+=8
        lines.extend(f'    store(o,at+{i},{raw[i]})' for i in range(at,len(raw)))
        lines.append(f'    return {len(raw)}')
        functions.append('\n'.join(lines))
    return '\n\n'.join(functions)
def derive(runtime,hepta,rust_library):
    original={name:(runtime/name).read_bytes() for name in PINS}
    for name,raw in original.items():
        assert hashlib.sha256(raw).hexdigest()==PINS[name],name
    std={name:(rust_library/name).read_bytes() for name in STD}
    for name,raw in std.items():
        assert (len(raw),hashlib.sha256(raw).hexdigest())==STD[name],name
    source=original['src/mcp/runtime/ssh_observation_pool.rs']
    for text in (b'Command::new("/usr/bin/ssh")',b'.args(&args[1..])',b'.env_clear()',b'libc::PR_SET_PDEATHSIG',b'libc::getppid() != controller'):
        assert text in source,text
    unix=std['std/src/sys/process/unix/unix.rs']
    for text in (b'libc::SOCK_SEQPACKET',b'libc::fork()',b'!self.get_closures().is_empty()',b'CLOEXEC_MSG_FOOTER',b'libc::execvp('):
        assert text in unix,text
    name='authoring/public_publication_v1/source_support.py'
    support=ModuleType('pool_command_spawn_author_support')
    support.__file__=str(runtime/name)
    exec(compile(original[name],support.__file__,'exec',dont_inherit=True),support.__dict__)
    baseline=original['native/host_processes_config_native_jobs.hepta']
    composition=json.loads(original['native/host_processes_config_native_jobs_composition.json'])
    assert composition['source']==support.identity(baseline)
    roots={'put':composition['names']['put'],'load':composition['names']['read64']}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,RESOURCE=0xfffffffc,
        MAXIMUM=(1<<64)-1,LIMIT=(1<<63)-1,INPUT_LIMIT=((1<<63)-1-8192)//5,ACTION=256,SHADOW=384,LEDGER=512,REPLY=640,SAVED=2048,
        NEG_EINTR=(1<<64)-4,NEG_ENOEXEC=(1<<64)-8,NOEX=int.from_bytes(b'NOEX','little'))
    for name,word in dict(REQUEST='HPCSQ001',RESPONSE='HPCSR001',STATE='HPCSS001',EFFECT='HPCSX001',ACK='HPCSA001',GROW_MAGIC='HGRWS002').items():
        constants[name]=support.WORD(word)
    phases=('P_STDIO','P_SOCKET','P_FORK','P_PARENT_CLOSE','P_CHILD_CLOSE','P_DUP','P_SIGPIPE',
        'P_PRCTL','P_PPID','P_EXEC','P_WRITE','P_RECV','P_WAIT','P_CLEAN','P_EXIT','P_ABORT','P_TERMINAL','P_FATAL')
    constants.update({name:i for i,name in enumerate(phases,1)})
    path=HERE/'pool_command_spawn.pseudo'
    pseudo=path.read_bytes()
    result,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+'\n\n'+literals(),constants,
        'runtime_public_process_pool_command_spawn_v1')
    assert all((runtime/name).read_bytes()==raw for name,raw in original.items())
    assert all((rust_library/name).read_bytes()==raw for name,raw in std.items())
    assert path.read_bytes()==pseudo
    proof.update(schema='hepta.runtime.pool-command-spawn-author.v1',aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
        original_runtime=PINS,original_std={name:dict(bytes=n,sha256=sha) for name,(n,sha) in STD.items()},
        request_header_bytes=64,response_header_bytes=128,
        fixed_program='/usr/bin/ssh',fixed_environment_keys=['LANG','PATH','SHELL','SSH_AUTH_SOCK'],
        actual_controller_pid_captured_before_admission=True,original_preexec_forces_fork=True,
        child_pdeathsig_and_parent_check=True,original_std_create_pidfd=False,
        original_stdio_order=['stdin','stdout','stderr'],exec_failure_reaped_before_errno=True,
        full_u64_child_returns=True,fd_zero_valid=True,
        panic_result_domain_distinct=True,glibc_execvp_shell_fallback_explicit=True,
        original_child_rtassert_diagnostic_write_all=True,
        fatal_diagnostic_interrupt_retry_short_progress_and_error_stop=True,
        native_behavior_qualified=False,Tokio_build_child_qualified=False,Core_spawn_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False)
    return result,support.ENCODE(proof),pseudo
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','rust-library','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    data=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.rust_library.resolve(strict=True))
    a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),data,strict=True):
        (a.output/(PREFIX+suffix)).write_bytes(raw)
    print(json.dumps(dict(status='PASS',source=dict(bytes=len(data[0]),sha256=hashlib.sha256(data[0]).hexdigest()))))
if __name__=='__main__':main()
