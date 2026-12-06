/* Private qualification transport after the complete administrator startup.
 * The fixed HIA owner remains installed once until actual EOF release.
 * No caller can supply installation bytes, state identity or replacement owner. */
.intel_syntax noprefix
.section .text
observation_config_absent:
    mov qword ptr [r15+24],0
    mov rax,[r15+CG_OWNER]
    add rax,[r15+CG_OWNER+8]
    mov qword ptr [rax-136],4
    jmp owner_resume
observation_config_ready:
    /* Readiness only follows successful actual startup/absent initialization. */
    mov rax,0x3130305249434f50 /* POCIR001 */
    mov [r15+1160],rax
    mov edi,1
    lea rsi,[r15+1160]
    mov edx,8
    call write_exact
observation_config_next:
    xor edi,edi
    lea rsi,[r15+INPUT]
    mov edx,24
    call observation_config_read
    test eax,eax
    jz frame_eof
    js fatal
    mov rax,0x3130514746435248 /* HRCFGQ01 */
    cmp [r15+INPUT],rax
    jne fatal
    cmp qword ptr [r15+INPUT+16],0
    jne fatal
    mov rax,[r15+INPUT+8]
    cmp rax,6
    je observation_config_query
    cmp rax,16
    jne fatal
observation_config_query:
    mov qword ptr [r15+24],24
    mov rax,[r15+CG_OWNER]
    add rax,[r15+CG_OWNER+8]
    mov qword ptr [rax-136],1
    jmp owner_resume
observation_config_completed:
    cmp rax,32
    jb fatal
    mov [r15+1160],rax
    mov rsi,[r15+CG_ROOTOUT]
    mov rdx,0x31304d4746435248 /* HRCFGM01 */
    cmp [rsi],rdx
    jne fatal
    sub rax,32
    cmp [rsi+24],rax
    jne fatal
    mov edi,1
    lea rsi,[r15+1160]
    mov edx,8
    call write_exact
    mov edi,1
    mov rsi,[r15+CG_ROOTOUT]
    mov rdx,[r15+1160]
    call write_exact
    jmp observation_config_next
observation_config_read:
    mov r8,rdx
observation_config_read_more:
    xor eax,eax
    syscall
    cmp rax,-4
    je observation_config_read_more
    test rax,rax
    js observation_config_read_bad
    jz observation_config_read_end
    add rsi,rax
    sub rdx,rax
    jnz observation_config_read_more
    mov eax,1
    ret
observation_config_read_end:
    cmp rdx,r8
    jne observation_config_read_bad
    xor eax,eax
    ret
observation_config_read_bad:
    mov eax,-1
    ret
