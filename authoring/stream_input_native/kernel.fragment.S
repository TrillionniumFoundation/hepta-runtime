/* Fixed mechanical input capabilities. All request/retry/write policy is HIA. */
input_ignore_sigpipe:
    mov edi,13
    lea rsi,[rip+input_sigpipe_ignore]
    xor edx,edx
    mov r10d,8
    mov eax,13
    jmp call_os
input_open_journal:
    cmp rdi,1
    ja invalid
    mov edx,658434 /* RDWR|APPEND|NONBLOCK|NOFOLLOW|CLOEXEC */
    test rdi,rdi
    jz input_open_existing
    or edx,192 /* CREAT|EXCL; never overwrites */
input_open_existing:
    mov edi,3
    lea rsi,[rip+input_journal_name]
    mov r10d,384
    mov eax,257
    jmp call_os
input_journal_json:
    cmp rdi,I_MAX_LINE
    ja invalid
    lea rsi,[rdi+24]
    lea rdi,[r15+I_LINE-24]
    lea rdx,[r15+I_JJSON]
    mov ecx,I_MAX_LINE+32
    lea r8,[rip+json_work]
    mov r9d,JSON_WORK
    call json_image
    jmp effect_result
input_base64:
    cmp rdi,24
    jb invalid
    cmp rdi,PACKET_CAP+24
    ja invalid
    mov rsi,rdi
    lea rdi,[r15+I_CODEC]
    movabs rax,I_CODEC_MAGIC
    cmp qword ptr [rdi],rax
    jne invalid
    cmp qword ptr [rdi+8],INPUT_BASE64_MODE
    jne invalid
    cmp qword ptr [rdi+16],0
    jne invalid
    lea rdx,[r15+I_DATA]
    mov ecx,CHUNK
    lea r8,[rip+input_codec_work]
    mov r9d,1184
    call codec_image
    jmp effect_result
input_journal_stat:
    test rdi,rdi
    jne invalid
    cmp rsi,I_STAT_B
    jne invalid
    lea rdx,[r15+I_STAT_B]
    mov edi,3
    lea rsi,[rip+input_journal_name]
    mov r10d,256
    mov eax,262
    jmp call_os
