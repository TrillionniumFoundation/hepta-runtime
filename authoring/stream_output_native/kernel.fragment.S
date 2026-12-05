/* Closed Linux x86-64 mechanical additions. No output/EOF/publication policy. */
output_pipe_read:
    call check_fd
    cmp rdx,CHUNK
    ja invalid
    call span
    mov eax,0
    jmp call_os
output_open_archive:
    cmp rdi,1
    je output_open_stdout
    cmp rdi,2
    jne invalid
    lea rsi,[rip+stderr_name]
    jmp output_open_log
output_open_stdout:
    lea rsi,[rip+stdout_name]
output_open_log:
    mov edi,3
    mov edx,658497 /* WRONLY|CREAT|APPEND|NONBLOCK|NOFOLLOW|CLOEXEC */
    mov r10d,384
    mov eax,257
    jmp call_os
output_final_effect:
    cmp rdi,0
    je output_create_final_temp
    cmp rdi,1
    je output_stat_final_temp
    cmp rdi,2
    je output_publish_final
    cmp rdi,3
    je output_stat_final
    cmp rdi,4
    je output_read_final
    jmp invalid
output_create_final_temp:
    mov edi,3
    lea rsi,[rip+output_final_temp]
    mov edx,655553 /* WRONLY|CREAT|EXCL|NOFOLLOW|CLOEXEC */
    mov r10d,384
    mov eax,257
    jmp call_os
output_read_final:
    mov edi,3
    lea rsi,[rip+output_final_name]
    mov edx,657408 /* RDONLY|NONBLOCK|NOFOLLOW|CLOEXEC */
    xor r10d,r10d
    mov eax,257
    jmp call_os
output_stat_final_temp:
    lea rsi,[rip+output_final_temp]
    jmp output_named_stat
output_stat_final:
    lea rsi,[rip+output_final_name]
output_named_stat:
    mov edi,3
    lea rdx,[r15+O_POST]
    mov r10d,256
    mov eax,262
    jmp call_os
output_publish_final:
    mov edi,3
    lea rsi,[rip+output_final_temp]
    mov edx,3
    lea r10,[rip+output_final_name]
    mov r8d,1 /* RENAME_NOREPLACE */
    mov eax,316
    syscall
    jmp effect_result
