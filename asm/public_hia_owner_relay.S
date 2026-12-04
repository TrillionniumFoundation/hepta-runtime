/* Mechanical Linux ABI for the source-bound HIA owner relay.
 * The HIA relay policy owns every request, child, descriptor and protocol state.
 * This adapter retains the original bounded argv/env and offset translations.
 */
.intel_syntax noprefix
.text
.global _start
.equ STATE_BYTES,167772160
.equ PLAN_BYTES,128
.equ SERVICE_IMAGE,150994944
_start:
    cmp QWORD PTR [rsp],5
    jne invalid
    mov rbx,rsp
    sub rsp,160
    mov [rsp+80],rbx
    mov eax,9
    xor edi,edi
    mov esi,STATE_BYTES+4096
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    syscall
    cmp rax,-4095
    jae invalid
    mov r15,rax
    lea r14,[rax+STATE_BYTES]
    lea r12,[r14+512]
    xor r13d,r13d
    mov rbx,[rsp+80]
    xor r9d,r9d
    mov r8d,65536
argument_entry:
    mov rsi,[rbx+r9*8+16]
    mov rax,r9
    shl rax,4
    mov [r15+rax+2048],r8
    xor ecx,ecx
argument_byte:
    cmp rcx,4096
    ja invalid
    cmp r8,98304
    jae invalid
    mov al,[rsi]
    mov [r15+r8],al
    inc rsi
    inc r8
    inc rcx
    test al,al
    jnz argument_byte
    dec rcx
    mov rax,r9
    shl rax,4
    mov [r15+rax+2056],rcx
    inc r9
    cmp r9,4
    jb argument_entry
    mov QWORD PTR [r15+112],4
    add rbx,56
    xor r8d,r8d
    xor r9d,r9d
environment_entry:
    mov rsi,[rbx]
    test rsi,rsi
    jz environment_done
    cmp r9,128
    jae invalid
    lea rax,[r8+262144]
    mov [r15+r9*8+53248],rax
    xor ecx,ecx
environment_byte:
    cmp r8,524288
    jae invalid
    cmp rcx,8192
    jae invalid
    mov al,[rsi]
    mov [r15+r8+262144],al
    inc rsi
    inc r8
    inc rcx
    test al,al
    jnz environment_byte
    inc r9
    add rbx,8
    jmp environment_entry
environment_done:
    mov QWORD PTR [r15+r9*8+53248],-1
    mov [r15+96],r8
    mov [r15+104],r9
    .byte 0xb9
.global public_hia_owner_service_size_hole
public_hia_owner_service_size_hole: .long 0
    cmp ecx,64
    jb invalid
    cmp ecx,16777216
    ja invalid
    mov [r15+120],rcx
    .byte 0x48,0x8d,0x35
.global public_hia_owner_service_hole
public_hia_owner_service_hole: .long 0
    lea rdi,[r15+SERVICE_IMAGE]
    rep movsb
advance:
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov ecx,PLAN_BYTES
    mov r8,r15
    mov r9d,STATE_BYTES
    .byte 0xe8
.global public_hia_owner_relay_hole
public_hia_owner_relay_hole: .long 0
returned:
    mov eax,eax
    cmp eax,6
    je advance
    cmp eax,1
    je syscall_action
    cmp eax,2
    je relocate_action
    cmp eax,4
    je json_action
    jmp invalid
syscall_action:
    xor ebx,ebx
    mov rbp,[r14+56]
argument:
    mov rax,[r14+8+rbx*8]
    mov rcx,rbp
    and ecx,3
    shr rbp,2
    test ecx,ecx
    jz argument_ready
    cmp ecx,1
    jne plan_pointer
    cmp rax,r13
    jae invalid
    add rax,r12
    jmp argument_ready
plan_pointer:
    cmp ecx,2
    jne state_pointer
    cmp rax,PLAN_BYTES
    jae invalid
    add rax,r14
    jmp argument_ready
state_pointer:
    cmp rax,STATE_BYTES
    jae invalid
    add rax,r15
argument_ready:
    mov [rsp+rbx*8],rax
    inc ebx
    cmp ebx,6
    jb argument
    test rbp,rbp
    jne invalid
    mov rax,[r14]
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov r10,[rsp+24]
    mov r8,[rsp+32]
    mov r9,[rsp+40]
    syscall
    mov [r15+8],rax
    jmp advance
relocate_action:
    mov rbx,[r14]
    mov rbp,[r14+8]
    mov rdx,[r14+16]
    test rbp,rbp
    jz invalid
    cmp rbp,4099
    ja invalid
    cmp rbx,STATE_BYTES
    jae invalid
    cmp rdx,STATE_BYTES
    jae invalid
    lea rax,[rbx+rbp*8]
    cmp rax,STATE_BYTES
    ja invalid
    lea rax,[rdx+rbp*8]
    cmp rax,STATE_BYTES
    ja invalid
relocate_word:
    mov rax,[r15+rbx]
    cmp rax,-1
    je null_word
    cmp rax,STATE_BYTES
    jae invalid
    add rax,r15
    jmp store_word
null_word:
    xor eax,eax
store_word:
    mov [r15+rdx],rax
    add rbx,8
    add rdx,8
    dec rbp
    jnz relocate_word
    mov QWORD PTR [r15+8],0
    jmp advance
json_action:
    xor ebx,ebx
buffer_action:
    xor ebp,ebp
buffer_pair:
    mov rax,[r14+rbx]
    mov rcx,[r14+rbx+8]
    cmp rax,STATE_BYTES
    ja invalid
    mov rdx,STATE_BYTES
    sub rdx,rax
    cmp rcx,rdx
    ja invalid
    add rax,r15
    mov [rsp+rbp],rax
    mov [rsp+rbp+8],rcx
    add ebx,16
    add ebp,16
    cmp ebp,48
    jb buffer_pair
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov rcx,[rsp+24]
    mov r8,[rsp+32]
    mov r9,[rsp+40]
    .byte 0xe8
.global public_hia_owner_json_hole
public_hia_owner_json_hole: .long 0
buffer_return:
    mov eax,eax
    mov [r15+8],rax
    jmp advance
invalid:
    mov eax,60
    mov edi,65
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
