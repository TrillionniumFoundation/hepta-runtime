// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Mechanical Linux x86-64 syscall and borrowed-buffer ABI carrier.
 * All admission, resource ownership, retries, publication, and ACK policy is HIA.
 * Names and pointer extents below are a closed mechanical capability boundary. */
.intel_syntax noprefix
.include "layout.inc"
.equ JSON_WORK,64*1024*1024
.text
.global _start
_start:
    cmp qword ptr [rsp],1
    jne invalid
    and rsp,-16
    lea r12,[rip+request]
    lea r14,[rip+action]
    lea r15,[rip+work]
    mov dword ptr [rip+proc_root_fd],-1
    mov dword ptr [rip+pid_fd],-1
    xor ebx,ebx
read_start:
    xor eax,eax
    xor edi,edi
    lea rsi,[r12+rbx]
    mov edx,8
    sub rdx,rbx
    syscall
    cmp rax,-4
    je read_start
    test rax,rax
    jle invalid
    add rbx,rax
    cmp rbx,8
    jb read_start
read_eof:
    xor eax,eax
    xor edi,edi
    lea rsi,[rip+trailing]
    mov edx,1
    syscall
    cmp rax,-4
    je read_eof
    test rax,rax
    jne invalid
advance:
    mov rdi,r12
    mov esi,8
    mov rdx,r14
    mov ecx,64
    mov r8,r15
    mov r9d,WORK
    call owner_image
    cmp eax,16
    je effect
    cmp eax,64
    je invalid
    cmp eax,2
    jne invalid
    movabs rax,0x3130524f48484948       /* HIHHOR01 */
    cmp [r14],rax
    jne invalid
    cmp qword ptr [r14+8],2
    jne invalid
    mov rsi,r14
    mov edx,32
write_diagnostic:
    mov eax,1
    mov edi,1
    syscall
    cmp rax,-4
    je write_diagnostic
    test rax,rax
    jle invalid
    add rsi,rax
    sub rdx,rax
    jnz write_diagnostic
    mov edi,2
    jmp finish
effect:
    mov rdi,[r14+8]
    mov rsi,[r14+16]
    mov rdx,[r14+24]
    mov r10,[r14+32]
    mov r8,[r14+40]
    mov r9,[r14+48]
    mov rax,[r14]
    cmp rax,1
    je get_uid
    cmp rax,2
    je get_pid
    cmp rax,3
    je fd_stat
    cmp rax,4
    je open_file
    cmp rax,5
    je read_file
    cmp rax,6
    je close_file
    cmp rax,7
    je name_stat
    cmp rax,8
    je directory_link
    cmp rax,9
    je read_clock
    cmp rax,10
    je new_socket
    cmp rax,11
    je bind_socket
    cmp rax,12
    je mode_socket
    cmp rax,13
    je listen_socket
    cmp rax,14
    je poll_descriptors
    cmp rax,15
    je accept_socket
    cmp rax,16
    je peer_credentials
    cmp rax,17
    je receive_packet
    cmp rax,18
    je send_packet
    cmp rax,19
    je fd_control
    cmp rax,20
    je sync_file
    cmp rax,21
    je write_file
    cmp rax,22
    je rename_file
    cmp rax,23
    je remove_temp
    cmp rax,24
    je canonical_json
    cmp rax,25
    je hash_bytes
    cmp rax,26
    je stream_hash
    cmp rax,27
    je open_proc
    cmp rax,28
    je observe_process
    cmp rax,29
    je observe_stdio
    cmp rax,30
    je no_effect
    jmp invalid
no_effect:
    xor eax,eax
    jmp effect_result
get_uid:
    mov eax,102
    jmp call_os
get_pid:
    mov eax,39
    jmp call_os
check_fd:
    cmp rdi,3
    jb invalid
    cmp rdi,0x7fffffff
    ja invalid
    ret
span:
    cmp rsi,WORK
    ja invalid
    mov rax,WORK
    sub rax,rsi
    cmp rdx,rax
    ja invalid
    add rsi,r15
    ret
fd_stat:
    call check_fd
    mov edx,144
    call span
    mov eax,5
    jmp call_os
open_file:
    /* kind 0..10 names records; flag 0 is read, 1 is create-only temporary. */
    cmp rdi,10
    ja invalid
    mov ebx,edi
    test rsi,rsi
    jz open_read
    cmp rsi,1
    jne invalid
    cmp edi,5
    jb invalid
    cmp edi,8
    jbe open_create
    cmp edi,10
    jne invalid
open_create:
    mov edx,655553                 /* WRONLY|CREAT|EXCL|NOFOLLOW|CLOEXEC */
    mov r10d,384
    jmp open_named
open_read:
    mov edx,655360                 /* RDONLY|NOFOLLOW|CLOEXEC */
    xor r10d,r10d
open_named:
    lea rax,[rip+record_names]
    mov rsi,[rax+rbx*8]
    mov edi,3
    mov eax,257
    jmp call_os
read_file:
    call check_fd
    test r10,r10
    js invalid
    cmp rdx,MAX_RECORD
    ja invalid
    call span
    mov eax,17                     /* pread64 */
    jmp call_os
close_file:
    call check_fd
    cmp rdi,5
    jb invalid
    mov eax,3
    jmp call_os
name_stat:
    cmp rdi,12
    ja invalid
    mov ebx,edi
    mov edx,144
    call span
    mov rdx,rsi
    lea rax,[rip+record_names]
    mov rsi,[rax+rbx*8]
    mov edi,3
    cmp ebx,11
    jb named_stat
    mov edi,4
named_stat:
    mov r10d,256                   /* AT_SYMLINK_NOFOLLOW */
    mov eax,262
    jmp call_os
directory_link:
    lea rdi,[rip+fixed_directory]
    lea rsi,[r15+PATH_LINK]
    mov edx,128
    mov eax,89
    jmp call_os
read_clock:
    cmp rdi,1
    ja invalid
    lea rsi,[r15+CLOCK]
    mov eax,228
    jmp call_os
new_socket:
    mov edi,1
    mov esi,0x80805                /* SEQPACKET|NONBLOCK|CLOEXEC */
    xor edx,edx
    mov eax,41
    jmp call_os
bind_socket:
    call check_fd
    cmp rsi,1
    ja invalid
    test rsi,rsi
    jnz bind_control
    lea rsi,[rip+handoff_address]
    mov edx,handoff_address_end-handoff_address
    jmp do_bind
bind_control:
    lea rsi,[rip+control_address]
    mov edx,control_address_end-control_address
do_bind:
    mov eax,49
    jmp call_os
mode_socket:
    cmp rdi,1
    ja invalid
    lea rsi,[rip+handoff_name]
    test rdi,rdi
    jz do_mode
    lea rsi,[rip+control_name]
do_mode:
    mov edi,4
    mov edx,384
    mov eax,268                    /* fchmodat */
    jmp call_os
listen_socket:
    call check_fd
    cmp rsi,1
    je do_listen
    cmp rsi,16
    jne invalid
do_listen:
    mov eax,50
    jmp call_os
poll_descriptors:
    /* HIA supplies up to five pollfd values and a bounded relative timeout. */
    cmp rdi,1
    jb invalid
    cmp rdi,5
    ja invalid
    mov rsi,rdi
    lea rdi,[r15+POLL]
    lea rdx,[r15+POLL_TIME]
    mov rax,[rdx]
    cmp rax,5
    ja invalid
    cmp qword ptr [rdx+8],1000000000
    jae invalid
    xor r10d,r10d
    mov r8d,8
    mov eax,271
    syscall
    jmp effect_result
accept_socket:
    call check_fd
    xor esi,esi
    xor edx,edx
    mov r10d,0x80800
    mov eax,288
    jmp call_os
peer_credentials:
    call check_fd
    mov esi,1
    mov edx,17
    lea r10,[r15+CREDENTIALS]
    lea r8,[r15+CREDENTIALS+16]
    mov dword ptr [r8],12
    mov eax,55
    syscall
    jmp effect_result
receive_packet:
    call check_fd
    mov rbx,rdi
    lea rdi,[r15+CMSG]
    xor eax,eax
    mov ecx,8
    rep stosq
    lea rdi,[r15+MSG]
    mov ecx,8
    rep stosq
    lea rax,[r15+PACKET_RAW]
    mov [rip+iov],rax
    mov qword ptr [rip+iov+8],PACKET_CAP
    lea rax,[rip+iov]
    mov [r15+MSG+16],rax
    mov qword ptr [r15+MSG+24],1
    lea rax,[r15+CMSG]
    mov [r15+MSG+32],rax
    mov qword ptr [r15+MSG+40],40
    mov rdi,rbx
    lea rsi,[r15+MSG]
    mov edx,0x40000040             /* CMSG_CLOEXEC|DONTWAIT */
    mov eax,47
    jmp call_os
send_packet:
    call check_fd
    cmp rdx,PACKET_CAP
    ja invalid
    call span
    mov r10d,0x4040                /* NOSIGNAL|DONTWAIT */
    mov eax,44
    jmp call_os
fd_control:
    call check_fd
    cmp rsi,1                     /* F_GETFD */
    je do_fcntl
    cmp rsi,3                     /* F_GETFL */
    je do_fcntl
    cmp rsi,4                     /* F_SETFL */
    jne invalid
do_fcntl:
    mov eax,72
    jmp call_os
sync_file:
    call check_fd
    mov eax,74
    jmp call_os
write_file:
    call check_fd
    cmp rdx,MAX_RECORD
    ja invalid
    call span
    mov eax,1
    jmp call_os
rename_file:
    /* Closed publication pairs; only state replacement may overwrite. */
    mov ebx,edi
    mov ebp,esi
    cmp rdi,5
    je rename_receipt
    cmp rdi,6
    je rename_state
    cmp rdi,7
    je rename_stdout
    cmp rdi,8
    je rename_stderr
    cmp rdi,10
    jne invalid
    cmp rsi,9
    jne invalid
    jmp rename_exclusive
rename_receipt:
    cmp rsi,1
    jne invalid
    jmp rename_exclusive
rename_state:
    cmp rsi,2
    jne invalid
    test rdx,rdx
    jne invalid
    jmp rename_named
rename_stdout:
    cmp rsi,3
    jne invalid
    jmp rename_exclusive
rename_stderr:
    cmp rsi,4
    jne invalid
rename_exclusive:
    cmp rdx,1
    jne invalid
rename_named:
    mov r8,rdx
    lea rax,[rip+record_names]
    mov rsi,[rax+rbx*8]
    mov r10,[rax+rbp*8]
    mov edi,3
    mov edx,3
    mov eax,316
    syscall
    jmp effect_result
remove_temp:
    cmp rdi,5
    jb invalid
    cmp rdi,8
    jbe remove_named
    cmp rdi,10
    jne invalid
remove_named:
    lea rax,[rip+record_names]
    mov rsi,[rax+rdi*8]
    mov edi,3
    xor edx,edx
    mov eax,263
    jmp call_os
canonical_json:
    cmp rdi,REQUEST_RAW
    je json_extent
    cmp rdi,PACKET_RAW
    jne invalid
json_extent:
    cmp rsi,MAX_RECORD
    ja invalid
    mov rbx,rdi
    cmp rdx,REQUEST_JSON
    je json_output
    cmp rdx,PACKET_JSON
    jne invalid
json_output:
    add rsi,24
    lea rdi,[r15+rbx-24]
    add rdx,r15
    mov ecx,MAX_RECORD+32
    lea r8,[rip+json_work]
    mov r9d,JSON_WORK
    call json_image
    jmp effect_result
hash_bytes:
    mov rbx,rdx
    cmp rsi,8388608
    ja invalid
    mov rdx,rsi
    mov rsi,rdi
    call span
    mov rdi,rsi
    mov rsi,rdx
    cmp rbx,WORK-32
    ja invalid
    lea rdx,[r15+rbx]
    mov ecx,32
    lea r8,[rip+sha_work]
    mov r9d,1088
    call sha_image
    jmp effect_result
stream_hash:
    cmp rdi,CHUNK
    ja invalid
    cmp byte ptr [r15+COPY_BUFFER-1],2
    ja invalid
    cmp byte ptr [r15+COPY_BUFFER-1],1
    je stream_extent
    test rdi,rdi
    jne invalid
stream_extent:
    lea rsi,[rdi+1]
    lea rdi,[r15+COPY_BUFFER-1]
    lea rdx,[r15+DIGEST]
    mov ecx,32
    lea r8,[rip+stream_work]
    mov r9d,1184
    call stream_image
    jmp effect_result
open_proc:
    cmp dword ptr [rip+proc_root_fd],5
    jge read_boot
    mov edi,-100
    lea rsi,[rip+proc_root_name]
    mov edx,720896
    xor r10d,r10d
    mov eax,257
    syscall
    test rax,rax
    js effect_result
    mov [rip+proc_root_fd],eax
    mov edi,eax
    lea rsi,[r15+POST_STAT]
    mov eax,138
    syscall
    test rax,rax
    js drop_proc_root
    cmp qword ptr [r15+POST_STAT],0x9fa0
    jne drop_proc_root
read_boot:
    mov edi,[rip+proc_root_fd]
    lea rsi,[rip+proc_boot_name]
    lea rdx,[r15+BOOT]
    mov r10d,64
    call proc_read
    jmp effect_result
drop_proc_root:
    mov edi,[rip+proc_root_fd]
    mov eax,3
    syscall
    mov dword ptr [rip+proc_root_fd],-1
    mov rax,-22
    jmp effect_result
pid_directory:
    mov edi,[rip+proc_root_fd]
    cmp edi,5
    jb invalid
    lea rsi,[r15+PROC_PATH]
    xor ecx,ecx
check_pid:
    mov al,[rsi+rcx]
    test al,al
    jz pid_digits
    cmp ecx,10
    jae invalid
    cmp al,'0'
    jb invalid
    cmp al,'9'
    ja invalid
    inc ecx
    jmp check_pid
pid_digits:
    test ecx,ecx
    jz invalid
    mov edx,720896
    xor r10d,r10d
    mov eax,257
    syscall
    test rax,rax
    js pid_return
    mov [rip+pid_fd],eax
    mov edi,eax
    lea rsi,[r15+POST_STAT]
    mov eax,5
    syscall
    test rax,rax
    js pid_bad
    mov eax,[r15+UID]
    cmp dword ptr [r15+POST_STAT+28],eax
    jne pid_bad
    xor eax,eax
    ret
pid_bad:
    mov edi,[rip+pid_fd]
    mov eax,3
    syscall
    mov dword ptr [rip+pid_fd],-1
    mov rax,-3
pid_return:
    ret
observe_process:
    call pid_directory
    test rax,rax
    js effect_result
    mov edi,[rip+pid_fd]
    lea rsi,[rip+proc_stat_name]
    lea rdx,[r15+PROC_STAT_A]
    mov r10d,4096
    call proc_read
    test rax,rax
    jle drop_pid
    mov [r15+OBS_STAT_A],rax
    mov edi,[rip+pid_fd]
    lea rsi,[rip+proc_status_name]
    lea rdx,[r15+PROC_STATUS]
    mov r10d,4096
    call proc_read
    test rax,rax
    jle drop_pid
    mov [r15+OBS_STATUS],rax
    mov edi,[rip+pid_fd]
    lea rsi,[rip+proc_stat_name]
    lea rdx,[r15+PROC_STAT_B]
    mov r10d,4096
    call proc_read
    test rax,rax
    jle drop_pid
    mov [r15+OBS_STAT_B],rax
    xor r8d,r8d
    jmp close_pid
observe_stdio:
    cmp rdi,2
    ja invalid
    mov [r15+STDIO_TARGET],rdi
    call pid_directory
    test rax,rax
    js effect_result
    mov rbx,[r15+STDIO_TARGET]
    mov edi,[rip+pid_fd]
    lea rax,[rip+stdio_names]
    mov rsi,[rax+rbx*8]
    lea rdx,[r15+PROC_STDIO_STAT]
    xor r10d,r10d
    mov eax,262
    syscall
    test rax,rax
    js drop_pid
    mov edi,[rip+pid_fd]
    lea rax,[rip+fdinfo_names]
    mov rsi,[rax+rbx*8]
    lea rdx,[r15+PROC_FDINFO]
    mov r10d,4096
    call proc_read
    test rax,rax
    jle drop_pid
    mov [r15+FDINFO_LEN],rax
    mov rbx,[r15+STDIO_TARGET]
    mov edi,[rip+pid_fd]
    lea rax,[rip+stdio_names]
    mov rsi,[rax+rbx*8]
    lea rdx,[r15+POST_STAT]
    xor r10d,r10d
    mov eax,262
    syscall
    test rax,rax
    js drop_pid
    xor r8d,r8d
    jmp close_pid
drop_pid:
    mov r8,-3
close_pid:
    mov edi,[rip+pid_fd]
    mov eax,3
    syscall
    mov dword ptr [rip+pid_fd],-1
    mov rax,r8
    jmp effect_result
proc_read:
    /* Borrowed proc dirfd and fixed member; metadata bytes only. */
    push rdx
    push r10
    mov eax,257
    mov edx,657408                 /* RDONLY|NONBLOCK|NOFOLLOW|CLOEXEC */
    xor r10d,r10d
    syscall
    pop rdx
    pop rsi
    test rax,rax
    js proc_return
    mov edi,eax
    xor r8d,r8d
proc_read_bytes:
    xor eax,eax
    syscall
    cmp rax,-4
    je proc_read_bytes
    test rax,rax
    js proc_read_error
    jz proc_read_close
    add r8,rax
    add rsi,rax
    sub rdx,rax
    jnz proc_read_bytes
    jmp proc_read_close
proc_read_error:
    mov r8,rax
proc_read_close:
    mov eax,3
    syscall
    mov rax,r8
proc_return:
    ret
call_os:
    xor r8d,r8d
    xor r9d,r9d
    syscall
effect_result:
    mov [r15+RESULT],rax
    jmp advance
invalid:
    mov edi,64
finish:
    mov eax,60
    syscall
    ud2

.section .rodata
fixed_directory: .asciz "/proc/self/fd/4"
handoff_address: .short 1
    .asciz "/proc/self/fd/4/handoff.sock"
handoff_address_end:
control_address: .short 1
    .asciz "/proc/self/fd/4/control.sock"
control_address_end:
request_name: .asciz "request.json"
receipt_name: .asciz "handoff_receipt.json"
state_name: .asciz "state.json"
stdout_name: .asciz "stdout.log"
stderr_name: .asciz "stderr.log"
receipt_temp: .asciz ".handoff-receipt.new"
state_temp: .asciz ".handoff-state.new"
stdout_temp: .asciz ".handoff-stdout.new"
stderr_temp: .asciz ".handoff-stderr.new"
ready_name: .asciz "handoff_native_ready.json"
ready_temp: .asciz ".handoff-ready.new"
handoff_name: .asciz "handoff.sock"
control_name: .asciz "control.sock"
.p2align 3
record_names:
    .quad request_name,receipt_name,state_name,stdout_name,stderr_name
    .quad receipt_temp,state_temp,stdout_temp,stderr_temp,ready_name,ready_temp
    .quad handoff_name,control_name
proc_root_name: .asciz "/proc"
proc_boot_name: .asciz "sys/kernel/random/boot_id"
proc_stat_name: .asciz "stat"
proc_status_name: .asciz "status"
stdio_0: .asciz "fd/0"
stdio_1: .asciz "fd/1"
stdio_2: .asciz "fd/2"
fdinfo_0: .asciz "fdinfo/0"
fdinfo_1: .asciz "fdinfo/1"
fdinfo_2: .asciz "fdinfo/2"
.p2align 3
stdio_names: .quad stdio_0,stdio_1,stdio_2
fdinfo_names: .quad fdinfo_0,fdinfo_1,fdinfo_2

.section .text.owner,"ax",@progbits
.p2align 4
owner_image: .incbin "owner.bin"
.section .text.json,"ax",@progbits
.p2align 4
json_image: .incbin "json.bin"
.section .text.sha,"ax",@progbits
.p2align 4
sha_image: .incbin "sha.bin"
.section .text.stream,"ax",@progbits
.p2align 4
stream_image: .incbin "stream.bin"
.bss
.p2align 4
request: .skip 8
trailing: .skip 1
.p2align 4
action: .skip 64
work: .skip WORK
.p2align 4
json_work: .skip JSON_WORK
sha_work: .skip 1088
stream_work: .skip 1184
iov: .skip 16
proc_root_fd: .skip 4
pid_fd: .skip 4
.section .note.GNU-stack,"",@progbits

