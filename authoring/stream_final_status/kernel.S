// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Mechanical Linux x86-64 ABI carrier. HIA controls snapshot and peer
 * acceptance; the fixed transport connects only to the borrowed local endpoint. */
.intel_syntax noprefix
.equ FRAME,80
.equ ARCHIVE_FRAME,104
.equ LIST_FRAME,16
.equ WRITE_HEADER,96
.equ WRITE_CAP,65536
.equ ENCODED_HEADER,104
.equ ENCODED_CAP,90*1024
.equ ENCODED_MAGIC,0x3130514557484948
.equ WRITE_MAGIC,0x3130515257484948
.equ LIST_MAGIC,0x313051494c484948
.equ ARCHIVE_MAGIC,0x3130515241484948
.equ LIVE_ARCHIVE_MAGIC,0x3130514c41484948
.equ MAX,262144
.equ RAW,4096
.equ VALUE,RAW+MAX
.equ PROC_STAT_A,VALUE+32+MAX+MAX
.equ PROC_STAT_B,PROC_STAT_A+4096
.equ PROC_STATUS,PROC_STAT_B+4096
.equ PROC_BOOT,PROC_STATUS+4096
.equ L_ENABLED,PROC_BOOT+64+16384
.equ L_IN_STATUS,L_ENABLED+8
.equ LIST_PAGE,L_ENABLED+512
.equ L_SOCKNAME,L_ENABLED+26240
.equ L_BODY,L_ENABLED+26304
.equ WORK,L_BODY+MAX
.equ E_MODE,3024
.equ E_COUNT,3040
.equ E_SIZE,3056
.equ E_CODEC,RAW+WRITE_CAP
.equ PACKET,128*1024
.equ JSON_WORK,64*1024*1024
.equ BASE,256
.equ SESSION,288
.equ RECORD,368
.equ FINAL,392
.equ STAT,512
.equ POST,656
.equ JOB_STAT,800
.equ BASE_STAT,944
.equ REQUEST_STAT,1088
.equ READY_STAT,1232
.equ SOCK_DIR_STAT,1376
.equ READY_NAME,1664
.equ CONTROL_NAME,1680
.equ LINK,1824
.equ CREDENTIALS,1960
.equ CLOCK,1984
.equ POLLFD,2016
.equ SOCK_ERROR,2032
.equ WAIT_TIMESPEC,2048
.equ ARCHIVE_STAT,2064
.equ STDOUT_NAME,2240
.equ STDERR_NAME,2256
.equ DIGEST,2288
.equ ARCHIVE_CAP,16*1024
.equ SHA_WORK,1088
.equ STATE_NAME,2320
.equ PROC_PATH,2512
.equ M_ENABLED,2560
.equ M_ACTIVE,2568
.equ M_STAT_A_LEN,2680
.equ M_STAT_B_LEN,2688
.equ M_STATUS_LEN,2696
.equ D_PHASE,3200
.equ D_FD,3216
.equ D_OUT_FD,3224
.equ D_ERR_FD,3232
.text
.global _start
_start:
    cmp qword ptr [rsp], 1
    jne invalid
    and rsp, -16
    lea r12, [rip + request]
    lea r14, [rip + action]
    lea r15, [rip + work]
    xor r13d, r13d
    mov ebx, 8
read_frame:
    xor eax, eax
    xor edi, edi
    lea rsi, [r12 + r13]
    mov rdx, rbx
    sub rdx, r13
    syscall
    cmp rax, -4
    je read_frame
    test rax, rax
    jle invalid
    add r13, rax
    cmp r13, rbx
    jb read_frame
    cmp ebx, 8
    jne check_archive_frame
    mov ebx, FRAME
    movabs rax, LIST_MAGIC
    cmp [r12], rax
    jne read_frame
    mov ebx, LIST_FRAME
    jmp read_frame
check_archive_frame:
    cmp ebx, WRITE_HEADER
    je write_extent
    cmp ebx, ENCODED_HEADER
    jne check_session_frame
    movabs rax, ENCODED_MAGIC
    cmp [r12], rax
    je encoded_extent
    jmp read_eof
check_session_frame:
    cmp ebx, FRAME
    jne read_eof
    movabs rax, ARCHIVE_MAGIC
    cmp [r12], rax
    je long_header
    movabs rax, LIVE_ARCHIVE_MAGIC
    cmp [r12], rax
    je long_header
    movabs rax, ENCODED_MAGIC
    cmp [r12], rax
    je long_header
    movabs rax, WRITE_MAGIC
    cmp [r12], rax
    jne read_eof
    mov ebx, WRITE_HEADER
    jmp read_frame
long_header:
    mov ebx, ARCHIVE_FRAME          /* also the encoded-effect header */
    jmp read_frame
encoded_extent:
    mov edx, ENCODED_CAP
    jmp payload_extent
write_extent:
    mov edx, WRITE_CAP
payload_extent:
    mov rax, [r12 + 80]
    cmp rax, 128
    ja invalid
    mov rcx, [r12 + 88]
    cmp rcx, rdx
    ja invalid
    add rbx, rax
    add rbx, rcx
    cmp r13, rbx
    jb read_frame
read_eof:
    xor eax, eax
    xor edi, edi
    lea rsi, [rip + trailing]
    mov edx, 1
    syscall
    cmp rax, -4
    je read_eof
    test rax, rax
    jne invalid
advance:
    cmp byte ptr [rip + durability_active], 1
    je advance_durability
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r14
    mov ecx, 64
    mov r8, r15
    mov r9d, WORK
    call status_image
    cmp eax, 16
    je effect
    mov rbx, 0x3130525353484948      /* HIHSSR01 */
    cmp [r14], rbx
    jne invalid
    cmp [r14 + 8], rax
    jne invalid
    cmp eax, 3
    ja invalid
    mov r13d, eax
    mov rbx, [r14 + 24]
    cmp rbx, MAX
    ja invalid
    test eax, eax
    jz success
    test rbx, rbx
    jnz invalid
success:
    mov rsi, r14
    mov edx, 32
    call write_all
    lea rsi, [r15 + VALUE + 32]
    mov rdx, rbx
    call write_all
    mov edi, r13d
    jmp finish

effect:
    mov rdi, [r14 + 8]
    mov rsi, [r14 + 16]
    mov rdx, [r14 + 24]
    mov r10, [r14 + 32]
    cmp qword ptr [r14], 1
    je get_uid
    cmp qword ptr [r14], 6
    je json_value
    cmp qword ptr [r14], 8
    je socket_link
    cmp qword ptr [r14], 9
    je open_socket
    cmp qword ptr [r14], 10
    je monotonic
    cmp qword ptr [r14], 17
    je read_archive
    cmp qword ptr [r14], 18
    je hash_archive
    cmp qword ptr [r14], 19
    je open_proc_boot
    cmp qword ptr [r14], 20
    je probe_process
    cmp qword ptr [r14], 27
    je hash_input
    cmp qword ptr [r14], 28
    je decode_input
    cmp qword ptr [r14], 29
    je durability_begin
    cmp qword ptr [r14], 30
    jae durability_effect
    cmp qword ptr [r14], 21
    jae list_effect
    cmp qword ptr [r14], 11
    jae socket_effect
    cmp rdi, 3
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp qword ptr [r14], 2
    je fd_stat
    cmp qword ptr [r14], 3
    je open_directory
    cmp qword ptr [r14], 4
    je open_record
    cmp qword ptr [r14], 5
    je name_stat
    cmp qword ptr [r14], 7
    je read_record
    jmp invalid
get_uid:
    mov eax, 102                    /* getuid; the legacy broker uses real UID */
    jmp call_os
fd_stat:
    cmp rdi, 4
    jne state_stat
    cmp qword ptr [r15 + 72], 1
    je stat_buffer
state_stat:
    cmp rdi, 3
    je stat_buffer
    cmp qword ptr [r15 + L_ENABLED], 1
    jne session_fds
    cmp edi, [rip + list_dirfd]
    je stat_buffer
session_fds:
    cmp rdi, [r15 + 24]
    je stat_buffer
    cmp rdi, [r15 + 32]
    je stat_buffer
    cmp rdi, [r15 + 48]
    je stat_buffer
    cmp qword ptr [r15 + 168], 1
    jne invalid
    cmp rdi, [r15 + 184]
    jne invalid
stat_buffer:
    cmp rsi, STAT
    je stat_ready
    cmp rsi, POST
    je stat_ready
    cmp rsi, JOB_STAT
    je stat_ready
    cmp rsi, BASE_STAT
    je stat_ready
    cmp rsi, REQUEST_STAT
    je stat_ready
    cmp rsi, SOCK_DIR_STAT
    je stat_ready
    cmp rsi, ARCHIVE_STAT
    jne invalid
stat_ready:
    add rsi, r15
    mov eax, 5
    jmp call_os
open_directory:
    call directory_path
    mov edx, 720896                 /* O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC */
    jmp path_open
open_record:
    call record_path
    mov edx, 657408                 /* O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC */
path_open:
    mov eax, 257
    xor r10d, r10d
    add rsi, r15
    jmp call_os
directory_path:
    cmp rsi, BASE
    jne session_path
    cmp rdi, 3
    jne invalid
    ret
session_path:
    cmp rsi, SESSION
    jne invalid
    cmp rdi, [r15 + 24]
    jne invalid
    ret
record_path:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, RECORD
    je record_ready
    cmp rsi, FINAL
    je record_ready
    cmp rsi, STATE_NAME
    je archive_state
    cmp rsi, STDOUT_NAME
    je archive_name
    cmp rsi, STDERR_NAME
    je archive_name
    cmp qword ptr [r15 + 72], 1
    jne invalid
    cmp rsi, READY_NAME
    jne invalid
record_ready:
    ret
archive_name:
    cmp qword ptr [r15 + 168], 1
    jne invalid
    cmp rsi, [r15 + 248]
    jne invalid
    ret
archive_state:
    cmp qword ptr [r15 + M_ACTIVE], 1
    jne invalid
    ret
name_stat:
    cmp rsi, CONTROL_NAME
    jne state_name
    cmp rdi, 4
    jne invalid
    cmp qword ptr [r15 + 72], 1
    jne invalid
    jmp named_buffer
state_name:
    cmp rsi, SESSION
    je named_directory
    cmp rsi, BASE
    je named_directory
    cmp qword ptr [r15 + M_ACTIVE], 1
    jne named_record
    cmp rsi, STDOUT_NAME
    je live_log_name
    cmp rsi, STDERR_NAME
    jne named_record
live_log_name:
    cmp rdi, [r15 + 32]
    jne invalid
    jmp named_buffer
named_record:
    call record_path
    jmp named_buffer
named_directory:
    call directory_path
named_buffer:
    cmp rdx, POST
    jne invalid
    add rsi, r15
    add rdx, r15
    mov r10d, 256                   /* AT_SYMLINK_NOFOLLOW */
    mov eax, 262
    jmp call_os
read_record:
    cmp rdi, [r15 + 48]
    jne invalid
    cmp r10, MAX
    jae invalid
    lea rax, [r10 + RAW]
    cmp rsi, rax
    jne invalid
    mov eax, MAX
    sub rax, r10
    cmp rdx, rax
    ja invalid
    test rdx, rdx
    jz invalid
    add rsi, r15
    mov eax, 17
    jmp call_os
json_value:
    cmp rdi, 24
    jbe invalid
    cmp rdi, 24 + MAX
    ja invalid
    mov rsi, rdi
    lea rdi, [r15 + RAW - 24]
    lea rdx, [r15 + VALUE]
    mov ecx, 32 + MAX
    lea r8, [rip + json_work]
    mov r9d, JSON_WORK
    call json_image
    jmp effect_result
read_archive:
    cmp qword ptr [r15 + 168], 1
    jne invalid
    cmp rdi, 4
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp rdi, [r15 + 184]
    jne invalid
    cmp rsi, RAW
    jb invalid
    cmp rsi, RAW + ARCHIVE_CAP
    jae invalid
    mov eax, RAW + ARCHIVE_CAP
    sub rax, rsi
    cmp rdx, rax
    ja invalid
    test rdx, rdx
    jz invalid
    test r10, r10
    js invalid
    add rsi, r15
    mov eax, 17
    jmp call_os
hash_archive:
    cmp qword ptr [r15 + 168], 1
    jne invalid
    cmp rdi, ARCHIVE_CAP
    ja invalid
    jmp hash_raw
hash_input:
    call check_write_magic
    cmp qword ptr [r15 + E_MODE], 2
    jne invalid
    cmp rdi, WRITE_CAP
    ja invalid
    cmp rdi, [r15 + E_COUNT]
    jne invalid
hash_raw:
    mov rsi, rdi
    lea rdi, [r15 + RAW]
    lea rdx, [r15 + DIGEST]
    mov ecx, 32
    lea r8, [rip + sha_work]
    mov r9d, SHA_WORK
    call sha_image
    jmp effect_result
decode_input:
    movabs rax, ENCODED_MAGIC
    cmp [r12], rax
    jne invalid
    cmp qword ptr [r15 + E_MODE], 2
    jne invalid
    cmp rdi, 24
    jb invalid
    cmp rdi, ENCODED_CAP + 24
    ja invalid
    mov rsi, rdi
    lea rdi, [r15 + E_CODEC]
    lea rdx, [r15 + RAW]
    mov ecx, WRITE_CAP
    lea r8, [rip + sha_work]        /* decode has no workspace writes */
    xor r9d, r9d
    call codec_image
    jmp effect_result
check_write_magic:
    movabs rax, WRITE_MAGIC
    cmp [r12], rax
    je write_magic_ok
    movabs rax, ENCODED_MAGIC
    cmp [r12], rax
    jne invalid
write_magic_ok:
    ret
open_proc_boot:
    cmp qword ptr [r15 + M_ENABLED], 1
    jne invalid
    cmp qword ptr [r15 + M_ACTIVE], 1
    jne invalid
    mov edi, -100                  /* AT_FDCWD; only the fixed procfs root */
    lea rsi, [rip + proc_root_name]
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    mov [rip + proc_root_fd], eax
    mov edi, eax
    lea rsi, [r15 + POST]
    mov eax, 138                   /* fstatfs; refuse a substitute filesystem */
    syscall
    test rax, rax
    js drop_proc_root
    cmp qword ptr [r15 + POST], 0x9fa0
    jne drop_proc_root
    mov edi, [rip + proc_root_fd]
    lea rsi, [rip + proc_boot_name]
    lea rdx, [r15 + PROC_BOOT]
    mov r10d, 64
    call proc_read
    jmp effect_result
drop_proc_root:
    mov edi, [rip + proc_root_fd]
    mov eax, 3
    syscall
    mov dword ptr [rip + proc_root_fd], -1
    mov rax, -22
    jmp effect_result
probe_process:
    cmp qword ptr [r15 + M_ACTIVE], 1
    jne invalid
    mov edi, [rip + proc_root_fd]
    cmp edi, 3
    jb invalid
    lea rsi, [r15 + PROC_PATH]
    mov ecx, 0
check_pid_path:
    mov al, [rsi + rcx]
    test al, al
    jz numeric_pid_path
    cmp ecx, 10
    jae invalid
    cmp al, '0'
    jb invalid
    cmp al, '9'
    ja invalid
    inc ecx
    jmp check_pid_path
numeric_pid_path:
    test ecx, ecx
    jz invalid
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    mov [rip + pid_fd], eax
    mov edi, eax
    lea rsi, [r15 + POST]
    mov eax, 5
    syscall
    test rax, rax
    js drop_pid
    mov eax, [r15 + 16]
    cmp dword ptr [r15 + POST + 28], eax
    jne drop_pid
    mov edi, [rip + pid_fd]
    lea rsi, [rip + proc_stat_name]
    lea rdx, [r15 + PROC_STAT_A]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle drop_pid
    mov [r15 + M_STAT_A_LEN], rax
    mov edi, [rip + pid_fd]
    lea rsi, [rip + proc_status_name]
    lea rdx, [r15 + PROC_STATUS]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle drop_pid
    mov [r15 + M_STATUS_LEN], rax
    mov edi, [rip + pid_fd]
    lea rsi, [rip + proc_stat_name]
    lea rdx, [r15 + PROC_STAT_B]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle drop_pid
    mov [r15 + M_STAT_B_LEN], rax
    xor r8d, r8d
    jmp close_pid
drop_pid:
    mov r8, -3
close_pid:
    mov edi, [rip + pid_fd]
    mov eax, 3
    syscall
    mov rax, r8
    jmp effect_result
proc_read:
    /* rdi = owned proc dirfd, rsi = fixed name, rdx = buffer, r10 = cap. */
    push rdx
    push r10
    mov eax, 257
    mov edx, 657408
    xor r10d, r10d
    syscall
    pop rdx
    pop rsi
    test rax, rax
    js proc_return
    mov edi, eax
    xor r8d, r8d
proc_read_bytes:
    xor eax, eax
    syscall
    cmp rax, -4
    je proc_read_bytes
    test rax, rax
    js proc_read_error
    jz proc_read_close
    add r8, rax
    add rsi, rax
    sub rdx, rax
    jnz proc_read_bytes
    jmp proc_read_close
proc_read_error:
    mov r8, rax
proc_read_close:
    mov eax, 3
    syscall
    mov rax, r8
proc_return:
    ret
socket_link:
    cmp qword ptr [r15 + 72], 1
    jne invalid
    cmp rdi, 4
    jne invalid
    lea rdi, [rip + fixed_directory]
    lea rsi, [r15 + LINK]
    mov edx, 128
    mov eax, 89                    /* readlink /proc/self/fd/4 */
    jmp call_os
open_socket:
    cmp qword ptr [r15 + 72], 1
    jne invalid
    mov edi, 1                     /* AF_UNIX */
    mov esi, 0x80805               /* SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC */
    xor edx, edx
    mov eax, 41
    jmp call_os
monotonic:
    cmp byte ptr [rip + durability_active], 1
    je read_monotonic
    cmp qword ptr [r15 + 72], 1
    je read_monotonic
    cmp qword ptr [r15 + L_ENABLED], 1
    jne invalid
read_monotonic:
    mov edi, 1                     /* CLOCK_MONOTONIC */
    lea rsi, [r15 + CLOCK]
    mov eax, 228
    jmp call_os
list_effect:
    cmp qword ptr [r15 + L_ENABLED], 1
    jne invalid
    cmp qword ptr [r14], 21
    je list_open
    cmp qword ptr [r14], 23
    je list_reset_session
    cmp qword ptr [r14], 25
    je list_hash_session
    cmp qword ptr [r14], 26
    je list_borrow_socket
    cmp edi, [rip + list_dirfd]
    jne invalid
    cmp qword ptr [r14], 22
    je list_getdents
    cmp qword ptr [r14], 24
    jne invalid
    xor esi, esi
    xor edx, edx                  /* SEEK_SET */
    mov eax, 8
    jmp call_os
list_open:
    mov edi, 4
    call list_high_fd
    mov [rip + list_socket_root], eax
    mov edi, 3
    lea rsi, [r15 + BASE]
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    mov edi, eax
    call list_high_fd
    mov r8, rax
    mov eax, 3
    syscall
    mov rax, r8
    mov [rip + list_dirfd], eax
    jmp effect_result
list_high_fd:
    mov esi, 1030                 /* F_DUPFD_CLOEXEC */
    mov edx, 20
    mov eax, 72
    syscall
    ret
list_getdents:
    lea rsi, [r15 + LIST_PAGE]
    mov edx, 16384
    mov eax, 217                  /* getdents64 */
    jmp call_os
list_reset_session:
    /* The two retained listing directories are >= 20; per-row fds are
     * disposable. Reserve fd 4 before opening any controller state path. */
    mov r10d, 4
list_close_row:
    mov edi, r10d
    mov eax, 3
    syscall
    inc r10d
    cmp r10d, 20
    jb list_close_row
    mov edi, 3
    mov esi, 4
    mov edx, 0x80000
    mov eax, 292                   /* dup3 */
    syscall
    cmp rax, 4
    jne effect_result
    lea rdi, [r15 + 16]
    mov ecx, (RAW - 16) / 8
    xor eax, eax
    cld
    rep stosq
    jmp effect_result
list_hash_session:
    cmp qword ptr [r15 + L_IN_STATUS], 1
    jne invalid
    lea rdi, [r15 + SESSION]
    mov esi, 71
    lea rdx, [r15 + DIGEST]
    mov ecx, 32
    lea r8, [rip + sha_work]
    mov r9d, SHA_WORK
    call sha_image
    jmp effect_result
list_borrow_socket:
    cmp qword ptr [r15 + L_IN_STATUS], 1
    jne invalid
    mov edi, [rip + list_socket_root]
    cmp edi, 20
    jl list_missing_socket
    lea rsi, [r15 + L_SOCKNAME]
    xor ecx, ecx
check_socket_component:
    mov al, [rsi + rcx]
    cmp al, '0'
    jb invalid
    cmp al, '9'
    jbe socket_component_byte
    cmp al, 'a'
    jb invalid
    cmp al, 'f'
    ja invalid
socket_component_byte:
    inc ecx
    cmp ecx, 24
    jb check_socket_component
    cmp byte ptr [rsi + 24], 0
    jne invalid
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    cmp rax, 5
    jb invalid
    mov edi, eax
    mov esi, 4
    mov edx, 0x80000
    mov eax, 292
    syscall
    mov r8, rax
    mov eax, 3
    syscall
    mov rax, r8
    cmp rax, 4
    jne effect_result
    xor eax, eax
    jmp effect_result
list_missing_socket:
    mov rax, -9
    jmp effect_result
socket_effect:
    cmp qword ptr [r15 + 72], 1
    jne invalid
    cmp rdi, 5
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp rdi, [r15 + 96]
    jne invalid
    cmp qword ptr [r14], 11
    je connect_socket
    cmp qword ptr [r14], 12
    je socket_peer
    cmp qword ptr [r14], 13
    je send_status
    cmp qword ptr [r14], 14
    je receive_status
    cmp qword ptr [r14], 15
    je poll_socket
    cmp qword ptr [r14], 16
    je socket_error
    jmp invalid
connect_socket:
    lea rsi, [rip + fixed_address]
    mov edx, fixed_address_end-fixed_address
    mov eax, 42
    jmp call_os
socket_peer:
    mov esi, 1                     /* SOL_SOCKET */
    mov edx, 17                    /* SO_PEERCRED */
    lea r10, [r15 + CREDENTIALS]
    lea r8, [r15 + CREDENTIALS + 16]
    mov dword ptr [r8], 12
    mov eax, 55
    syscall
    cmp dword ptr [r15 + CREDENTIALS + 16], 12
    je effect_result
    mov rax, -22
    jmp effect_result
send_status:
    cmp qword ptr [r15 + E_MODE], 0
    je fixed_status
    cmp qword ptr [r15 + E_MODE], 1
    je fixed_close
    call check_write_magic
    cmp qword ptr [r15 + E_MODE], 2
    jne invalid
    lea rsi, [r15 + L_BODY]
    mov rdx, [r15 + E_SIZE]
    cmp rdx, 55
    jb invalid
    cmp rdx, 90 * 1024
    ja invalid
    /* Compare the fixed write prefix without reading caller-controlled names. */
    lea r8, [rip + wire_write_prefix]
    mov rax, [r8]
    cmp [rsi], rax
    jne invalid
    mov rax, [r8 + 8]
    cmp [rsi + 8], rax
    jne invalid
    mov rax, [r8 + 16]
    cmp [rsi + 16], rax
    jne invalid
    mov eax, [r8 + 24]
    cmp [rsi + 24], eax
    jne invalid
    cmp byte ptr [rsi + 28], 34
    jne invalid
    jmp send_wire
fixed_close:
    movabs rax, 0x3130514c43484948
    cmp [r12], rax
    jne invalid
    lea rsi, [rip + wire_close]
    mov edx, wire_close_end-wire_close
    jmp send_wire
fixed_status:
    lea rsi, [rip + wire_status]
    mov edx, wire_status_end-wire_status
send_wire:
    mov r10d, 0x4000               /* MSG_NOSIGNAL */
    mov eax, 44                    /* sendto, without address or ancillary fds */
    jmp call_os
receive_status:
    lea rsi, [r15 + RAW]
    mov edx, PACKET
    mov r10d, 32                   /* MSG_TRUNC: preserves actual datagram size */
    mov eax, 45                    /* recvfrom, without control buffer */
    jmp call_os
poll_socket:
    cmp rsi, 1
    je poll_length
    cmp rsi, 4
    jne invalid
poll_length:
    movabs rax, 8000000000
    cmp rdx, rax
    ja invalid
    mov dword ptr [r15 + POLLFD], edi
    mov word ptr [r15 + POLLFD + 4], si
    mov word ptr [r15 + POLLFD + 6], 0
    mov rax, rdx
    xor edx, edx
    mov ecx, 1000000000
    div rcx
    mov qword ptr [r15 + WAIT_TIMESPEC], rax
    mov qword ptr [r15 + WAIT_TIMESPEC + 8], rdx
    lea rdi, [r15 + POLLFD]
    mov esi, 1
    lea rdx, [r15 + WAIT_TIMESPEC]
    xor r10d, r10d
    mov eax, 271                   /* ppoll with relative duration, no signal mask */
    jmp call_os
socket_error:
    mov esi, 1                     /* SOL_SOCKET */
    mov edx, 4                     /* SO_ERROR */
    lea r10, [r15 + SOCK_ERROR]
    lea r8, [r15 + SOCK_ERROR + 8]
    mov qword ptr [r10], 0
    mov dword ptr [r8], 4
    mov eax, 55
    syscall
    cmp dword ptr [r15 + SOCK_ERROR + 8], 4
    je effect_result
    mov rax, -22
    jmp effect_result
call_os:
    xor r8d, r8d
    xor r9d, r9d
    syscall
    jmp effect_result

/* The helper selects all policy in HIA. This edge only admits its fixed
 * session directory, opened archive fds, final fd, and syscall buffers. */
durability_begin:
    cmp byte ptr [rip + durability_active], 0
    jne invalid
    cmp qword ptr [r15], 17
    jne invalid
    cmp qword ptr [r15 + D_PHASE], 0
    jne invalid
    mov byte ptr [rip + durability_active], 1
    jmp advance
advance_durability:
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r14
    mov ecx, 64
    mov r8, r15
    mov r9d, WORK
    call durability_image
    cmp eax, 16
    je effect
    cmp eax, 2
    je durability_finished
    test eax, eax
    jne invalid
durability_finished:
    mov byte ptr [rip + durability_active], 0
    jmp effect_result
durability_effect:
    cmp byte ptr [rip + durability_active], 1
    jne invalid
    cmp rdi, 4
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp qword ptr [r14], 34
    je durability_open_log
    cmp qword ptr [r14], 32
    je durability_name_log
    cmp qword ptr [r14], 30
    je durability_sync
    cmp qword ptr [r14], 33
    je durability_close_log
    cmp qword ptr [r14], 31
    jne invalid
    cmp rsi, POST
    jne invalid
    cmp rdi, [r15 + D_OUT_FD]
    je durability_stat_ready
    cmp rdi, [r15 + D_ERR_FD]
    jne invalid
durability_stat_ready:
    add rsi, r15
    mov eax, 5
    jmp call_os
durability_log_path:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, STDOUT_NAME
    je durability_log_path_ready
    cmp rsi, STDERR_NAME
    jne invalid
durability_log_path_ready:
    add rsi, r15
    ret
durability_open_log:
    call durability_log_path
    mov edx, 657408                /* RDONLY|NONBLOCK|NOFOLLOW|CLOEXEC */
    xor r10d, r10d
    mov eax, 257
    jmp call_os
durability_name_log:
    call durability_log_path
    cmp rdx, POST
    jne invalid
    add rdx, r15
    mov r10d, 256
    mov eax, 262
    jmp call_os
durability_sync:
    cmp rdi, [r15 + D_FD]
    jne invalid
    cmp rdi, [r15 + 32]
    je durability_sync_ready
    cmp rdi, [r15 + 48]
    je durability_sync_ready
    cmp rdi, [r15 + D_OUT_FD]
    je durability_sync_ready
    cmp rdi, [r15 + D_ERR_FD]
    jne invalid
durability_sync_ready:
    mov eax, 74
    jmp call_os
durability_close_log:
    cmp rdi, [r15 + D_FD]
    jne invalid
    cmp rdi, [r15 + 24]
    je invalid
    cmp rdi, [r15 + 32]
    je invalid
    cmp rdi, [r15 + 48]
    je invalid
    mov eax, 3
    jmp call_os

effect_result:
    mov [r15 + 8], rax
    jmp advance
write_all:
    test rdx, rdx
    jz written
    mov eax, 1
    mov edi, 1
    syscall
    cmp rax, -4
    je write_all
    test rax, rax
    jle invalid
    add rsi, rax
    sub rdx, rax
    jmp write_all
written:
    ret
invalid:
    mov edi, 64
finish:
    mov eax, 60
    syscall
    ud2

.section .rodata
fixed_directory: .asciz "/proc/self/fd/4"
fixed_address:
    .short 1
    .asciz "/proc/self/fd/4/control.sock"
fixed_address_end:
wire_status: .ascii "{\"op\": \"status\"}"
wire_status_end:
wire_close: .ascii "{\"op\":\"close\"}"
wire_close_end:
wire_write_prefix: .ascii "{\"op\":\"write\",\"data_base64\":\""
proc_root_name: .asciz "/proc"
proc_boot_name: .asciz "sys/kernel/random/boot_id"
proc_stat_name: .asciz "stat"
proc_status_name: .asciz "status"

.section .text.status,"ax",@progbits
.p2align 4
status_image:
    .incbin "status.bin"
.section .text.durability,"ax",@progbits
.p2align 4
durability_image:
    .incbin "durability.bin"
.section .text.json,"ax",@progbits
.p2align 4
json_image:
    .incbin "json.bin"
.section .text.sha,"ax",@progbits
.p2align 4
sha_image:
    .incbin "sha.bin"
.section .text.codec,"ax",@progbits
.p2align 4
codec_image:
    .incbin "codec.bin"
.bss
.p2align 4
request: .skip ENCODED_HEADER+128+ENCODED_CAP
trailing: .skip 1
.p2align 4
action: .skip 64
work: .skip WORK
.p2align 4
json_work: .skip JSON_WORK
.p2align 4
sha_work: .skip SHA_WORK
.p2align 2
proc_root_fd: .skip 4
pid_fd: .skip 4
list_dirfd: .skip 4
list_socket_root: .skip 4
durability_active: .skip 1
.section .note.GNU-stack,"",@progbits
