	.file	"observation_legacy_status_helpers_native.c"
	.text
#APP
	.text
.global hia_legacy_helpers_metadata_call
.type hia_legacy_helpers_metadata_call,@function
hia_legacy_helpers_metadata_call:
jmp runtime_statx_metadata_native
.size hia_legacy_helpers_metadata_call,.-hia_legacy_helpers_metadata_call

#NO_APP
	.p2align 4
	.type	legacy_env_helpers_map_resize, @function
legacy_env_helpers_map_resize:
	cmpq	%rsi, 24(%rdi)
	jnb	.L21
	pushq	%r15
	pushq	%r14
	pushq	%r12
	pushq	%rbp
	movq	%rsi, %rbp
	pushq	%rbx
	cmpq	$-12288, %rsi
	ja	.L7
	leaq	4095(%rsi), %rax
	movq	%rdi, %rbx
	xorl	%edi, %edi
	xorl	%r9d, %r9d
	andq	$-4096, %rax
	movl	$34, %r10d
	movq	$-1, %r8
	movq	%rdi, %rdx
	leaq	8192(%rax), %rsi
	movq	%rax, %r14
	movl	$9, %eax
	movq	%rsi, %r15
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r12
	cmpq	$-4096, %rax
	ja	.L7
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%r14, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L26
	movq	8(%rbx), %rdx
	movq	%rdi, %r14
	testq	%rdx, %rdx
	je	.L11
	movq	24(%rbx), %rax
	testq	%rax, %rax
	je	.L11
	leaq	4096(%rax,%r12), %rcx
	subq	%r12, %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L12:
	movzbl	-4096(%rdx,%rdi), %eax
	addq	$1, %rdi
	movb	%al, -1(%rdi)
	cmpq	%rcx, %rdi
	jne	.L12
.L11:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L10
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L10:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L13:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L13
	movq	%r12, (%rbx)
	movl	$1, %eax
	movq	%r14, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%rbp, 24(%rbx)
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L26:
	movl	$11, %eax
	movq	%r12, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L7:
	popq	%rbx
	xorl	%eax, %eax
	popq	%rbp
	popq	%r12
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L21:
	movl	$1, %eax
	ret
	.size	legacy_env_helpers_map_resize, .-legacy_env_helpers_map_resize
	.p2align 4
	.type	legacy_env_helpers_run.part.0, @function
legacy_env_helpers_run.part.0:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	movq	%rdx, %r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$616, %rsp
	cmpq	$4, %rdx
	setne	23(%rsp)
	cmpq	$2, %rsi
	jne	.L160
	cmpb	$0, 23(%rsp)
	je	.L160
	leaq	(%rdx,%rdx,2), %rax
	movl	$1, %edx
	salq	$4, %rax
	leaq	104(%rdi,%rax), %rbx
	xorl	%eax, %eax
	movq	%rbx, 8(%rsp)
	lock cmpxchgl	%edx, (%rbx)
	jne	.L365
.L28:
	leaq	240(%rsp), %r12
	leaq	416(%rsp), %rbx
	movq	%r12, %rax
	.p2align 4
	.p2align 4
	.p2align 3
.L33:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbx, %rax
	jne	.L33
	leaq	112(%rsp), %r14
	movq	%r14, 40(%rsp)
	movq	%r14, %rax
	.p2align 4
	.p2align 4
	.p2align 3
.L34:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %r12
	jne	.L34
	movq	%rbx, %rax
.L35:
	movb	$0, (%rax)
	leaq	608(%rsp), %rdx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L35
	movq	8(%rsp), %rdx
	movq	%rsi, 248(%rsp)
	movabsq	$3544422303352965712, %rax
	movq	%rax, 240(%rsp)
	movq	%r13, 256(%rsp)
	testq	%rdx, %rdx
	je	.L36
	movq	8(%rdx), %rax
	movq	%rax, 264(%rsp)
	movq	16(%rdx), %rax
	movq	%rax, 272(%rsp)
	movq	24(%rdx), %rax
	movq	%rax, 280(%rsp)
	movq	32(%rdx), %rax
	movq	%rax, 288(%rsp)
	movq	40(%rdx), %rax
	movq	%rax, 296(%rsp)
.L36:
	movq	%r13, 32(%rsp)
	leaq	304(%rsp), %rdx
	movq	%rsi, 24(%rsp)
	movq	%r13, %rsi
	movq	%rdi, %r13
	movq	72(%rdi), %rdi
	movq	%rcx, 48(%rsp)
	movl	$112, %ecx
	call	runtime_observation_status_helpers_selected@PLT
	movq	%rax, %r15
	movl	$4294967295, %eax
	cmpq	%r15, %rax
	jb	.L50
	movq	584(%rsp), %rdi
	cmpq	$112, %r15
	jne	.L38
	movq	96(%r13), %rax
	cmpq	%rax, 384(%rsp)
	je	.L366
.L50:
	movq	584(%rsp), %rdi
	movl	$4294967295, %r15d
.L38:
	movq	$0, 584(%rsp)
	testq	%rdi, %rdi
	je	.L130
.L150:
	xorl	%edx, %edx
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rdx, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L130:
	movq	592(%rsp), %rdi
	movq	$0, 592(%rsp)
	testq	%rdi, %rdi
	je	.L139
	xorl	%edx, %edx
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rdx, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L139:
	movq	600(%rsp), %rdi
	movq	$0, 600(%rsp)
	testq	%rdi, %rdi
	jne	.L367
.L140:
	movq	416(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L141
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	432(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L141:
	leaq	32(%rbx), %r12
	movq	%rbx, %rax
	.p2align 4
	.p2align 4
	.p2align 3
.L142:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%r12, %rax
	jne	.L142
	movq	448(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L143
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	464(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L143:
	leaq	64(%rbx), %r13
	testb	$1, %r12b
	je	.L144
	movb	$0, (%r12)
	addq	$1, %r12
	cmpq	%r12, %r13
	je	.L336
	.p2align 5
	.p2align 4
	.p2align 3
.L144:
	movb	$0, (%r12)
	addq	$2, %r12
	movb	$0, -1(%r12)
	cmpq	%r12, %r13
	jne	.L144
.L336:
	movq	480(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L145
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	496(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L145:
	leaq	96(%rbx), %r12
	testb	$1, %r13b
	je	.L146
	movb	$0, 0(%r13)
	addq	$1, %r13
	cmpq	%r12, %r13
	je	.L335
	.p2align 5
	.p2align 4
	.p2align 3
.L146:
	movb	$0, 0(%r13)
	addq	$2, %r13
	movb	$0, -1(%r13)
	cmpq	%r12, %r13
	jne	.L146
.L335:
	movq	512(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L147
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	528(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L147:
	subq	$-128, %rbx
	testb	$1, %r12b
	je	.L148
	movb	$0, (%r12)
	addq	$1, %r12
	cmpq	%r12, %rbx
	je	.L334
	.p2align 5
	.p2align 4
	.p2align 3
.L148:
	movb	$0, (%r12)
	addq	$2, %r12
	movb	$0, -1(%r12)
	cmpq	%r12, %rbx
	jne	.L148
.L334:
	movq	8(%rsp), %rcx
	testq	%rcx, %rcx
	je	.L27
	xorl	%eax, %eax
	xchgl	(%rcx), %eax
	cmpl	$2, %eax
	je	.L368
.L27:
	addq	$616, %rsp
	movq	%r15, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L160:
	movq	$0, 8(%rsp)
	jmp	.L28
	.p2align 4,,10
	.p2align 3
.L367:
	xorl	%edx, %edx
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rdx, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L140
	.p2align 4,,10
	.p2align 3
.L368:
	movq	8(%rsp), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$1, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L27
	.p2align 4,,10
	.p2align 3
.L366:
	movl	$4096, %esi
	movq	%rbx, %rdi
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L47
	movq	440(%rsp), %r9
	movq	424(%rsp), %rbp
	movq	%r14, 56(%rsp)
	movq	%r12, %r15
	movq	%r9, %r14
.L42:
	movl	$128, %ecx
	movq	56(%rsp), %rdx
	movq	%r14, %r9
	movq	%rbp, %r8
	movl	$176, %esi
	movq	%r15, %rdi
	call	*48(%r13)
	movl	$4294967295, %ecx
	cmpq	%rax, %rcx
	jb	.L50
	subq	$47, %rcx
	cmpq	%rcx, %rax
	je	.L369
	movl	$4294967280, %ecx
	cmpq	%rcx, %rax
	jne	.L49
	cmpq	$367, %r14
	jbe	.L50
	movabsq	$3544404655332346448, %rax
	cmpq	%rax, 256(%rbp)
	jne	.L50
	movq	280(%rbp), %rcx
	cmpq	$1, %rcx
	ja	.L50
	cmpq	$0, 320(%rbp)
	jne	.L50
	cmpq	$0, 328(%rbp)
	jne	.L50
	cmpq	$0, 336(%rbp)
	jne	.L50
	cmpq	$0, 344(%rbp)
	jne	.L50
	cmpq	$0, 352(%rbp)
	jne	.L50
	movq	360(%rbp), %r12
	testq	%r12, %r12
	jne	.L50
	movq	288(%rbp), %rdx
	cmpq	%rdx, %r14
	jb	.L50
	movq	%r14, %rsi
	movq	296(%rbp), %rax
	subq	%rdx, %rsi
	cmpq	%rax, %rsi
	jb	.L50
	movq	304(%rbp), %rdi
	movq	%rdi, 80(%rsp)
	cmpq	%rdi, %r14
	jb	.L50
	movq	%r14, %rsi
	movq	312(%rbp), %r8
	subq	%rdi, %rsi
	cmpq	%r8, %rsi
	jb	.L50
	movq	264(%rbp), %rdi
	movq	544(%rsp), %rsi
	addq	%rbp, %rdx
	testq	%rcx, %rcx
	jne	.L52
	addq	$1, %rsi
	cmpq	%rdi, %rsi
	jne	.L50
	cmpq	$4, 272(%rbp)
	ja	.L50
	cmpq	$-1, %rax
	je	.L50
	leaq	1(%rax), %rsi
	leaq	448(%rsp), %rdi
	movq	%rdx, 64(%rsp)
	movq	%rcx, 72(%rsp)
	call	legacy_env_helpers_map_resize
	movq	64(%rsp), %rdx
	movq	72(%rsp), %rcx
	testl	%eax, %eax
	je	.L47
	movq	264(%rbp), %rsi
	movq	272(%rbp), %r14
	movq	296(%rbp), %rdi
	movq	456(%rsp), %r8
	movq	%rsi, 544(%rsp)
	movq	%r14, 552(%rsp)
	movq	%rdi, 560(%rsp)
	testq	%rdi, %rdi
	je	.L54
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L55:
	movzbl	(%rdx,%rax), %r9d
	movb	%r9b, (%r8,%rax)
	addq	$1, %rax
	cmpq	%rax, %rdi
	jne	.L55
	movb	$0, (%r8,%rdi)
	movq	$0, 576(%rsp)
	testq	%r14, %r14
	je	.L370
	cmpq	$1, %r14
	je	.L371
	cmpq	$2, %r14
	je	.L372
	cmpq	$3, %r14
	je	.L373
	cmpq	$16, %rdi
	jne	.L159
	cmpq	$4, %r14
	jne	.L159
	movabsq	$3544422247585499728, %rax
	cmpq	%rax, (%r8)
	jne	.L199
	cmpq	$4, 8(%r8)
	ja	.L199
	leaq	480(%rsp), %rdi
	movl	$112, %esi
	movq	%r8, 64(%rsp)
	call	legacy_env_helpers_map_resize
	movq	64(%rsp), %r8
	testl	%eax, %eax
	je	.L361
	movq	8(%r8), %rsi
	movq	72(%r13), %rdi
	movl	$112, %ecx
	movq	%r8, 64(%rsp)
	movq	488(%rsp), %r14
	movq	%r14, %rdx
	call	runtime_observation_status_helpers_acquire@PLT
	movq	544(%rsp), %rsi
	movq	64(%rsp), %r8
	movq	%rax, %rdx
	movl	$4294967295, %eax
	cmpq	%rdx, %rax
	jb	.L159
	cmpq	$112, %rdx
	je	.L374
.L115:
	movl	$4294901759, %edi
	movq	576(%rsp), %rcx
	cmpq	%rdx, %rdi
	cmovnb	%rax, %rdx
.L60:
	movq	%rdx, 568(%rsp)
	movq	312(%rbp), %r8
	movq	440(%rsp), %r14
	movq	424(%rsp), %rdx
.L118:
	movq	%rsi, 320(%rbp)
	movq	%rcx, 352(%rbp)
	cmpq	%rcx, %r8
	jnb	.L121
	movl	$4294967245, %eax
.L124:
	movq	%rax, 328(%rbp)
	movq	%rdx, %rbp
	jmp	.L42
.L47:
	movq	584(%rsp), %rdi
	movl	$4294967286, %r15d
	jmp	.L38
.L369:
	movabsq	$3616443635283937096, %rax
	cmpq	%rax, 112(%rsp)
	jne	.L50
	cmpq	$1, 120(%rsp)
	jne	.L50
	cmpq	$0, 136(%rsp)
	jne	.L50
	movq	128(%rsp), %rsi
	cmpq	%rsi, %r14
	jnb	.L50
	movq	%rbx, %rdi
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L47
	movq	440(%rsp), %r14
	movq	424(%rsp), %rbp
	jmp	.L42
.L52:
	cmpq	%rsi, %rdi
	jne	.L50
	movq	552(%rsp), %rcx
	cmpq	%rcx, 272(%rbp)
	jne	.L50
	movq	560(%rsp), %rcx
	cmpq	%rcx, %rax
	jne	.L50
	testq	%rcx, %rcx
	je	.L119
	movq	456(%rsp), %rdi
	xorl	%eax, %eax
	jmp	.L120
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L375:
	addq	$1, %rax
	cmpq	%rax, %rcx
	je	.L119
.L120:
	movzbl	(%rdi,%rax), %r11d
	cmpb	%r11b, (%rdx,%rax)
	je	.L375
	jmp	.L50
.L121:
	testq	%rcx, %rcx
	jne	.L123
.L126:
	movq	568(%rsp), %rax
	jmp	.L124
.L119:
	movq	576(%rsp), %rcx
	movq	%rbp, %rdx
	jmp	.L118
.L54:
	movb	$0, (%r8)
	movq	$0, 576(%rsp)
	cmpq	$1, %r14
	jbe	.L362
	cmpq	$2, %r14
	jne	.L159
.L199:
	xorl	%ecx, %ecx
.L362:
	movl	$4294967295, %edx
	jmp	.L60
.L159:
	movq	576(%rsp), %rcx
	movl	$4294967295, %edx
	jmp	.L60
.L123:
	movq	80(%rsp), %rax
	movq	488(%rsp), %rdi
	leaq	0(%rbp,%rax), %rsi
.L125:
	movzbl	(%rdi,%r12), %eax
	movb	%al, (%rsi,%r12)
	addq	$1, %r12
	cmpq	%rcx, %r12
	jne	.L125
	jmp	.L126
.L372:
	movl	$4294967295, %edx
	cmpq	$16, %rdi
	jne	.L60
	movabsq	$3544422299057998416, %rax
	cmpq	%rax, (%r8)
	jne	.L60
	movq	584(%rsp), %rax
	testq	%rax, %rax
	je	.L362
	subq	$1, %rax
	cmpq	%rax, 8(%r8)
	jne	.L362
	leaq	480(%rsp), %rdi
	movl	$224, %esi
	movq	%r8, 64(%rsp)
	call	legacy_env_helpers_map_resize
	movq	64(%rsp), %r8
	testl	%eax, %eax
	je	.L361
	movq	8(%r8), %rcx
	movq	88(%r13), %rsi
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movq	64(%r13), %rdi
	pushq	$224
	xorl	%r8d, %r8d
	pushq	496(%rsp)
	call	hia_legacy_helpers_metadata_call@PLT
	movq	560(%rsp), %rsi
	popq	%r11
	movq	%rax, %rdx
	shrq	$32, %rax
	popq	%r14
	jne	.L159
	cmpq	$224, %rdx
	je	.L376
	movl	$4294901759, %eax
	movq	576(%rsp), %rcx
	cmpq	%rdx, %rax
	jb	.L60
	jmp	.L362
	.p2align 4,,10
	.p2align 3
.L370:
	cmpq	$16, %rdi
	jbe	.L199
	movabsq	$3544422337712704080, %rax
	cmpq	%rax, (%r8)
	jne	.L199
	movq	8(%r8), %r10
	subq	$16, %rdi
	cmpq	%rdi, %r10
	jne	.L199
	xorl	%eax, %eax
.L61:
	movzbl	16(%r8,%rax), %edx
	testb	%dl, %dl
	je	.L362
	cmpb	$61, %dl
	je	.L362
	addq	$1, %rax
	cmpq	%r10, %rax
	jb	.L61
	movq	80(%r13), %rdi
	testq	%rdi, %rdi
	je	.L165
	movq	(%rdi), %rcx
	testq	%rcx, %rcx
	je	.L62
.L63:
	xorl	%eax, %eax
	jmp	.L69
.L377:
	cmpb	16(%r8,%rax), %dl
	jne	.L64
	addq	$1, %rax
	cmpq	%r10, %rax
	jnb	.L64
.L69:
	movzbl	(%rcx,%rax), %edx
	testb	%dl, %dl
	jne	.L377
.L64:
	cmpq	%r10, %rax
	je	.L378
.L66:
	movq	8(%rdi), %rcx
	addq	$8, %rdi
	testq	%rcx, %rcx
	jne	.L63
	leaq	480(%rsp), %rdi
	movl	$24, %esi
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	jne	.L379
.L361:
	movq	544(%rsp), %rsi
	movq	576(%rsp), %rcx
	movl	$4294967286, %edx
	jmp	.L60
.L378:
	cmpb	$61, (%rcx,%rax)
	jne	.L66
	leaq	1(%rcx,%rax), %rcx
	xorl	%r8d, %r8d
	cmpb	$0, (%rcx)
	jne	.L67
	jmp	.L62
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L70:
	cmpq	$-26, %r8
	je	.L167
.L67:
	movq	%r8, %r10
	addq	$1, %r8
	cmpb	$0, (%rcx,%r8)
	jne	.L70
	leaq	25(%r10), %rdx
	leaq	480(%rsp), %rdi
	movq	%rcx, 96(%rsp)
	movq	%rdx, %rsi
	movq	%r8, 88(%rsp)
	movq	%r10, 72(%rsp)
	movq	%rdx, 64(%rsp)
	call	legacy_env_helpers_map_resize
	movq	64(%rsp), %rdx
	movq	72(%rsp), %r10
	testl	%eax, %eax
	movq	88(%rsp), %r8
	movq	96(%rsp), %rcx
	je	.L361
	movq	488(%rsp), %rax
	movabsq	$3544423437224331856, %rsi
	movq	$1, 8(%rax)
	movq	%r8, 16(%rax)
	movq	%rsi, (%rax)
	leaq	1(%r10), %rsi
.L72:
	movzbl	(%rcx,%r14), %edi
	movb	%dil, 24(%rax,%r14)
	addq	$1, %r14
	cmpq	%rsi, %r14
	jne	.L72
.L151:
	movq	%rdx, 576(%rsp)
	movq	544(%rsp), %rsi
	movq	%rdx, %rcx
	jmp	.L60
.L373:
	cmpq	$15, %rdi
	jbe	.L159
	movabsq	$3544422277583161936, %rax
	cmpq	%rax, (%r8)
	jne	.L199
	subq	$16, %rdi
	cmpq	%rdi, 8(%r8)
	jne	.L199
	leaq	480(%rsp), %rdi
	movl	$32, %esi
	movq	%r8, 64(%rsp)
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L361
	leaq	512(%rsp), %rdi
	movl	$1088, %esi
	call	legacy_env_helpers_map_resize
	movq	64(%rsp), %r8
	testl	%eax, %eax
	je	.L361
	movq	8(%r8), %rsi
	leaq	16(%r8), %rdi
	movl	$32, %ecx
	movq	488(%rsp), %rdx
	movq	520(%rsp), %r8
	movl	$1088, %r9d
	call	*56(%r13)
	movq	544(%rsp), %rsi
	movq	%rax, %rdx
	movl	$4294967295, %eax
	cmpq	%rdx, %rax
	jb	.L159
	cmpq	$32, %rdx
	jne	.L115
	movq	$32, 576(%rsp)
	movl	$32, %ecx
	jmp	.L60
	.p2align 4,,10
	.p2align 3
.L371:
	cmpq	$63, %rdi
	jbe	.L362
	movabsq	$3544422324827802192, %rax
	cmpq	%rax, (%r8)
	jne	.L362
	movq	40(%r8), %rax
	subq	$64, %rdi
	movq	%rax, 72(%rsp)
	cmpq	%rdi, %rax
	jne	.L362
	cmpq	$0, 48(%r8)
	jne	.L362
	movq	56(%r8), %rcx
	testq	%rcx, %rcx
	jne	.L199
	movq	8(%r8), %rdi
	leaq	-1(%rdi), %rax
	movq	%rdi, 64(%rsp)
	cmpq	$7, %rax
	ja	.L362
	movq	24(%r8), %rdx
	cmpq	$2, %rdi
	jne	.L201
	cmpq	$1048577, %rdx
	ja	.L362
.L201:
	movq	16(%r8), %r14
	movq	32(%r8), %rcx
	cmpq	$2, 64(%rsp)
	je	.L380
	leaq	480(%rsp), %rdi
	movl	$24, %esi
	movq	%rcx, 104(%rsp)
	movq	%rdx, 96(%rsp)
	movq	%r8, 88(%rsp)
	call	legacy_env_helpers_map_resize
	movq	88(%rsp), %r8
	movq	96(%rsp), %rdx
	testl	%eax, %eax
	movq	104(%rsp), %rcx
	je	.L361
	cmpq	$1, 64(%rsp)
	je	.L381
	cmpq	$3, 64(%rsp)
	je	.L382
	cmpq	$4, 64(%rsp)
	je	.L383
	cmpq	$5, 64(%rsp)
	je	.L384
	cmpq	$6, 64(%rsp)
	je	.L385
	cmpq	$7, 64(%rsp)
	je	.L386
	movq	72(%rsp), %rax
	orq	%rdx, %rax
	orq	%rcx, %rax
	jne	.L77
	movq	584(%rsp), %rax
	testq	%rax, %rax
	je	.L94
	subq	$1, %rax
	cmpq	%rax, %r14
	je	.L387
.L94:
	movq	592(%rsp), %rax
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	xorl	%eax, %eax
	movq	%rax, 592(%rsp)
.L95:
	xorl	%edx, %edx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%r14, %rdi
	movq	%rdx, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L84:
	movq	488(%rsp), %rdx
	movq	544(%rsp), %rsi
	movabsq	$3544423424339429968, %rcx
	movq	$24, 576(%rsp)
	movq	%rax, 8(%rdx)
	xorl	%eax, %eax
	movq	%rcx, (%rdx)
	movl	$24, %ecx
	movq	%rax, 16(%rdx)
	movl	$24, %edx
	jmp	.L60
.L77:
	movq	544(%rsp), %rsi
	movq	576(%rsp), %rcx
	movl	$4294967295, %edx
	jmp	.L60
.L386:
	movq	592(%rsp), %rax
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	movq	72(%rsp), %rax
	orq	%rdx, %rax
	movq	%rax, %rdx
	orq	%rcx, %rdx
	jne	.L77
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$8, %eax
	movq	%r14, %rdi
	movq	%rdx, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L84
.L385:
	movq	592(%rsp), %rax
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	cmpq	$1033, %rdx
	setne	%al
	cmpq	$15, %rcx
	setne	%dl
	orb	%dl, %al
	jne	.L77
	cmpq	$0, 72(%rsp)
	jne	.L77
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$72, %eax
	movl	$1033, %esi
	movl	$15, %edx
	movq	%r14, %rdi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L84
.L384:
	movq	592(%rsp), %rax
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	orq	72(%rsp), %rcx
	jne	.L77
	cmpq	$320, %rdx
	jne	.L77
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$91, %eax
	movl	$320, %esi
	xorl	%edx, %edx
	movq	%r14, %rdi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L84
.L383:
	movq	592(%rsp), %rax
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	movq	72(%rsp), %r11
	cmpq	%rdx, %r11
	jne	.L77
	testq	%rcx, %rcx
	jne	.L77
	leaq	64(%r8), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %eax
	movq	%r14, %rdi
	movq	%r11, %rdx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L84
.L382:
	cmpq	$3, %r14
	jne	.L77
	movq	584(%rsp), %rax
	orq	592(%rsp), %rax
	orq	%rdx, %rax
	orq	%rcx, %rax
	jne	.L77
	cmpq	$0, 72(%rsp)
	je	.L77
	movq	560(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	leaq	64(%r8), %rdi
	movq	64(%rsp), %rsi
	movb	$0, (%r8,%rax)
	xorl	%r8d, %r8d
	movl	$319, %eax
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$2147483647, %rax
	ja	.L84
	leaq	1(%rax), %rdx
	movq	%rdx, 592(%rsp)
	jmp	.L84
.L381:
	cmpq	$526336, %r14
	jne	.L77
	movq	584(%rsp), %rax
	orq	592(%rsp), %rax
	orq	%rdx, %rax
	orq	%rcx, %rax
	jne	.L77
	leaq	64(%r8), %rsi
	xorl	%r10d, %r10d
	xorl	%r9d, %r9d
	movq	%r14, %rdx
	movq	560(%rsp), %rax
	movq	$-100, %rdi
	movb	$0, (%r8,%rax)
	xorl	%r8d, %r8d
	movl	$257, %eax
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$2147483647, %rax
	ja	.L84
	leaq	1(%rax), %rdx
	movq	%rdx, 584(%rsp)
	jmp	.L84
.L380:
	leaq	24(%rdx), %rsi
	leaq	480(%rsp), %rdi
	movq	%rcx, 88(%rsp)
	movq	%rdx, 64(%rsp)
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L361
	movq	584(%rsp), %rax
	movq	64(%rsp), %rdx
	testq	%rax, %rax
	je	.L77
	subq	$1, %rax
	cmpq	%rax, %r14
	jne	.L77
	movq	72(%rsp), %rax
	orq	88(%rsp), %rax
	movq	%rax, 64(%rsp)
	jne	.L77
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%r14, %rdi
	movq	488(%rsp), %rcx
	leaq	24(%rcx), %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	movq	544(%rsp), %rsi
	cmpq	$-4096, %rax
	ja	.L86
	movq	%rax, 64(%rsp)
	cmpq	%rax, %rdx
	jb	.L159
.L86:
	movq	488(%rsp), %rdx
	movabsq	$3544423424339429968, %rcx
	movq	%rax, 8(%rdx)
	movq	64(%rsp), %rax
	movq	%rcx, (%rdx)
	movq	%rax, 16(%rdx)
	leaq	24(%rax), %rdx
	movq	%rdx, 576(%rsp)
	movq	%rdx, %rcx
	jmp	.L60
.L376:
	movq	$224, 576(%rsp)
	movl	$224, %ecx
	jmp	.L60
.L387:
	xorl	%eax, %eax
	movq	%rax, 584(%rsp)
	jmp	.L95
.L167:
	xorl	%ecx, %ecx
	movl	$4294967286, %edx
	jmp	.L60
.L49:
	movq	%r15, %r12
	movq	584(%rsp), %rdi
	movq	%rax, %r15
	cmpq	$128, %rax
	je	.L388
	movl	$4294901759, %eax
	cmpq	%r15, %rax
	leaq	65536(%rax), %rax
	cmovnb	%rax, %r15
	jmp	.L38
.L388:
	movabsq	$3544386036649118288, %rax
	cmpq	%rax, 112(%rsp)
	jne	.L184
	movq	24(%rsp), %rax
	cmpq	120(%rsp), %rax
	jne	.L184
	movq	32(%rsp), %rax
	cmpq	128(%rsp), %rax
	jne	.L184
	movq	96(%r13), %rax
	cmpq	%rax, 192(%rsp)
	jne	.L184
	movq	224(%rsp), %rax
	orq	232(%rsp), %rax
	jne	.L184
	movq	200(%rsp), %rdx
	cmpq	$2, %rdx
	ja	.L184
	testq	%rdi, %rdi
	jne	.L128
	movq	168(%rsp), %rcx
	movq	592(%rsp), %rax
	cmpq	$2, %rcx
	je	.L389
	cmpq	$0, 600(%rsp)
	jne	.L197
	testq	%rax, %rax
	je	.L132
	cmpq	$1, %rdx
	jne	.L197
.L133:
	cmpq	$2, 24(%rsp)
	jne	.L197
	cmpq	$3, 32(%rsp)
	ja	.L197
	cmpq	$2, 144(%rsp)
	jne	.L197
	movq	8(%rsp), %rsi
	testq	%rsi, %rsi
	je	.L197
	cmpq	$0, 8(%rsi)
	jne	.L197
	subq	$1, %rdx
	movq	152(%rsp), %rsi
	je	.L390
	subq	$1, %rsi
	jne	.L197
	cmpq	$-1, 160(%rsp)
	jne	.L197
	orq	%rax, %rcx
	je	.L391
.L197:
	movl	$4294967295, %r15d
	jmp	.L130
	.p2align 4,,10
	.p2align 3
.L184:
	movl	$4294967295, %r15d
	jmp	.L38
.L389:
	cmpq	$1, 144(%rsp)
	jne	.L197
	cmpb	$0, 23(%rsp)
	jne	.L197
	movq	600(%rsp), %rcx
	testq	%rcx, %rcx
	je	.L197
	subq	$1, %rcx
	cmpq	%rcx, 160(%rsp)
	jne	.L197
	orq	%rax, %rdx
	jne	.L197
	xorl	%edi, %edi
	movq	%rdi, 600(%rsp)
.L136:
	movq	48(%rsp), %rax
	movq	40(%rsp), %rdx
.L137:
	movzbl	(%rdx), %ecx
	addq	$1, %rdx
	addq	$1, %rax
	movb	%cl, -1(%rax)
	cmpq	%r12, %rdx
	jne	.L137
	movq	$0, 584(%rsp)
	jmp	.L130
.L128:
	xorl	%esi, %esi
	movl	$4294967295, %r15d
	movq	%rsi, 584(%rsp)
	jmp	.L150
.L379:
	movq	488(%rsp), %rax
	xorl	%edx, %edx
	movabsq	$3544423437224331856, %rcx
	movq	%rdx, 8(%rax)
	movq	%rdx, 16(%rax)
	movl	$24, %edx
	movq	%rcx, (%rax)
	jmp	.L151
.L374:
	movq	$112, 576(%rsp)
	cmpq	$4, 8(%r8)
	je	.L392
.L116:
	movl	$112, %ecx
	jmp	.L60
.L165:
	xorl	%ecx, %ecx
.L62:
	leaq	480(%rsp), %rdi
	movl	$24, %esi
	movq	%rcx, 64(%rsp)
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L361
	cmpq	$0, 64(%rsp)
	movq	488(%rsp), %rax
	movabsq	$3544423437224331856, %rsi
	setne	%dl
	xorl	%ecx, %ecx
	movzbl	%dl, %edx
	movq	%rsi, (%rax)
	movq	%rdx, 8(%rax)
	movl	$24, %edx
	movq	%rcx, 16(%rax)
	jmp	.L151
.L392:
	movabsq	$3544386036665895504, %rax
	cmpq	%rax, (%r14)
	jne	.L116
	cmpq	$0, 24(%r14)
	jne	.L116
	cmpq	$2, 40(%r14)
	jne	.L116
	movq	32(%r14), %rax
	leaq	-3(%rax), %rcx
	cmpq	$2147483644, %rcx
	ja	.L116
	addq	$1, %rax
	movq	%rax, 600(%rsp)
	jmp	.L116
.L365:
	movq	%rdi, 24(%rsp)
	movq	8(%rsp), %rdi
	movq	%rsi, %r14
	movq	%rcx, %r15
	movl	$128, %ebp
	movl	$2, %edx
.L29:
	movl	$2, %eax
	xchgl	(%rdi), %eax
	testl	%eax, %eax
	je	.L337
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movq	%rbp, %rsi
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	setne	%sil
	cmpq	$-11, %rax
	setne	%cl
	testb	%cl, %sil
	je	.L29
	cmpq	$-4, %rax
	je	.L29
	movl	$4294967286, %r15d
	jmp	.L27
.L391:
	movq	8(%rsp), %rcx
	movq	176(%rsp), %rax
	xorl	%r8d, %r8d
	movq	%rax, 24(%rcx)
	movq	184(%rsp), %rax
	movq	%r8, 16(%rcx)
	movq	%rax, 32(%rcx)
	movq	136(%rsp), %rax
	movq	$2, 8(%rcx)
	movq	%rax, 40(%rcx)
	jmp	.L136
.L337:
	movq	24(%rsp), %rdi
	movq	%r14, %rsi
	movq	%r15, %rcx
	jmp	.L28
.L390:
	subq	$1, %rcx
	setne	%dl
	testq	%rsi, %rsi
	setne	%cl
	orb	%cl, %dl
	jne	.L197
	testq	%rax, %rax
	je	.L197
	movq	160(%rsp), %rdx
	subq	$1, %rax
	cmpq	%rax, %rdx
	jne	.L197
	movq	8(%rsp), %rcx
	movq	136(%rsp), %rax
	xorl	%r9d, %r9d
	xorl	%r10d, %r10d
	movq	%r10, 592(%rsp)
	movq	%rdx, 16(%rcx)
	movq	%r9, 24(%rcx)
	movq	%r9, 32(%rcx)
	movq	%rax, 40(%rcx)
	movq	$1, 8(%rcx)
	jmp	.L136
.L132:
	testq	%rdx, %rdx
	je	.L136
	jmp	.L133
	.size	legacy_env_helpers_run.part.0, .-legacy_env_helpers_run.part.0
	.p2align 4
	.globl	runtime_observation_legacy_helpers_new_native
	.type	runtime_observation_legacy_helpers_new_native, @function
runtime_observation_legacy_helpers_new_native:
	testq	%rdi, %rdi
	je	.L410
	cmpq	$0, (%rdi)
	je	.L410
	cmpq	$0, 8(%rdi)
	je	.L410
	cmpq	$0, 16(%rdi)
	je	.L410
	testq	%rsi, %rsi
	je	.L410
	testq	%rcx, %rcx
	je	.L410
	pushq	%r15
	movq	%rdx, %r15
	pushq	%r14
	movq	%rsi, %r14
	pushq	%rbp
	movq	%rcx, %rbp
	pushq	%rbx
	movq	%rdi, %rbx
	movq	%rcx, %rdi
	subq	$168, %rsp
	call	hia_runtime_statx_native_validate@PLT
	testl	%eax, %eax
	jne	.L396
	leaq	48(%rsp), %rdx
	movq	%rdx, %rax
.L397:
	movb	$0, (%rax)
	leaq	160(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rcx, %rax
	jne	.L397
	xorl	%esi, %esi
	movl	$112, %ecx
	movq	%r14, %rdi
	movq	%rdx, 8(%rsp)
	call	runtime_observation_status_helpers_selected@PLT
	cmpq	$112, %rax
	jne	.L396
	leaq	16(%rsp), %rdi
	movq	8(%rsp), %rdx
	movq	%rdi, %rax
	.p2align 4
	.p2align 4
	.p2align 3
.L398:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L398
	movl	$312, %esi
	call	legacy_env_helpers_map_resize
	testl	%eax, %eax
	je	.L396
	movq	24(%rsp), %rax
	movdqa	16(%rsp), %xmm0
	movabsq	$3544385972274481744, %rsi
	movups	%xmm0, 16(%rax)
	movdqa	32(%rsp), %xmm0
	movq	%rsi, (%rax)
	movq	%rax, 8(%rax)
	movups	%xmm0, 32(%rax)
	movdqu	(%rbx), %xmm0
	movups	%xmm0, 48(%rax)
	movq	16(%rbx), %rdx
	movq	%r14, 72(%rax)
	movq	%rdx, 64(%rax)
	movq	%r15, 80(%rax)
	movq	128(%rsp), %rdx
	movq	%rbp, 88(%rax)
	movq	%rdx, 96(%rax)
	addq	$168, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L396:
	addq	$168, %rsp
	xorl	%eax, %eax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L410:
	xorl	%eax, %eax
	ret
	.size	runtime_observation_legacy_helpers_new_native, .-runtime_observation_legacy_helpers_new_native
	.p2align 4
	.globl	runtime_observation_legacy_helpers_selected_native
	.type	runtime_observation_legacy_helpers_selected_native, @function
runtime_observation_legacy_helpers_selected_native:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L415
	movabsq	$3544385972274481744, %r8
	cmpq	%r8, (%rdi)
	je	.L427
.L413:
	ret
	.p2align 4,,10
	.p2align 3
.L427:
	cmpq	8(%rdi), %rdi
	jne	.L413
	cmpq	24(%rdi), %rdi
	jne	.L413
	cmpq	$312, 40(%rdi)
	jne	.L413
	cmpq	$0, 48(%rdi)
	je	.L413
	cmpq	$0, 56(%rdi)
	je	.L413
	cmpq	$0, 64(%rdi)
	je	.L413
	cmpq	$0, 72(%rdi)
	je	.L413
	cmpq	$0, 88(%rdi)
	je	.L425
	cmpq	$4, %rsi
	ja	.L425
	testq	%rdx, %rdx
	je	.L425
	cmpq	$127, %rcx
	jbe	.L426
	movq	%rdx, %rcx
	movq	%rsi, %rdx
	movl	$1, %esi
	jmp	legacy_env_helpers_run.part.0
	.p2align 4,,10
	.p2align 3
.L415:
	ret
	.p2align 4,,10
	.p2align 3
.L425:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L426:
	movl	$4294967294, %eax
	ret
	.size	runtime_observation_legacy_helpers_selected_native, .-runtime_observation_legacy_helpers_selected_native
	.p2align 4
	.globl	runtime_observation_legacy_helpers_acquire_native
	.type	runtime_observation_legacy_helpers_acquire_native, @function
runtime_observation_legacy_helpers_acquire_native:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L430
	movabsq	$3544385972274481744, %r8
	cmpq	%r8, (%rdi)
	je	.L442
.L428:
	ret
	.p2align 4,,10
	.p2align 3
.L442:
	cmpq	8(%rdi), %rdi
	jne	.L428
	cmpq	24(%rdi), %rdi
	jne	.L428
	cmpq	$312, 40(%rdi)
	jne	.L428
	cmpq	$0, 48(%rdi)
	je	.L428
	cmpq	$0, 56(%rdi)
	je	.L428
	cmpq	$0, 64(%rdi)
	je	.L428
	cmpq	$0, 72(%rdi)
	je	.L428
	cmpq	$0, 88(%rdi)
	je	.L440
	cmpq	$4, %rsi
	ja	.L440
	testq	%rdx, %rdx
	je	.L440
	cmpq	$127, %rcx
	jbe	.L441
	movq	%rdx, %rcx
	movq	%rsi, %rdx
	movl	$2, %esi
	jmp	legacy_env_helpers_run.part.0
	.p2align 4,,10
	.p2align 3
.L430:
	ret
	.p2align 4,,10
	.p2align 3
.L440:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L441:
	movl	$4294967294, %eax
	ret
	.size	runtime_observation_legacy_helpers_acquire_native, .-runtime_observation_legacy_helpers_acquire_native
	.p2align 4
	.globl	runtime_observation_legacy_helpers_free_native
	.type	runtime_observation_legacy_helpers_free_native, @function
runtime_observation_legacy_helpers_free_native:
	testq	%rdi, %rdi
	je	.L470
	movabsq	$3544385972274481744, %rax
	pushq	%r12
	pushq	%rbp
	movq	%rdi, %rbp
	pushq	%rbx
	cmpq	%rax, (%rdi)
	je	.L471
.L446:
	popq	%rbx
	movl	$4294967295, %eax
	popq	%rbp
	popq	%r12
	ret
	.p2align 4,,10
	.p2align 3
.L471:
	cmpq	%rdi, 8(%rdi)
	jne	.L446
	cmpq	24(%rdi), %rdi
	jne	.L446
	cmpq	$312, 40(%rdi)
	jne	.L446
	cmpq	$0, 48(%rdi)
	je	.L446
	cmpq	$0, 56(%rdi)
	je	.L446
	cmpq	$0, 64(%rdi)
	je	.L446
	cmpq	$0, 72(%rdi)
	je	.L446
	cmpq	$0, 88(%rdi)
	je	.L446
	leaq	104(%rdi), %rax
	leaq	296(%rdi), %rsi
	jmp	.L451
	.p2align 4,,10
	.p2align 3
.L447:
	testq	%rdx, %rdx
	je	.L472
	testq	%rcx, %rcx
	jne	.L446
	movq	24(%rax), %rdx
	leaq	-1(%rdx), %rcx
	cmpq	$6, %rcx
	ja	.L446
	cmpq	$1, 40(%rax)
	ja	.L446
	movq	32(%rax), %rcx
	cmpq	$6, %rdx
	je	.L473
	testq	%rcx, %rcx
	jne	.L446
.L448:
	addq	$48, %rax
	cmpq	%rsi, %rax
	je	.L474
.L451:
	movl	(%rax), %edx
	testl	%edx, %edx
	jne	.L446
	movl	4(%rax), %edx
	testl	%edx, %edx
	jne	.L446
	movq	8(%rax), %rdx
	cmpq	$2, %rdx
	ja	.L446
	movq	16(%rax), %rcx
	cmpq	$1, %rdx
	jne	.L447
	cmpq	$2147483647, %rcx
	ja	.L446
	cmpq	$0, 24(%rax)
	jne	.L446
	cmpq	$0, 32(%rax)
	jne	.L446
	cmpq	$1, 40(%rax)
	jne	.L446
	addq	$48, %rax
	cmpq	%rsi, %rax
	jne	.L451
.L474:
	leaq	112(%rbp), %rbx
	leaq	304(%rbp), %r12
.L453:
	cmpq	$1, (%rbx)
	jne	.L452
	xorl	%edx, %edx
	movq	8(%rbx), %rdi
	movq	$0, (%rbx)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rdx, %rsi
	movq	$0, 8(%rbx)
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L452:
	addq	$48, %rbx
	cmpq	%r12, %rbx
	jne	.L453
	movdqu	16(%rbp), %xmm0
	movq	$0, 0(%rbp)
	movq	%xmm0, %rdi
	movaps	%xmm0, -32(%rsp)
	movdqu	32(%rbp), %xmm0
	movaps	%xmm0, -16(%rsp)
	testq	%rdi, %rdi
	je	.L454
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	-16(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 53 "/home/qq/hia-rewrite-20261205-2c241863-legacy-status-native-v1/helper-source-v6/observation_legacy_status_helpers_native.c" 1
	syscall
# 0 "" 2
#NO_APP
.L454:
	leaq	-32(%rsp), %rax
.L455:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rsp, %rax
	jne	.L455
	popq	%rbx
	xorl	%eax, %eax
	popq	%rbp
	popq	%r12
	ret
	.p2align 4,,10
	.p2align 3
.L470:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L472:
	testq	%rcx, %rcx
	jne	.L446
	cmpq	$0, 24(%rax)
	jne	.L446
	cmpq	$0, 32(%rax)
	jne	.L446
	cmpq	$0, 40(%rax)
	je	.L448
	jmp	.L446
	.p2align 4,,10
	.p2align 3
.L473:
	subq	$1, %rcx
	cmpq	$4094, %rcx
	jbe	.L448
	jmp	.L446
	.size	runtime_observation_legacy_helpers_free_native, .-runtime_observation_legacy_helpers_free_native
	.section	.note.GNU-stack,"",@progbits
