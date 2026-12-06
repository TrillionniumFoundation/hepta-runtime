	.file	"pool_postspawn_native_bridge.c"
	.text
	.p2align 4
	.type	ps_valid, @function
ps_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L1
	cmpq	(%rdi), %rdi
	je	.L16
.L1:
	ret
	.p2align 4,,10
	.p2align 3
.L16:
	movabsq	$3554272849668621128, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L1
	cmpq	%rdi, 24(%rdi)
	jne	.L1
	cmpq	$0, 216(%rdi)
	je	.L1
	cmpq	$1, 320(%rdi)
	jne	.L1
	cmpq	$0, 208(%rdi)
	je	.L1
	cmpq	$0, 224(%rdi)
	je	.L1
	cmpq	$0, 232(%rdi)
	je	.L1
	movq	240(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L1
	xorl	%eax, %eax
	cmpq	$0, (%rdx)
	setne	%al
	ret
	.size	ps_valid, .-ps_valid
	.p2align 4
	.type	ps_identity_frame, @function
ps_identity_frame:
	addq	$-128, %rsi
	testq	%rdi, %rdi
	je	.L33
	movabsq	$9223372036854775679, %rax
	cmpq	%rsi, %rax
	jb	.L33
	movabsq	$3544386036715966536, %rdx
	xorl	%eax, %eax
	cmpq	%rdx, (%rdi)
	jne	.L17
	movq	8(%rdi), %rdx
	cmpq	$1, %rdx
	ja	.L17
	movq	16(%rdi), %rcx
	cmpq	$8, %rcx
	ja	.L17
	movq	24(%rdi), %r9
	cmpq	$4095, %r9
	ja	.L17
	cmpl	$1, 44(%rdi)
	jnb	.L17
	leaq	80(%rdi), %rax
	leaq	128(%rdi), %r8
.L19:
	cmpq	$0, (%rax)
	jne	.L33
	addq	$8, %rax
	cmpq	%r8, %rax
	jne	.L19
	movq	64(%rdi), %r8
	xorl	%eax, %eax
	cmpq	%r8, %rsi
	jb	.L17
	subq	%r8, %rsi
	cmpq	72(%rdi), %rsi
	jne	.L17
	testq	%rdx, %rdx
	je	.L36
	testq	%rcx, %rcx
	sete	%dl
	testq	%r8, %r8
	setne	%r8b
	orb	%r8b, %dl
	jne	.L33
	testq	%rsi, %rsi
	je	.L33
	cmpq	$1, %rcx
	sete	%cl
	testq	%r9, %r9
	setne	%dl
	cmpb	%dl, %cl
	jne	.L17
	leaq	32(%rdi), %rax
	addq	$64, %rdi
.L21:
	cmpq	$0, (%rax)
	jne	.L33
	addq	$8, %rax
	cmpq	%rdi, %rax
	jne	.L21
	movl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L33:
	xorl	%eax, %eax
.L17:
	ret
.L36:
	orq	%rcx, %r9
	xorl	%eax, %eax
	orq	%rsi, %r9
	sete	%al
	ret
	.size	ps_identity_frame, .-ps_identity_frame
	.p2align 4
	.type	ps_owned_result, @function
ps_owned_result:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L37
	cmpq	96(%rdi), %rdi
	jne	.L37
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L37
	movq	64(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L37
	testl	$4095, %edx
	jne	.L37
	movq	80(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L37
	testl	$4095, %ecx
	jne	.L37
	movq	%rcx, %rsi
	addq	%rdx, %rsi
	jc	.L37
	movq	88(%rdi), %rsi
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L37
	subq	$4096, %rcx
	movq	72(%rdi), %r8
	subq	%rsi, %rcx
	addq	%rcx, %rdx
	cmpq	%rdx, %r8
	jne	.L37
	cmpq	(%rdi), %r8
	jne	.L37
	xorl	%eax, %eax
	cmpq	8(%rdi), %rsi
	setnb	%al
	ret
	.p2align 4,,10
	.p2align 3
.L37:
	ret
	.size	ps_owned_result, .-ps_owned_result
	.p2align 4
	.type	ps_drop, @function
ps_drop:
	cmpq	$0, 376(%rdi)
	jne	.L62
	pushq	%rbx
	movq	%rdi, %rbx
	cmpq	$0, 328(%rdi)
	je	.L55
	movq	248(%rdi), %rdi
	movq	%rbx, %rsi
	call	*280(%rbx)
	testq	%rax, %rax
	jne	.L66
	movq	$0, 328(%rbx)
.L55:
	cmpq	$0, 336(%rbx)
	je	.L58
	movq	240(%rbx), %rax
	movq	%rbx, %rsi
	movq	(%rax), %rdi
	call	*24(%rax)
	testq	%rax, %rax
	jne	.L67
	movq	$0, 336(%rbx)
	movq	$0, 344(%rbx)
.L58:
	movq	$1, 376(%rbx)
	xorl	%eax, %eax
.L53:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L67:
	movl	$4294967292, %edx
	cmpq	%rdx, %rax
	je	.L53
	subq	$3, %rdx
	cmpq	%rdx, %rax
	je	.L53
.L60:
	movl	$4294967295, %eax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L62:
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L66:
	movl	$4294967289, %edx
	cmpq	%rdx, %rax
	je	.L53
	addq	$3, %rdx
	cmpq	%rdx, %rax
	jne	.L60
	jmp	.L53
	.size	ps_drop, .-ps_drop
	.p2align 4
	.type	ps_map_grow, @function
ps_map_grow:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L76
	movq	$-12288, %rax
	movq	%rsi, %r12
	cmpq	%rax, %rdx
	cmova	%rax, %rdx
	cmpq	%rsi, %rdx
	jb	.L76
	leaq	4095(%rsi), %rbp
	movq	%rdi, %rbx
	xorl	%edi, %edi
	xorl	%r9d, %r9d
	andq	$-4096, %rbp
	movl	$34, %r10d
	movl	$9, %eax
	movq	%rdi, %rdx
	leaq	8192(%rbp), %r15
	movq	$-1, %r8
	movq	%r15, %rsi
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L68
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbp, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L90
	movq	8(%rbx), %rcx
	subq	%r12, %rbp
	leaq	4096(%r13,%rbp), %rbp
	testq	%rcx, %rcx
	je	.L71
	movq	24(%rbx), %rsi
	testq	%rsi, %rsi
	je	.L71
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L72:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, 0(%rbp,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L72
.L71:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L73
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L73:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L74:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L74
	movq	%r13, (%rbx)
	xorl	%r14d, %r14d
	movq	%rbp, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%r12, 24(%rbx)
.L68:
	popq	%rbx
	movq	%r14, %rax
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L90:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	-8(%rsp), %r14
	popq	%rbx
	popq	%rbp
	popq	%r12
	movq	%r14, %rax
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L76:
	movq	$-22, %r14
	jmp	.L68
	.size	ps_map_grow, .-ps_map_grow
	.p2align 4
	.type	ps_action, @function
ps_action:
	movq	104(%rdi), %rsi
	cmpq	$383, %rsi
	ja	.L92
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L92:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$328, %rsp
	movq	88(%rdi), %r8
	leaq	192(%rsp), %rax
	leaq	256(%r8), %rdx
	movq	%rax, %r14
.L94:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	leaq	320(%rsp), %rcx
	cmpq	%rax, %rcx
	jne	.L94
	movabsq	$3544430021593485384, %rax
	cmpq	%rax, 192(%rsp)
	jne	.L105
	cmpq	$0, 200(%rsp)
	je	.L105
	movq	208(%rsp), %rdx
	leaq	-1(%rdx), %r9
	cmpq	$15, %r9
	ja	.L105
	movq	224(%rsp), %rax
	orq	232(%rsp), %rax
	orq	272(%rsp), %rax
	orq	280(%rsp), %rax
	orq	288(%rsp), %rax
	orq	296(%rsp), %rax
	orq	304(%rsp), %rax
	orq	312(%rsp), %rax
	movq	%rax, %r15
	jne	.L105
	movq	240(%rsp), %r11
	cmpq	%r11, %rsi
	jb	.L105
	movq	248(%rsp), %r10
	subq	%r11, %rsi
	cmpq	%r10, %rsi
	jb	.L105
	movq	%rdi, %rbx
	pxor	%xmm0, %xmm0
	movq	%rdi, %rbp
	movl	$14, %ecx
	movq	240(%rdi), %r13
	leaq	80(%rsp), %rdi
	movaps	%xmm0, 48(%rsp)
	movq	%rdi, 8(%rsp)
	rep stosq
	movaps	%xmm0, 64(%rsp)
	movq	$0, 352(%rbx)
	cmpq	$1, %r9
	jbe	.L166
	cmpq	$4, %rdx
	je	.L166
	cmpq	$3, %rdx
	je	.L208
	cmpq	$5, %rdx
	je	.L209
	cmpq	$6, %rdx
	je	.L210
	leaq	-7(%rdx), %rax
	cmpq	$3, %rax
	ja	.L113
	movq	%r10, %rax
	orq	%r11, %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	movq	328(%rbx), %rax
	testq	%rax, %rax
	je	.L105
	cmpq	$0, 344(%rbx)
	jne	.L105
	movq	216(%rsp), %rbx
	movq	%rbx, %r12
	cmpq	$10, %rdx
	je	.L114
	testq	%rbx, %rbx
	jne	.L105
	movq	248(%rbp), %rdi
	cmpq	$7, %rdx
	je	.L211
	cmpq	$8, %rdx
	jne	.L212
	movq	%rbp, %rsi
	call	*296(%rbp)
	movq	%rax, %rcx
.L120:
	cmpq	$1, %rcx
	ja	.L105
.L102:
	movq	88(%rbp), %rdx
	leaq	256(%rdx), %rax
.L154:
	movzbl	(%r14), %esi
	cmpb	%sil, (%rax)
	jne	.L136
	leaq	1(%r14), %rbx
	leaq	320(%rsp), %rsi
	addq	$1, %rax
	movq	%rbx, %r14
	cmpq	%rbx, %rsi
	jne	.L154
	movabsq	$3544404732826046536, %rax
	movq	%rax, 256(%rdx)
	movq	88(%rbp), %rax
	movq	%rcx, 336(%rax)
	movq	88(%rbp), %rax
	movq	%r12, 344(%rax)
	cmpq	$0, 144(%rsp)
	je	.L162
	movq	8(%rsp), %rdi
	call	runtime_pool_process_identity_result_free_native@PLT
	jmp	.L91
	.p2align 4,,10
	.p2align 3
.L166:
	movq	%r10, %rax
	orq	%r11, %rax
	orq	216(%rsp), %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	movq	%rax, %r12
	jne	.L105
	cmpq	$1, %rdx
	je	.L213
	cmpq	$2, %rdx
	je	.L214
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$107, %eax
	movq	%r12, %rdi
	movq	%r12, %rsi
	movq	%r12, %rdx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	cmpq	$4, 208(%rsp)
	jne	.L164
	movl	$4294967295, %eax
.L101:
	cmpq	%rcx, %rax
	jnb	.L102
.L105:
	movl	$4294967295, %eax
.L91:
	addq	$328, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L208:
	movq	%r10, %rdx
	orq	%r11, %rdx
	orq	216(%rsp), %rdx
	jne	.L105
	cmpq	$672, 256(%rsp)
	jne	.L105
	movq	264(%rsp), %rax
	movq	%rax, %r12
	cmpq	$16, %rax
	jne	.L105
	leaq	32(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$228, %eax
	movl	$1, %edi
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L105
	movq	32(%rsp), %rax
	testq	%rax, %rax
	js	.L105
	movq	40(%rsp), %rsi
	cmpq	$999999999, %rsi
	ja	.L105
	movl	$1000000000, %edx
	movq	%rsi, %rdi
	leaq	48(%rsp), %r8
	mulq	%rdx
	sarq	$63, %rdi
	addq	%rsi, %rax
	adcq	%rdi, %rdx
	movq	%rax, 48(%rsp)
	movq	%rdx, 56(%rsp)
.L107:
	movq	256(%rsp), %rbx
	movq	%rbx, (%rsp)
	testq	%rbx, %rbx
	js	.L136
	movabsq	$9223372036854775807, %rax
	subq	%rbx, %rax
	cmpq	%r12, %rax
	jb	.L136
	xorl	%ecx, %ecx
.L163:
	movq	(%rsp), %rax
	leaq	(%rax,%r12), %rsi
	cmpq	%rsi, 104(%rbp)
	jb	.L150
.L152:
	testq	%r12, %r12
	je	.L102
	movq	(%rsp), %rdx
	xorl	%eax, %eax
	addq	88(%rbp), %rdx
.L153:
	movzbl	(%r8,%rax), %esi
	movb	%sil, (%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %r12
	jne	.L153
	jmp	.L102
.L222:
	movl	$4294967292, %eax
	cmpq	%rax, %rcx
	je	.L135
	subq	$3, %rax
	cmpq	%rax, %rcx
	je	.L135
.L136:
	movl	$4294967295, %ecx
.L135:
	cmpq	$0, 144(%rsp)
	je	.L156
	movq	8(%rsp), %rdi
	movq	%rcx, (%rsp)
	call	runtime_pool_process_identity_result_free_native@PLT
	movq	(%rsp), %rcx
.L156:
	movq	%rcx, %r15
.L162:
	movq	%r15, %rax
	jmp	.L91
.L210:
	movq	%r10, %rax
	orq	%r11, %rax
	orq	216(%rsp), %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$0, 328(%rbx)
	je	.L105
	movq	248(%rbx), %rdi
	movq	%rbx, %rsi
	call	*280(%rbx)
	testq	%rax, %rax
	jne	.L204
	xorl	%edx, %edx
	movq	%rdx, 328(%rbx)
.L110:
	xorl	%r12d, %r12d
	xorl	%ecx, %ecx
	jmp	.L102
.L209:
	movq	216(%rsp), %rdx
	leaq	-1(%rdx), %rax
	cmpq	$1, %rax
	seta	%al
	cmpq	$672, %r11
	setne	%cl
	orb	%cl, %al
	jne	.L105
	cmpq	$16, %r10
	jne	.L105
	movq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$0, 328(%rbx)
	jne	.L105
	cmpq	$0, 336(%rbx)
	jne	.L105
	cmpq	$0, 344(%rbx)
	jne	.L105
	movq	%rdx, (%rsp)
	movq	672(%r8), %rcx
	movq	%rbx, %rsi
	movq	248(%rbx), %rdi
	movq	680(%r8), %r8
	call	*272(%rbx)
	movq	(%rsp), %rdx
	testq	%rax, %rax
	jne	.L215
	movq	%rdx, 328(%rbx)
	jmp	.L110
.L113:
	movq	216(%rsp), %rax
	cmpq	$11, %rdx
	je	.L216
	cmpq	$12, %rdx
	je	.L217
	cmpq	$13, %rdx
	je	.L218
	cmpq	$14, %rdx
	je	.L219
	cmpq	$15, %rdx
	je	.L220
	cmpq	$16, %r10
	jne	.L105
	cmpq	$768, %r11
	jne	.L105
	movq	256(%rsp), %rbx
	movq	%rbx, (%rsp)
	cmpq	$4096, %rbx
	jne	.L105
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$0, 344(%rbp)
	je	.L105
	movq	328(%rbp), %rcx
	testq	%rcx, %rcx
	jne	.L105
	cmpq	$65535, 168(%rbp)
	jbe	.L138
.L141:
	cmpq	$4095, 200(%rbp)
	jbe	.L221
.L140:
	movq	168(%rbp), %rdx
	movq	152(%rbp), %rax
	leaq	768(%r8), %r13
	jmp	.L142
.L144:
	movb	$0, (%rax,%rcx)
	addq	$1, %rcx
.L142:
	cmpq	%rcx, %rdx
	jne	.L144
.L148:
	movq	224(%rbp), %rax
	movq	200(%rbp), %rcx
	movl	$16, %esi
	movq	%r13, %rdi
	movq	184(%rbp), %rdx
	movq	168(%rbp), %r9
	movq	152(%rbp), %r8
	call	*24(%rax)
	movq	%rax, %rcx
	movl	$4294967248, %eax
	cmpq	%rax, %rcx
	jne	.L145
	movq	184(%rbp), %rax
	movabsq	$3616443635283937096, %rbx
	cmpq	%rbx, (%rax)
	jne	.L136
	cmpq	$0, 24(%rax)
	jne	.L136
	movq	8(%rax), %rdx
	leaq	144(%rbp), %rdi
	cmpq	$1, %rdx
	je	.L147
	cmpq	$2, %rdx
	jne	.L136
	leaq	176(%rbp), %rdi
.L147:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L136
	testq	%rsi, %rsi
	js	.L136
	movabsq	$9223372036854775807, %rdx
	call	ps_map_grow
	testq	%rax, %rax
	je	.L148
	jmp	.L143
.L213:
	movq	248(%rbp), %rdi
	call	*256(%rbp)
	movq	%rax, %rcx
.L164:
	movl	$1, %eax
	jmp	.L101
.L214:
	movq	248(%rbp), %rdi
	call	*264(%rbp)
	movq	%rax, %rcx
	jmp	.L164
.L224:
	movabsq	$-4294967297, %rdx
	addq	$-2147483648, %rax
	cmpq	%rax, %rdx
	jnb	.L105
	cmpq	$0, 64(%rsp)
	jne	.L105
	movq	216(%rbx), %rdi
	movq	%rcx, 16(%rsp)
	call	runtime_pool_owned_child_postspawn_reaped_native@PLT
	movq	16(%rsp), %rcx
	testq	%rax, %rax
	je	.L130
.L204:
	movl	$4294967292, %edx
	cmpq	%rdx, %rax
	je	.L91
	subq	$3, %rdx
	cmpq	%rdx, %rax
	jne	.L105
	jmp	.L91
.L150:
	leaq	80(%rbp), %rdi
	movq	%rcx, 24(%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	%r8, 16(%rsp)
	call	ps_map_grow
	movq	16(%rsp), %r8
	movq	24(%rsp), %rcx
	testq	%rax, %rax
	je	.L152
.L143:
	movl	$4294967292, %ecx
	jmp	.L135
.L212:
	movq	%rbp, %rsi
	call	*304(%rbp)
	movq	%rax, %rcx
	jmp	.L120
.L211:
	movq	%rbp, %rsi
	call	*288(%rbp)
.L119:
	cmpq	$1, %rax
	ja	.L105
	testq	%rax, %rax
	je	.L157
.L123:
	xorl	%r12d, %r12d
	movl	$1, %ecx
	jmp	.L102
.L114:
	cmpq	$1, %rbx
	ja	.L105
	subq	$1, %rax
	jne	.L117
	testb	$1, %bl
	jne	.L105
.L117:
	movq	248(%rbp), %rdi
	movq	%r12, %rdx
	movq	%rbp, %rsi
	call	*312(%rbp)
	jmp	.L119
.L215:
	movl	$4294967289, %edx
	cmpq	%rdx, %rax
	je	.L91
	addq	$3, %rdx
	cmpq	%rdx, %rax
	jne	.L105
	jmp	.L91
.L157:
	movq	$1, 352(%rbp)
	jmp	.L110
.L145:
	leaq	-24(%rcx), %rax
	cmpq	$4072, %rax
	ja	.L136
	cmpq	%rcx, 200(%rbp)
	jb	.L136
	movq	184(%rbp), %r8
	movq	%rcx, %r12
	testq	%r8, %r8
	jne	.L163
	jmp	.L102
.L221:
	leaq	176(%rbp), %rdi
	movl	$4096, %esi
	movq	%rcx, 24(%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	%r8, 16(%rsp)
	call	ps_map_grow
	movq	16(%rsp), %r8
	movq	24(%rsp), %rcx
	testq	%rax, %rax
	je	.L140
	jmp	.L143
.L138:
	leaq	144(%rbp), %rdi
	movl	$65536, %esi
	movq	%rcx, 24(%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	%r8, 16(%rsp)
	call	ps_map_grow
	movq	16(%rsp), %r8
	movq	24(%rsp), %rcx
	testq	%rax, %rax
	je	.L141
	jmp	.L143
.L220:
	orq	%r10, %r11
	orq	%r11, %rax
	orq	264(%rsp), %rax
	jne	.L105
	movq	256(%rsp), %rax
	cmpq	$8191, %rax
	jbe	.L105
	cmpq	160(%r8), %rax
	jne	.L105
	cmpq	$0, 344(%rbx)
	je	.L105
	cmpq	$0, 328(%rbx)
	jne	.L105
	movq	224(%rbx), %rax
	movq	8(%rsp), %rcx
	movq	8(%r13), %rdx
	movq	232(%rbx), %rsi
	leaq	8(%rax), %rdi
	movq	%rax, (%rsp)
	call	runtime_pool_process_identity_native@PLT
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L222
	movq	8(%rsp), %rdi
	movq	%rax, 16(%rsp)
	call	ps_owned_result
	testl	%eax, %eax
	je	.L136
	movq	80(%rsp), %r8
	movq	88(%rsp), %rsi
	movq	88(%rsp), %r12
	movq	%r8, %rdi
	movq	%r8, (%rsp)
	call	ps_identity_frame
	movq	(%rsp), %r8
	movq	16(%rsp), %rcx
	testl	%eax, %eax
	je	.L136
	testq	%r8, %r8
	jne	.L107
	jmp	.L102
.L219:
	orq	%r10, %r11
	orq	%rax, %r11
	jne	.L105
	movq	256(%rsp), %rax
	movq	%rax, (%rsp)
	cmpq	$640, %rax
	jne	.L105
	movq	264(%rsp), %rax
	movq	%rax, %r12
	cmpq	$32, %rax
	jne	.L105
	movq	%rbx, %rsi
	cmpq	$0, 344(%rbx)
	je	.L105
	cmpq	$0, 336(%rbx)
	je	.L105
	cmpq	$0, 328(%rbx)
	jne	.L105
	movq	0(%r13), %rdi
	leaq	48(%rsp), %rdx
	call	*32(%r13)
	testq	%rax, %rax
	jne	.L204
	movq	48(%rsp), %rdx
	cmpq	$2, %rdx
	ja	.L105
	movq	72(%rsp), %rcx
	testq	%rcx, %rcx
	jne	.L105
	movq	56(%rsp), %rax
	testq	%rdx, %rdx
	je	.L223
	subq	$1, %rdx
	je	.L224
	testq	%rax, %rax
	jne	.L105
	movq	64(%rsp), %rax
	subq	$1, %rax
	cmpq	$4094, %rax
	ja	.L105
.L130:
	leaq	48(%rsp), %r8
	jmp	.L163
.L217:
	orq	%r10, %r11
	orq	%r11, %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$0, 336(%rbx)
	je	.L105
	cmpq	$0, 328(%rbx)
	jne	.L105
	movq	0(%r13), %rdi
	movq	%rbx, %rsi
	call	*24(%r13)
	testq	%rax, %rax
	jne	.L204
	xorl	%eax, %eax
	movq	%rax, 344(%rbx)
	movq	%rax, 336(%rbx)
	jmp	.L110
.L216:
	orq	%r10, %r11
	orq	%r11, %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$2, 328(%rbx)
	jne	.L105
	cmpq	$0, 344(%rbx)
	jne	.L105
	movq	$1, 336(%rbx)
	movq	0(%r13), %rdi
	movq	%rbx, %rsi
	call	*16(%r13)
	cmpq	$1, %rax
	ja	.L204
	testq	%rax, %rax
	jne	.L123
	movq	$1, 344(%rbx)
	jmp	.L110
.L218:
	orq	%r10, %r11
	orq	%r11, %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L105
	cmpq	$2, 328(%rbx)
	jne	.L105
	movq	344(%rbx), %rax
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L105
	movq	0(%r13), %rdi
	call	*56(%r13)
	movq	%rax, %rcx
	cmpq	$1, %rax
	jbe	.L102
	jmp	.L105
.L223:
	orq	64(%rsp), %rax
	je	.L130
	jmp	.L105
	.size	ps_action, .-ps_action
	.p2align 4
	.globl	runtime_pool_postspawn_new_native
	.type	runtime_pool_postspawn_new_native, @function
runtime_pool_postspawn_new_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$104, %rsp
	cmpq	$0, 192(%rsp)
	je	.L228
	movq	192(%rsp), %rax
	testq	%rsi, %rsi
	movq	%rcx, %r10
	movq	$0, (%rax)
	sete	%al
	testq	%rdx, %rdx
	sete	%cl
	orb	%cl, %al
	jne	.L228
	testq	%rdi, %rdi
	je	.L228
	cmpq	$0, (%rdx)
	je	.L228
	cmpq	$0, 8(%rdx)
	je	.L228
	cmpq	$0, 16(%rdx)
	je	.L228
	cmpq	$0, 24(%rdx)
	je	.L228
	cmpq	$0, 32(%rdx)
	je	.L228
	cmpq	$0, 40(%rdx)
	je	.L228
	cmpq	$0, 48(%rdx)
	je	.L228
	cmpq	$0, 56(%rdx)
	je	.L228
	cmpq	$0, 64(%rdx)
	je	.L228
	movq	%rdi, (%rsp)
	movq	%r10, %rdi
	movq	%r9, %rbx
	movq	%r9, %rbp
	movq	%r8, 16(%rsp)
	movq	%r8, %r14
	movq	%r10, %r13
	movq	%rsi, %r15
	movq	%rdx, 8(%rsp)
	movq	%rsi, %r12
	call	ps_owned_result
	testl	%eax, %eax
	je	.L228
	movq	8(%r10), %r10
	movq	0(%r13), %r11
	movq	%r10, %rsi
	movq	%r11, %rdi
	call	ps_identity_frame
	testl	%eax, %eax
	je	.L228
	cmpq	$0, 8(%r11)
	jne	.L228
	testq	%rbx, %rbx
	setne	%dl
	testq	%r14, %r14
	sete	%al
	testb	%al, %dl
	jne	.L228
	movabsq	$9223372036854775711, %rax
	cmpq	%r10, %rax
	jb	.L228
	subq	%r10, %rax
	cmpq	%rbx, %rax
	jb	.L228
	leaq	48(%rsp), %rcx
	leaq	40(%rsp), %rdx
	movq	%r15, %rdi
	movq	$0, 32(%rsp)
	leaq	32(%rsp), %rsi
	leaq	56(%rsp), %r8
	movq	$0, 40(%rsp)
	movq	$0, 48(%rsp)
	movq	$0, 56(%rsp)
	call	runtime_pool_owned_child_postspawn_loan_native@PLT
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L287
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 64(%rsp)
	movaps	%xmm0, 80(%rsp)
	cmpq	$0, 32(%rsp)
	je	.L252
	cmpq	$0, 40(%rsp)
	je	.L252
	cmpq	$0, 48(%rsp)
	je	.L252
	cmpq	$1, 56(%rsp)
	jbe	.L288
.L252:
	leaq	64(%rsp), %rax
	movl	$4294967295, %ebx
	movq	%rax, 24(%rsp)
.L230:
	movq	24(%rsp), %rax
.L247:
	movb	$0, (%rax)
	leaq	96(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rcx, %rax
	jne	.L247
	movq	%r12, %rdi
	call	runtime_pool_owned_child_postspawn_release_native@PLT
	testq	%rax, %rax
	je	.L225
	movl	$4294967292, %edx
	cmpq	%rdx, %rax
	je	.L253
	subq	$3, %rdx
	cmpq	%rdx, %rax
	jne	.L228
.L253:
	movq	%rax, %rbx
	jmp	.L225
	.p2align 4,,10
	.p2align 3
.L287:
	movl	$4294967289, %eax
	cmpq	%rax, %rbx
	je	.L225
	addq	$3, %rax
	cmpq	%rax, %rbx
	je	.L225
	.p2align 4
	.p2align 3
.L228:
	movl	$4294967295, %ebx
.L225:
	addq	$104, %rsp
	movq	%rbx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L288:
	leaq	64(%rsp), %rax
	movl	$400, %edx
	movl	$400, %esi
	movq	%rax, %rdi
	movq	%rax, 24(%rsp)
	call	ps_map_grow
	testq	%rax, %rax
	jne	.L286
	movq	72(%rsp), %r15
	movdqa	64(%rsp), %xmm0
	movabsq	$3554272849668621128, %rax
	movq	%rax, 8(%r15)
	movq	(%rsp), %rax
	movups	%xmm0, 16(%r15)
	movdqa	80(%rsp), %xmm0
	movq	%rax, 208(%r15)
	movq	32(%rsp), %rax
	movups	%xmm0, 32(%r15)
	movq	%rax, 224(%r15)
	movq	40(%rsp), %rax
	movq	%r15, (%r15)
	movq	%rax, 232(%r15)
	movq	48(%rsp), %rax
	movq	%r12, 216(%r15)
	movq	%rax, 240(%r15)
	movq	8(%rsp), %rax
	movdqu	(%rax), %xmm0
	movups	%xmm0, 248(%r15)
	movdqu	16(%rax), %xmm0
	movups	%xmm0, 264(%r15)
	movdqu	32(%rax), %xmm0
	movups	%xmm0, 280(%r15)
	movdqu	48(%rax), %xmm0
	movups	%xmm0, 296(%r15)
	movq	64(%rax), %rax
	movq	$1, 320(%r15)
	movq	%rax, 312(%r15)
	movq	8(%r13), %rax
	leaq	96(%rax,%rbp), %rsi
	leaq	48(%r15), %rax
	movq	%rsi, %rdx
	movq	%rax, %rdi
	movq	%rax, 8(%rsp)
	call	ps_map_grow
	leaq	112(%r15), %rcx
	movq	%rcx, (%rsp)
	testq	%rax, %rax
	jne	.L233
	movabsq	$9223372036854775807, %rdx
	movl	$4096, %esi
	movq	%rcx, %rdi
	call	ps_map_grow
	testq	%rax, %rax
	jne	.L233
	movabsq	$3544422325012090952, %rax
	movq	56(%r15), %rdx
	movq	%rax, (%rdx)
	movq	48(%rsp), %rax
	movq	8(%rax), %rax
	movq	%rax, 8(%rdx)
	movq	56(%rsp), %rax
	movq	%rax, 16(%rdx)
	movq	160(%rsp), %rax
	movq	%rax, 24(%rdx)
	movq	168(%rsp), %rax
	movq	%rax, 32(%rdx)
	movq	176(%rsp), %rax
	movq	%rax, 40(%rdx)
	movq	184(%rsp), %rax
	movq	%rax, 48(%rdx)
	movq	8(%r13), %rax
	movq	%rbp, 64(%rdx)
	movq	%rax, 56(%rdx)
	movq	8(%r13), %rsi
	testq	%rsi, %rsi
	je	.L238
	movq	0(%r13), %rdi
	xorl	%eax, %eax
.L237:
	movzbl	(%rdi,%rax), %ecx
	movb	%cl, 96(%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L237
.L238:
	testq	%rbp, %rbp
	je	.L236
	movq	16(%rsp), %rsi
	xorl	%eax, %eax
	addq	8(%r13), %rdx
.L240:
	movzbl	(%rsi,%rax), %ecx
	movb	%cl, 96(%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rbp
	jne	.L240
.L236:
	movq	48(%r15), %rax
	movq	64(%r15), %rcx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	%rax, 16(%rsp)
	leaq	4096(%rax), %rdi
	leaq	-8192(%rcx), %rsi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L233
	movq	192(%rsp), %rax
	movq	%r15, (%rax)
	jmp	.L225
.L233:
	movq	48(%r15), %rdi
	testq	%rdi, %rdi
	je	.L241
	movq	64(%r15), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L241:
	movq	8(%rsp), %rax
	leaq	80(%r15), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L242:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L242
	movq	112(%r15), %rdi
	testq	%rdi, %rdi
	je	.L243
	movq	128(%r15), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L243:
	movq	(%rsp), %rax
	leaq	144(%r15), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L244:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L244
.L286:
	movq	64(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L246
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	80(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L246:
	movl	$4294967292, %ebx
	jmp	.L230
	.size	runtime_pool_postspawn_new_native, .-runtime_pool_postspawn_new_native
	.p2align 4
	.globl	runtime_pool_postspawn_poll_native
	.type	runtime_pool_postspawn_poll_native, @function
runtime_pool_postspawn_poll_native:
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
	call	ps_valid
	movl	$4294967295, %edx
	testl	%eax, %eax
	je	.L289
	leaq	392(%rdi), %rcx
	xorl	%eax, %eax
	movl	$1, %esi
	lock cmpxchgl	%esi, (%rcx)
	jne	.L313
	cmpq	$0, 376(%rdi)
	jne	.L291
	cmpq	$0, 384(%rdi)
	jne	.L291
	cmpq	$0, 360(%rdi)
	jne	.L292
	movq	$0, 352(%rdi)
	movl	$4294967248, %ebp
	movl	$4294967280, %r12d
	movabsq	$3616443635283937096, %r13
	.p2align 4
	.p2align 3
.L293:
	movq	120(%rbx), %rdx
	movq	136(%rbx), %rcx
	movq	72(%rbx), %rsi
	movq	56(%rbx), %rdi
	movq	104(%rbx), %r9
	movq	88(%rbx), %r8
	call	*208(%rbx)
	movq	%rax, %rdx
	cmpq	%rbp, %rax
	je	.L347
	cmpq	%r12, %rax
	jne	.L300
	movq	%rbx, %rdi
	call	ps_action
	movq	%rax, %rdx
	testq	%rax, %rax
	je	.L293
	movl	$4294967263, %eax
	cmpq	%rax, %rdx
	je	.L310
.L295:
	cmpq	$0, 360(%rbx)
	jne	.L291
	movq	$1, 384(%rbx)
	.p2align 4
	.p2align 3
.L291:
	movl	$0, 392(%rbx)
.L289:
	addq	$8, %rsp
	movq	%rdx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
.L349:
	cmpq	$0, 328(%rbx)
	jne	.L343
	movl	$4294967295, %edx
	cmpq	$0, 336(%rbx)
	jne	.L295
	cmpq	$0, 344(%rbx)
	jne	.L295
	movq	136(%rbx), %rcx
	cmpq	$127, %rcx
	jbe	.L295
	movabsq	$3544423424523718728, %rax
	movq	120(%rbx), %r10
	cmpq	%rax, (%r10)
	jne	.L295
	movq	8(%r10), %r9
	cmpq	$1, %r9
	ja	.L343
	movq	16(%r10), %r8
	cmpq	$1, %r8
	ja	.L343
	movq	32(%r10), %rsi
	cmpq	$4, %rsi
	ja	.L343
	movq	40(%r10), %rax
	cmpq	$4095, %rax
	ja	.L343
	movq	64(%r10), %rdi
	cmpq	$8, %rdi
	ja	.L343
	cmpq	$0, 56(%r10)
	je	.L343
	movl	$72, %edx
.L304:
	cmpq	$0, (%r10,%rdx)
	jne	.L343
	addq	$8, %rdx
	cmpq	$128, %rdx
	jne	.L304
	movq	24(%r10), %rbp
	leaq	-128(%rcx), %rdx
	cmpq	%rbp, %rdx
	jb	.L343
	movq	48(%r10), %r12
	subq	%rbp, %rdx
	cmpq	%r12, %rdx
	jb	.L343
	testq	%r9, %r9
	jne	.L305
	orq	%rsi, %rax
	orq	%rdi, %rax
	orq	%r12, %rax
	jne	.L343
	testq	%rbp, %rbp
	jne	.L306
	subq	$1, %r8
	movl	$4294967295, %edx
	jne	.L295
.L307:
	movq	128(%rbx), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	112(%rbx), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L298
	leaq	128(%rbp,%r12), %rax
	movq	$1, 360(%rbx)
	movq	%rax, 368(%rbx)
	.p2align 4
	.p2align 3
.L292:
	movl	$128, %edx
	jmp	.L291
	.p2align 4,,10
	.p2align 3
.L347:
	movq	120(%rbx), %rax
	cmpq	%r13, (%rax)
	jne	.L343
	cmpq	$0, 24(%rax)
	jne	.L343
	movq	8(%rax), %rdx
	leaq	80(%rbx), %rdi
	cmpq	$1, %rdx
	je	.L297
	cmpq	$2, %rdx
	jne	.L343
	leaq	112(%rbx), %rdi
.L297:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L343
	testq	%rsi, %rsi
	js	.L343
	movabsq	$9223372036854775807, %rdx
	call	ps_map_grow
	testq	%rax, %rax
	je	.L293
.L298:
	movl	$4294967292, %edx
	jmp	.L295
.L348:
	cmpq	$0, 352(%rbx)
	je	.L343
	cmpq	$0, 328(%rbx)
	je	.L343
	cmpq	$0, 344(%rbx)
	je	.L310
	.p2align 4
	.p2align 3
.L343:
	movl	$4294967295, %edx
	jmp	.L295
	.p2align 4,,10
	.p2align 3
.L310:
	movl	$4294967263, %edx
	jmp	.L291
	.p2align 4,,10
	.p2align 3
.L300:
	movl	$4294967263, %eax
	cmpq	%rax, %rdx
	je	.L348
	cmpq	$128, %rdx
	je	.L349
	movl	$4294967292, %eax
	cmpq	%rax, %rdx
	je	.L295
	subq	$3, %rax
	cmpq	%rax, %rdx
	leaq	6(%rax), %rax
	cmovne	%rax, %rdx
	jmp	.L295
.L313:
	movl	$4294967289, %edx
	jmp	.L289
.L305:
	testq	%rsi, %rsi
	sete	%dl
	testq	%r12, %r12
	sete	%cl
	orb	%cl, %dl
	jne	.L343
	orq	%rbp, %r8
	jne	.L343
	cmpq	$3, %rsi
	je	.L350
	testq	%rdi, %rdi
	jne	.L343
	testq	%rax, %rax
	sete	%dl
	cmpq	$2, %rsi
	sete	%al
	cmpb	%al, %dl
	jne	.L307
	jmp	.L343
.L306:
	leaq	128(%r10), %rdi
	movq	%rbp, %rsi
	call	ps_identity_frame
	testl	%eax, %eax
	je	.L343
	cmpq	$0, 136(%r10)
	je	.L307
	jmp	.L343
.L350:
	testq	%rdi, %rdi
	je	.L343
	subq	$1, %rdi
	setne	%dl
	testq	%rax, %rax
	setne	%al
	cmpb	%al, %dl
	jne	.L307
	jmp	.L343
	.size	runtime_pool_postspawn_poll_native, .-runtime_pool_postspawn_poll_native
	.p2align 4
	.globl	runtime_pool_postspawn_result_native
	.type	runtime_pool_postspawn_result_native, @function
runtime_pool_postspawn_result_native:
	testq	%rsi, %rsi
	je	.L352
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L357
	movq	$0, (%rdx)
	testq	%rdi, %rdi
	je	.L357
	cmpq	(%rdi), %rdi
	je	.L364
.L357:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L352:
	testq	%rdx, %rdx
	je	.L357
	movq	$0, (%rdx)
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L364:
	movabsq	$3554272849668621128, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L357
	cmpq	24(%rdi), %rdi
	jne	.L357
	cmpq	$0, 216(%rdi)
	je	.L357
	cmpq	$1, 320(%rdi)
	jne	.L357
	cmpq	$0, 208(%rdi)
	je	.L357
	cmpq	$0, 224(%rdi)
	je	.L357
	cmpq	$0, 232(%rdi)
	je	.L357
	movq	240(%rdi), %rax
	testq	%rax, %rax
	je	.L357
	cmpq	$0, (%rax)
	je	.L357
	cmpq	$0, 360(%rdi)
	je	.L357
	cmpq	$0, 376(%rdi)
	jne	.L357
	cmpq	$0, 384(%rdi)
	jne	.L357
	movl	392(%rdi), %eax
	testl	%eax, %eax
	jne	.L357
	movq	120(%rdi), %rax
	movq	%rax, (%rsi)
	movq	368(%rdi), %rax
	movq	%rax, (%rdx)
	movl	$128, %eax
	ret
	.size	runtime_pool_postspawn_result_native, .-runtime_pool_postspawn_result_native
	.p2align 4
	.globl	runtime_pool_postspawn_drop_native
	.type	runtime_pool_postspawn_drop_native, @function
runtime_pool_postspawn_drop_native:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L382
	pushq	%rbx
	movq	%rdi, %rbx
	cmpq	(%rdi), %rdi
	je	.L385
.L365:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L385:
	movabsq	$3554272849668621128, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L365
	cmpq	24(%rdi), %rdi
	jne	.L365
	cmpq	$0, 216(%rdi)
	je	.L365
	cmpq	$1, 320(%rdi)
	jne	.L365
	cmpq	$0, 208(%rdi)
	je	.L365
	cmpq	$0, 224(%rdi)
	je	.L365
	cmpq	$0, 232(%rdi)
	je	.L365
	movq	240(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L365
	cmpq	$0, (%rdx)
	je	.L365
	leaq	392(%rdi), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L378
	call	ps_drop
	movl	$0, 392(%rbx)
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L382:
	ret
.L378:
	movl	$4294967289, %eax
	popq	%rbx
	ret
	.size	runtime_pool_postspawn_drop_native, .-runtime_pool_postspawn_drop_native
	.p2align 4
	.globl	runtime_pool_postspawn_free_native
	.type	runtime_pool_postspawn_free_native, @function
runtime_pool_postspawn_free_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
	call	ps_valid
	testl	%eax, %eax
	je	.L387
	leaq	392(%rdi), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L402
	call	ps_drop
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L455
	movq	216(%rbx), %rdi
	call	runtime_pool_owned_child_postspawn_release_native@PLT
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L456
	movq	48(%rbx), %rdi
	movq	16(%rbx), %r14
	movq	$0, 320(%rbx)
	movq	32(%rbx), %r15
	testq	%rdi, %rdi
	je	.L391
	movq	64(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%r12, %rdx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L391:
	leaq	48(%rbx), %rcx
	leaq	80(%rbx), %rbp
	.p2align 4
	.p2align 4
	.p2align 3
.L392:
	movb	$0, (%rcx)
	addq	$2, %rcx
	movb	$0, -1(%rcx)
	cmpq	%rbp, %rcx
	jne	.L392
	movq	80(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L393
	movq	96(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L393:
	leaq	112(%rbx), %r13
	movq	%r13, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L394
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%r13, %rbp
	je	.L453
	.p2align 5
	.p2align 4
	.p2align 3
.L394:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%r13, %rbp
	jne	.L394
.L453:
	movq	112(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L395
	movq	128(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L395:
	leaq	144(%rbx), %rbp
	movq	%rbp, %rax
	subq	%r13, %rax
	testb	$1, %al
	je	.L396
	movb	$0, 0(%r13)
	addq	$1, %r13
	cmpq	%rbp, %r13
	je	.L452
	.p2align 5
	.p2align 4
	.p2align 3
.L396:
	movb	$0, 0(%r13)
	addq	$2, %r13
	movb	$0, -1(%r13)
	cmpq	%rbp, %r13
	jne	.L396
.L452:
	movq	144(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L397
	movq	160(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L397:
	leaq	176(%rbx), %r13
	movq	%r13, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L398
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%rbp, %r13
	je	.L451
	.p2align 5
	.p2align 4
	.p2align 3
.L398:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%rbp, %r13
	jne	.L398
.L451:
	movq	176(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L399
	movq	192(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L399:
	addq	$208, %rbx
	movq	%rbx, %rax
	subq	%r13, %rax
	testb	$1, %al
	je	.L400
	movb	$0, 0(%r13)
	addq	$1, %r13
	cmpq	%r13, %rbx
	je	.L450
	.p2align 5
	.p2align 4
	.p2align 3
.L400:
	movb	$0, 0(%r13)
	addq	$2, %r13
	movb	$0, -1(%r13)
	cmpq	%r13, %rbx
	jne	.L400
.L450:
	movq	%r14, %rdi
	testq	%r14, %r14
	je	.L386
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r15, %rsi
#APP
# 37 "/home/qq/hia-pool-postspawn-20261206-2c241863-v1/native-inputs-v1/owned/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L386:
	addq	$8, %rsp
	movq	%r12, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L456:
	movl	$4294967292, %eax
	movl	$0, 392(%rbx)
	cmpq	%rax, %r12
	je	.L386
	subq	$3, %rax
	cmpq	%rax, %r12
	je	.L386
	.p2align 4
	.p2align 3
.L387:
	movl	$4294967295, %r12d
	jmp	.L386
	.p2align 4,,10
	.p2align 3
.L455:
	movl	$0, 392(%rbx)
	jmp	.L386
.L402:
	movl	$4294967289, %r12d
	jmp	.L386
	.size	runtime_pool_postspawn_free_native, .-runtime_pool_postspawn_free_native
	.section	.note.GNU-stack,"",@progbits
