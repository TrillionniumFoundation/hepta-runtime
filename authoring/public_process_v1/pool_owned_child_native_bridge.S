	.file	"pool_owned_child_native_bridge.c"
	.text
	.p2align 4
	.type	oc_valid, @function
oc_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L1
	cmpq	(%rdi), %rdi
	je	.L12
.L1:
	ret
	.p2align 4,,10
	.p2align 3
.L12:
	movabsq	$3553414062367851336, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L1
	cmpq	%rdi, 24(%rdi)
	jne	.L1
	cmpq	$0, 112(%rdi)
	je	.L1
	cmpq	$0, 120(%rdi)
	je	.L1
	cmpl	$1, 132(%rdi)
	jnb	.L1
	movl	$2147483648, %eax
	cmpq	208(%rdi), %rax
	setnb	%al
	movzbl	%al, %eax
	ret
	.size	oc_valid, .-oc_valid
	.p2align 4
	.type	oc_result_owned, @function
oc_result_owned:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L13
	cmpq	96(%rdi), %rdi
	jne	.L13
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L13
	movq	64(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L13
	testl	$4095, %edx
	jne	.L13
	movq	80(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L13
	testl	$4095, %ecx
	jne	.L13
	movq	%rcx, %rsi
	addq	%rdx, %rsi
	jc	.L13
	movq	88(%rdi), %rsi
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L13
	subq	$4096, %rcx
	movq	72(%rdi), %r8
	subq	%rsi, %rcx
	addq	%rcx, %rdx
	cmpq	%rdx, %r8
	jne	.L13
	cmpq	(%rdi), %r8
	jne	.L13
	xorl	%eax, %eax
	cmpq	8(%rdi), %rsi
	setnb	%al
	ret
	.p2align 4,,10
	.p2align 3
.L13:
	ret
	.size	oc_result_owned, .-oc_result_owned
	.p2align 4
	.type	oc_drop, @function
oc_drop:
	cmpq	$0, 256(%rdi)
	jne	.L38
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$16, %rsp
	movq	208(%rdi), %rdx
	cmpq	$0, 232(%rdi)
	je	.L31
	movq	%rdx, 8(%rsp)
	movq	120(%rdx), %rdi
	movq	%rbx, %rsi
	call	*200(%rdx)
	movq	8(%rsp), %rdx
	testq	%rax, %rax
	jne	.L43
	movq	$0, 232(%rbx)
.L31:
	cmpq	$0, 216(%rbx)
	jne	.L44
.L34:
	movq	$1, 256(%rbx)
	xorl	%eax, %eax
.L29:
	addq	$16, %rsp
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L44:
	movq	120(%rdx), %rdi
	movq	%rbx, %rsi
	call	*144(%rdx)
	testq	%rax, %rax
	jne	.L43
	movq	$0, 224(%rbx)
	movq	$0, 216(%rbx)
	jmp	.L34
	.p2align 4,,10
	.p2align 3
.L43:
	cmpq	$-4096, %rax
	ja	.L29
	addq	$16, %rsp
	movl	$4294967295, %eax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L38:
	xorl	%eax, %eax
	ret
	.size	oc_drop, .-oc_drop
	.p2align 4
	.type	oc_map_grow, @function
oc_map_grow:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L52
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L52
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
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L45
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbp, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L66
	movq	8(%rbx), %rcx
	subq	%r12, %rbp
	leaq	4096(%r13,%rbp), %rbp
	testq	%rcx, %rcx
	je	.L48
	movq	24(%rbx), %rsi
	testq	%rsi, %rsi
	je	.L48
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L49:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, 0(%rbp,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L49
.L48:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L50
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L50:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L51:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L51
	movq	%r13, (%rbx)
	xorl	%r14d, %r14d
	movq	%rbp, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%r12, 24(%rbx)
.L45:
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
.L66:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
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
.L52:
	movq	$-22, %r14
	jmp	.L45
	.size	oc_map_grow, .-oc_map_grow
	.p2align 4
	.type	oc_action, @function
oc_action:
	movq	104(%rdi), %rsi
	cmpq	$383, %rsi
	ja	.L68
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L68:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$312, %rsp
	movq	88(%rdi), %r8
	leaq	176(%rsp), %rax
	leaq	256(%r8), %rdx
	movq	%rax, %r14
.L70:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	leaq	304(%rsp), %rcx
	cmpq	%rax, %rcx
	jne	.L70
	movabsq	$3544386062385107016, %rax
	cmpq	%rax, 176(%rsp)
	jne	.L71
	cmpq	$0, 184(%rsp)
	je	.L71
	movq	192(%rsp), %r9
	leaq	-1(%r9), %rax
	cmpq	$14, %rax
	ja	.L71
	movq	216(%rsp), %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	orq	272(%rsp), %rax
	orq	280(%rsp), %rax
	orq	288(%rsp), %rax
	orq	296(%rsp), %rax
	movq	%rax, %rbp
	jne	.L71
	movq	224(%rsp), %r10
	cmpq	%r10, %rsi
	jb	.L71
	movq	232(%rsp), %rdx
	subq	%r10, %rsi
	cmpq	%rdx, %rsi
	jb	.L71
	pxor	%xmm0, %xmm0
	movq	%rdi, %rbx
	movq	%rdi, %r15
	movl	$14, %ecx
	movq	208(%rdi), %r11
	leaq	64(%rsp), %rdi
	movaps	%xmm0, 32(%rsp)
	movq	%rdi, %r13
	movaps	%xmm0, 48(%rsp)
	rep stosq
	cmpq	$1, %r9
	je	.L159
	cmpq	$2, %r9
	je	.L160
	leaq	-3(%r9), %rax
	cmpq	$1, %rax
	jbe	.L161
	cmpq	$5, %r9
	je	.L162
	leaq	-6(%r9), %rax
	cmpq	$1, %rax
	jbe	.L163
	cmpq	$8, %r9
	je	.L164
	cmpq	$9, %r9
	je	.L165
	cmpq	$10, %r9
	je	.L166
	cmpq	$11, %r9
	je	.L167
	movq	200(%rsp), %rax
	cmpq	$12, %r9
	je	.L168
	movq	208(%rsp), %rcx
	cmpq	$13, %r9
	je	.L169
	cmpq	$14, %r9
	je	.L170
	cmpq	$16, %rdx
	jne	.L71
	orq	%rax, %rcx
	orq	248(%rsp), %rcx
	movq	%rcx, %r12
	jne	.L71
	cmpq	$65535, 168(%rbx)
	jbe	.L102
.L105:
	cmpq	$4095, 200(%r15)
	jbe	.L171
.L104:
	leaq	(%r8,%r10), %rax
	movq	168(%r15), %rcx
	movq	152(%r15), %rdx
	movq	%rax, 8(%rsp)
	xorl	%eax, %eax
	jmp	.L107
.L109:
	movb	$0, (%rdx,%rax)
	addq	$1, %rax
.L107:
	cmpq	%rax, %rcx
	jne	.L109
.L113:
	movq	208(%r15), %rax
	movq	168(%r15), %r9
	movl	$16, %esi
	movq	200(%r15), %rcx
	movq	184(%r15), %rdx
	movq	152(%r15), %r8
	movq	8(%rsp), %rdi
	call	*104(%rax)
	movq	%rax, %r9
	movl	$4294967248, %eax
	cmpq	%rax, %r9
	jne	.L110
	movq	184(%r15), %rax
	movabsq	$3616443635283937096, %rbx
	cmpq	%rbx, (%rax)
	jne	.L129
	cmpq	$0, 24(%rax)
	jne	.L129
	movq	8(%rax), %rdx
	leaq	144(%r15), %rdi
	cmpq	$1, %rdx
	je	.L112
	cmpq	$2, %rdx
	jne	.L127
	leaq	176(%r15), %rdi
.L112:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L127
	testq	%rsi, %rsi
	js	.L127
	movabsq	$9223372036854775807, %rdx
	call	oc_map_grow
	testq	%rax, %rax
	je	.L113
	jmp	.L106
.L167:
	movq	208(%rsp), %rcx
	cmpq	$999999999, %rcx
	ja	.L71
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	movq	%rbx, %rsi
	cmpq	$0, 224(%rbx)
	je	.L71
	cmpq	$0, 232(%rbx)
	jne	.L71
	movq	$1, 232(%rbx)
	movq	120(%r11), %rdi
	movq	200(%rsp), %rdx
	call	*184(%r11)
	testq	%rax, %rax
	je	.L74
.L155:
	cmpq	$-4096, %rax
	ja	.L67
	.p2align 4
	.p2align 3
.L71:
	movl	$4294967295, %eax
.L67:
	addq	$312, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L159:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	movq	224(%rbx), %rax
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L71
	movq	%r9, 8(%rsp)
	movq	120(%r11), %rdi
	movq	%rbx, %rsi
	movq	$1, 216(%rbx)
	call	*136(%r11)
	cmpq	$1, %rax
	ja	.L71
	testq	%rax, %rax
	je	.L149
	movq	88(%rbx), %r8
	movq	8(%rsp), %r9
.L73:
	leaq	256(%r8), %rax
.L119:
	movzbl	(%r14), %esi
	cmpb	%sil, (%rax)
	jne	.L114
	leaq	1(%r14), %rbx
	leaq	304(%rsp), %rsi
	addq	$1, %rax
	movq	%rbx, %r14
	cmpq	%rbx, %rsi
	jne	.L119
	movabsq	$3544385963600859208, %rax
	movq	%rax, 256(%r8)
	movq	88(%r15), %rax
	movq	%r9, 336(%rax)
	movq	88(%r15), %rax
	movq	%r12, 344(%rax)
	cmpq	$0, 128(%rsp)
	je	.L123
	movq	%r13, %rdi
	call	runtime_pool_process_identity_result_free_native@PLT
	jmp	.L67
.L161:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	jne	.L71
	movq	248(%rsp), %rax
	movq	%rax, %r12
	cmpq	$32, %rax
	jne	.L71
	cmpq	$0, 224(%rbx)
	je	.L71
	leaq	32(%rsp), %r8
	movq	%r11, 8(%rsp)
	movq	120(%r11), %rdi
	movq	%rbx, %rsi
	movq	%r8, 16(%rsp)
	movq	%r8, %rdx
	cmpq	$3, %r9
	je	.L172
	call	*160(%r11)
	movq	16(%rsp), %r8
	movq	8(%rsp), %r11
.L79:
	testq	%rax, %rax
	jne	.L155
	movq	32(%rsp), %rcx
	cmpq	$2, %rcx
	ja	.L71
	movq	56(%rsp), %r9
	testq	%r9, %r9
	jne	.L71
	movq	40(%rsp), %rax
	testq	%rcx, %rcx
	je	.L173
	subq	$1, %rcx
	je	.L174
	testq	%rax, %rax
	jne	.L71
	movq	48(%rsp), %rax
	subq	$1, %rax
	cmpq	$4094, %rax
	ja	.L71
.L85:
	movq	240(%rsp), %rcx
	testq	%rcx, %rcx
	js	.L114
	movabsq	$9223372036854775807, %rdx
	movq	%rdx, %rax
	subq	%rcx, %rax
	cmpq	%r12, %rax
	jb	.L114
	leaq	(%rcx,%r12), %rsi
	cmpq	%rsi, 104(%r15)
	jb	.L115
.L117:
	testq	%r12, %r12
	je	.L158
	xorl	%eax, %eax
	addq	88(%r15), %rcx
.L118:
	movzbl	(%r8,%rax), %edx
	movb	%dl, (%rcx,%rax)
	addq	$1, %rax
	cmpq	%r12, %rax
	jne	.L118
	jmp	.L158
.L160:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	movq	%rbx, %rsi
	cmpq	$0, 224(%rbx)
	je	.L71
	cmpq	$0, 216(%rbx)
	je	.L71
	movq	120(%r11), %rdi
	call	*144(%r11)
	testq	%rax, %rax
	jne	.L155
	xorl	%edx, %edx
	movq	%rdx, 224(%rbx)
	movq	%rdx, 216(%rbx)
.L74:
	movq	88(%r15), %r8
	xorl	%r12d, %r12d
	xorl	%r9d, %r9d
	jmp	.L73
.L114:
	movl	$4294967295, %r9d
.L93:
	cmpq	$0, 128(%rsp)
	je	.L121
	movq	%r13, %rdi
	movq	%r9, 8(%rsp)
	call	runtime_pool_process_identity_result_free_native@PLT
	movq	8(%rsp), %r9
.L121:
	movq	%r9, %rbp
.L123:
	movq	%rbp, %rax
	jmp	.L67
.L164:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	cmpq	$8192, 240(%rsp)
	jne	.L71
	movq	232(%r11), %rax
	cmpq	$1, %rax
	ja	.L71
	testq	%rax, %rax
	je	.L74
	movq	56(%r11), %r8
	movq	216(%r11), %r12
	movl	$1, %r9d
.L91:
	testq	%r8, %r8
	jne	.L85
.L158:
	movq	88(%r15), %r8
	jmp	.L73
.L163:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	movq	%rax, %r12
	jne	.L71
	cmpq	$6, %r9
	je	.L175
	xorl	%r9d, %r9d
	cmpq	$0, 208(%r11)
	setne	%r9b
	jmp	.L73
.L162:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	movq	%rax, %r12
	jne	.L71
	cmpq	$0, 224(%rbx)
	je	.L71
	movq	120(%r11), %rdi
	movq	%rbx, %rsi
	call	*168(%r11)
	movq	88(%rbx), %r8
	movq	%rax, %r9
	jmp	.L73
.L102:
	leaq	144(%rbx), %rdi
	movl	$65536, %esi
	movq	%r8, 16(%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	%r10, 8(%rsp)
	call	oc_map_grow
	movq	8(%rsp), %r10
	movq	16(%rsp), %r8
	testq	%rax, %rax
	je	.L105
.L106:
	movq	88(%r15), %r8
	movl	$4294967292, %r9d
	jmp	.L73
.L170:
	orq	%r10, %rdx
	orq	%rdx, %rax
	orq	%rcx, %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	movq	%rbx, %rsi
	cmpq	$0, 232(%rbx)
	je	.L71
	movq	120(%r11), %rdi
	call	*200(%r11)
	testq	%rax, %rax
	jne	.L155
	xorl	%eax, %eax
	movq	%rax, 232(%rbx)
	jmp	.L74
.L169:
	orq	%r10, %rdx
	orq	%rdx, %rax
	orq	%rcx, %rax
	orq	240(%rsp), %rax
	orq	248(%rsp), %rax
	movq	%rax, %r12
	jne	.L71
	cmpq	$0, 224(%rbx)
	je	.L71
	movq	120(%r11), %rdi
	call	*176(%r11)
	movq	%rax, %r9
	cmpq	$1, %rax
	jbe	.L158
	jmp	.L71
.L168:
	cmpq	$1, %rax
	ja	.L71
	orq	%r10, %rdx
	orq	208(%rsp), %rdx
	orq	240(%rsp), %rdx
	orq	248(%rsp), %rdx
	movq	%rdx, %r12
	jne	.L71
	cmpq	$0, 224(%rbx)
	je	.L71
	cmpq	$0, 232(%rbx)
	je	.L71
	movq	120(%r11), %rdi
	movq	%rax, %rdx
	movq	%rbx, %rsi
	call	*192(%r11)
	movq	%rax, %r9
	cmpq	$1, %rax
	jbe	.L158
	jmp	.L71
.L174:
	movabsq	$-4294967297, %rcx
	addq	$-2147483648, %rax
	cmpq	%rax, %rcx
	jnb	.L71
	cmpq	$0, 48(%rsp)
	jne	.L71
	movq	$1, 248(%r11)
	jmp	.L85
.L173:
	orq	48(%rsp), %rax
	je	.L85
	jmp	.L71
.L172:
	call	*152(%r11)
	movq	8(%rsp), %r11
	movq	16(%rsp), %r8
	jmp	.L79
.L166:
	movq	200(%rsp), %rsi
	movabsq	$-4294967297, %rcx
	leaq	-2147483648(%rsi), %rax
	cmpq	%rax, %rcx
	jnb	.L71
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	208(%rsp), %rax
	orq	240(%rsp), %rax
	movq	%rax, %rdx
	orq	248(%rsp), %rdx
	movq	%rdx, %r12
	jne	.L71
	movq	208(%r11), %rdi
	testq	%rdi, %rdi
	je	.L71
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$424, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	88(%rbx), %r8
	movq	%rax, %r9
	jmp	.L73
.L165:
	movq	%rdx, %rax
	orq	%r10, %rax
	orq	200(%rsp), %rax
	orq	208(%rsp), %rax
	orq	248(%rsp), %rax
	jne	.L71
	cmpq	$8191, 240(%rsp)
	jbe	.L71
	movq	128(%r11), %rdx
	movq	112(%r11), %rsi
	leaq	88(%r11), %rdi
	movq	%r13, %rcx
	call	runtime_pool_process_identity_native@PLT
	movq	%rax, %r9
	testq	%rax, %rax
	jne	.L93
	movq	%r13, %rdi
	call	oc_result_owned
	testl	%eax, %eax
	je	.L114
	movq	64(%rsp), %r8
	movq	72(%rsp), %r12
	jmp	.L91
.L115:
	leaq	80(%r15), %rdi
	movq	%r9, 24(%rsp)
	movq	%r8, 16(%rsp)
	movq	%rcx, 8(%rsp)
	call	oc_map_grow
	movq	8(%rsp), %rcx
	movq	16(%rsp), %r8
	testq	%rax, %rax
	movq	24(%rsp), %r9
	je	.L117
	movl	$4294967292, %r9d
	jmp	.L93
.L129:
	movl	$4294967295, %r9d
	jmp	.L158
.L110:
	movl	$4294967039, %eax
	cmpq	%r9, %rax
	jb	.L129
	cmpq	%r9, 200(%r15)
	jb	.L129
	movq	184(%r15), %r8
	movq	%r9, %r12
	jmp	.L91
.L149:
	movq	$1, 224(%rbx)
	jmp	.L74
.L175:
	movq	240(%r11), %r9
	movq	88(%rbx), %r8
	jmp	.L73
.L171:
	leaq	176(%r15), %rdi
	movl	$4096, %esi
	movq	%r8, 16(%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	%r10, 8(%rsp)
	call	oc_map_grow
	movq	8(%rsp), %r10
	movq	16(%rsp), %r8
	testq	%rax, %rax
	je	.L104
	jmp	.L106
.L127:
	movq	88(%r15), %r8
	xorl	%r12d, %r12d
	movl	$4294967295, %r9d
	jmp	.L73
	.size	oc_action, .-oc_action
	.p2align 4
	.globl	runtime_pool_owned_child_new_native
	.type	runtime_pool_owned_child_new_native, @function
runtime_pool_owned_child_new_native:
	testq	%rcx, %rcx
	je	.L192
	movq	$0, (%rcx)
	testq	%rdi, %rdi
	je	.L192
	testq	%rdx, %rdx
	je	.L192
	cmpq	$0, (%rdx)
	je	.L192
	cmpl	$1, 12(%rdx)
	jnb	.L192
	cmpq	$0, 16(%rdx)
	je	.L192
	cmpq	$0, 24(%rdx)
	je	.L192
	cmpq	$0, 32(%rdx)
	je	.L192
	cmpq	$0, 40(%rdx)
	je	.L192
	cmpq	$0, 48(%rdx)
	je	.L192
	cmpq	$0, 56(%rdx)
	je	.L192
	cmpq	$0, 64(%rdx)
	je	.L192
	cmpq	$0, 72(%rdx)
	je	.L192
	cmpq	$0, 80(%rdx)
	je	.L192
	pushq	%r15
	movq	%rcx, %r15
	pushq	%r14
	movq	%rsi, %r14
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$48, %rsp
	movq	%rdi, (%rsp)
	movq	%rsi, %rdi
	movq	%rdx, 8(%rsp)
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L179
	movq	(%rsp), %r8
	movq	8(%rsp), %rcx
	movq	%r8, %rax
	leaq	32(%r8), %rdx
.L180:
	cmpq	$0, (%rax)
	je	.L179
	addq	$8, %rax
	cmpq	%rdx, %rax
	jne	.L180
	movl	$256, %edx
	leaq	16(%rsp), %rdi
	movl	$256, %esi
	movq	%rcx, 8(%rsp)
	movq	%r8, (%rsp)
	movq	$0, 40(%rsp)
	movq	$0, 16(%rsp)
	movq	$0, 24(%rsp)
	movq	$0, 32(%rsp)
	call	oc_map_grow
	movq	%rax, %rdx
	movl	$4294967292, %eax
	testq	%rdx, %rdx
	jne	.L176
	movq	24(%rsp), %rbx
	movdqa	16(%rsp), %xmm0
	movabsq	$3553414062367851336, %rax
	movq	(%rsp), %r8
	movq	8(%rsp), %rcx
	movups	%xmm0, 16(%rbx)
	movdqa	32(%rsp), %xmm0
	movq	16(%rsp), %rbp
	movq	%rax, 8(%rbx)
	movq	32(%rsp), %r12
	movups	%xmm0, 32(%rbx)
	movdqu	(%r8), %xmm0
	movq	%rbx, (%rbx)
	movups	%xmm0, 80(%rbx)
	movdqu	16(%r8), %xmm0
	movq	%r14, 112(%rbx)
	movups	%xmm0, 96(%rbx)
	movdqu	(%rcx), %xmm0
	movups	%xmm0, 120(%rbx)
	movdqu	16(%rcx), %xmm0
	movq	8(%rcx), %rdi
	movups	%xmm0, 136(%rbx)
	movdqu	32(%rcx), %xmm0
	movups	%xmm0, 152(%rbx)
	movdqu	48(%rcx), %xmm0
	movups	%xmm0, 168(%rbx)
	movdqu	64(%rcx), %xmm0
	movups	%xmm0, 184(%rbx)
	movq	80(%rcx), %rax
	movq	%rax, 200(%rbx)
	testq	%rdi, %rdi
	je	.L182
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$434, %eax
	movq	%rdx, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdi
	testq	%rax, %rax
	js	.L182
	cmpq	$2147483647, %rax
	jg	.L195
	addq	$1, %rdi
	movq	%rdi, 208(%rbx)
.L182:
	movq	%rbx, (%r15)
	xorl	%eax, %eax
.L176:
	addq	$48, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L192:
	movl	$4294967295, %eax
	ret
.L195:
	movl	$3, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rbp, %rdi
	testq	%rbp, %rbp
	je	.L179
	movl	$11, %eax
	movq	%r12, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L179:
	addq	$48, %rsp
	movl	$4294967295, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r14
	popq	%r15
	ret
	.size	runtime_pool_owned_child_new_native, .-runtime_pool_owned_child_new_native
	.p2align 4
	.globl	runtime_pool_owned_child_bind_native
	.type	runtime_pool_owned_child_bind_native, @function
runtime_pool_owned_child_bind_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$40, %rsp
	call	oc_valid
	testl	%eax, %eax
	je	.L199
	movq	232(%rdi), %rax
	testq	%rax, %rax
	jne	.L199
	movq	%rsi, %rdi
	movq	%rsi, %rbp
	call	oc_result_owned
	testl	%eax, %eax
	je	.L199
	movq	8(%rbp), %rsi
	movq	0(%rbp), %rax
	leaq	-128(%rsi), %rdx
	testq	%rax, %rax
	je	.L199
	movabsq	$9223372036854775679, %rcx
	cmpq	%rdx, %rcx
	jb	.L199
	movabsq	$3544386036715966536, %rcx
	cmpq	%rcx, (%rax)
	jne	.L199
	cmpq	$0, 8(%rax)
	jne	.L199
	cmpq	$0, 16(%rax)
	jne	.L199
	cmpq	$0, 24(%rax)
	jne	.L199
	cmpl	$1, 44(%rax)
	jnb	.L199
	cmpq	%rdx, 64(%rax)
	jne	.L199
	cmpq	$0, 72(%rax)
	jne	.L199
	leaq	80(%rax), %rdx
	subq	$-128, %rax
.L200:
	movq	(%rdx), %r12
	testq	%r12, %r12
	jne	.L199
	addq	$8, %rdx
	cmpq	%rdx, %rax
	jne	.L200
	movq	%rsp, %rdi
	movq	$0, (%rsp)
	movabsq	$9223372036854775807, %rdx
	movq	$0, 24(%rsp)
	movq	$0, 8(%rsp)
	movq	$0, 16(%rsp)
	call	oc_map_grow
	testq	%rax, %rax
	jne	.L208
	movq	8(%rbp), %rcx
	movq	(%rsp), %r14
	movq	8(%rsp), %r13
	movq	16(%rsp), %r15
	testq	%rcx, %rcx
	je	.L206
	movq	0(%rbp), %rsi
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L205:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, 0(%r13,%rax)
	addq	$1, %rax
	cmpq	%rax, %rcx
	jne	.L205
.L206:
	leaq	-8192(%r15), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	4096(%r14), %rdi
	movl	$10, %eax
	movl	$1, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L222
	movq	%r14, (%rsp)
	movq	8(%rbp), %rax
	movq	%r13, 8(%rsp)
	movdqa	(%rsp), %xmm0
	movq	%r15, 16(%rsp)
	movups	%xmm0, 48(%rbx)
	movdqa	16(%rsp), %xmm0
	movq	%rax, 216(%rbx)
	movups	%xmm0, 64(%rbx)
	movq	$1, 232(%rbx)
	jmp	.L196
	.p2align 4,,10
	.p2align 3
.L199:
	movl	$4294967295, %r12d
.L196:
	addq	$40, %rsp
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
.L222:
	movq	%r14, %rdi
	testq	%r14, %r14
	je	.L208
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r15, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L208:
	movl	$4294967292, %r12d
	jmp	.L196
	.size	runtime_pool_owned_child_bind_native, .-runtime_pool_owned_child_bind_native
	.p2align 4
	.globl	runtime_pool_owned_child_approve_native
	.type	runtime_pool_owned_child_approve_native, @function
runtime_pool_owned_child_approve_native:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L223
	cmpq	(%rdi), %rdi
	je	.L234
.L223:
	ret
	.p2align 4,,10
	.p2align 3
.L234:
	movabsq	$3553414062367851336, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L223
	cmpq	24(%rdi), %rdi
	jne	.L223
	cmpq	$0, 112(%rdi)
	je	.L223
	cmpq	$0, 120(%rdi)
	je	.L223
	cmpq	128(%rdi), %rax
	jb	.L223
	subq	$2147483647, %rax
	cmpq	208(%rdi), %rax
	jb	.L232
	cmpq	$1, %rsi
	jbe	.L235
.L232:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L235:
	xorl	%eax, %eax
	movq	%rsi, 240(%rdi)
	ret
	.size	runtime_pool_owned_child_approve_native, .-runtime_pool_owned_child_approve_native
	.p2align 4
	.globl	runtime_pool_owned_child_start_native
	.type	runtime_pool_owned_child_start_native, @function
runtime_pool_owned_child_start_native:
	testq	%rcx, %rcx
	je	.L281
	pushq	%r15
	pushq	%r14
	pushq	%r13
	movq	%rsi, %r13
	pushq	%r12
	pushq	%rbp
	movq	%rcx, %rbp
	movq	%rdx, %rcx
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$56, %rsp
	movq	$0, 0(%rbp)
	call	oc_valid
	testl	%eax, %eax
	je	.L239
	testq	%rsi, %rsi
	je	.L239
	cmpq	$64, %rcx
	jne	.L239
	movabsq	$3544386032320335944, %rax
	cmpq	%rax, (%rsi)
	je	.L282
.L239:
	movl	$4294967295, %eax
.L236:
	addq	$56, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L282:
	movq	224(%rdi), %rax
	leaq	224(%rdi), %rdx
.L241:
	cmpq	$-1, %rax
	je	.L251
	leaq	1(%rax), %rcx
	lock cmpxchgq	%rcx, (%rdx)
	jne	.L241
	pxor	%xmm0, %xmm0
	leaq	16(%rsp), %rdi
	movl	$280, %edx
	movl	$280, %esi
	movaps	%xmm0, 16(%rsp)
	movq	%rdi, %r14
	movaps	%xmm0, 32(%rsp)
	call	oc_map_grow
	testq	%rax, %rax
	jne	.L242
	movq	24(%rsp), %r12
	movdqa	16(%rsp), %xmm0
	movl	$64, %edx
	movabsq	$3553980310856155976, %rax
	movl	$64, %esi
	movups	%xmm0, 16(%r12)
	movdqa	32(%rsp), %xmm0
	leaq	48(%r12), %rdi
	leaq	48(%r12), %r15
	movq	%r12, (%r12)
	movq	%rax, 8(%r12)
	movq	%rbx, 208(%r12)
	movups	%xmm0, 32(%r12)
	call	oc_map_grow
	testq	%rax, %rax
	leaq	112(%r12), %rax
	movq	%rax, 8(%rsp)
	jne	.L243
	movabsq	$9223372036854775807, %rdx
	movl	$4096, %esi
	movq	%rax, %rdi
	call	oc_map_grow
	testq	%rax, %rax
	jne	.L243
	movq	56(%r12), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L244:
	movzbl	0(%r13,%rax), %edx
	movb	%dl, (%rcx,%rax)
	addq	$1, %rax
	cmpq	$64, %rax
	jne	.L244
	movq	64(%r12), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	48(%r12), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L243
	movq	%r12, 0(%rbp)
	jmp	.L236
	.p2align 4,,10
	.p2align 3
.L243:
	movq	48(%r12), %rdi
	testq	%rdi, %rdi
	je	.L245
	movq	64(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L245:
	movq	%r15, %rax
	leaq	80(%r12), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L246:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L246
	movq	112(%r12), %rdi
	testq	%rdi, %rdi
	je	.L247
	movq	128(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L247:
	movq	8(%rsp), %rax
	addq	$144, %r12
	.p2align 4
	.p2align 4
	.p2align 3
.L248:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%r12, %rax
	jne	.L248
.L242:
	movq	16(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L249
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	32(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L249:
	movq	%r14, %rax
.L250:
	movb	$0, (%rax)
	leaq	48(%rsp), %rsi
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rsi, %rax
	jne	.L250
	lock subq	$1, 224(%rbx)
.L251:
	addq	$56, %rsp
	movl	$4294967292, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L281:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_owned_child_start_native, .-runtime_pool_owned_child_start_native
	.p2align 4
	.globl	runtime_pool_owned_child_poll_native
	.type	runtime_pool_owned_child_poll_native, @function
runtime_pool_owned_child_poll_native:
	movl	$4294967295, %ecx
	testq	%rdi, %rdi
	je	.L343
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
	cmpq	(%rdi), %rdi
	je	.L346
.L283:
	addq	$8, %rsp
	movq	%rcx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L346:
	movabsq	$3553980310856155976, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L283
	cmpq	24(%rdi), %rdi
	jne	.L283
	movq	208(%rdi), %rdi
	call	oc_valid
	testl	%eax, %eax
	je	.L283
	leaq	272(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %esi
	lock cmpxchgl	%esi, (%rdx)
	jne	.L308
	cmpq	$0, 256(%rbx)
	jne	.L285
	cmpq	$0, 264(%rbx)
	jne	.L285
	cmpq	$0, 240(%rbx)
	jne	.L340
	movl	$4294967248, %ebp
	movl	$4294967280, %r12d
	movabsq	$3616443635283937096, %r13
	.p2align 4
	.p2align 3
.L286:
	movq	208(%rbx), %rax
	movq	136(%rbx), %rcx
	movq	120(%rbx), %rdx
	movq	72(%rbx), %rsi
	movq	56(%rbx), %rdi
	movq	104(%rbx), %r9
	movq	88(%rbx), %r8
	call	*80(%rax)
	movq	%rax, %rcx
	cmpq	%rbp, %rax
	je	.L347
	cmpq	%r12, %rax
	jne	.L292
	movq	%rbx, %rdi
	call	oc_action
	movq	%rax, %rcx
	testq	%rax, %rax
	je	.L286
	movl	$4294967263, %eax
	cmpq	%rax, %rcx
	jne	.L288
.L300:
	movl	$4294967263, %ecx
.L285:
	movq	%rcx, %rax
	movl	$0, 272(%rbx)
	addq	$8, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L343:
	movq	%rcx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L347:
	movq	120(%rbx), %rax
	cmpq	%r13, (%rax)
	jne	.L335
	cmpq	$0, 24(%rax)
	jne	.L335
	movq	8(%rax), %rdx
	leaq	80(%rbx), %rdi
	cmpq	$1, %rdx
	je	.L290
	cmpq	$2, %rdx
	jne	.L335
	leaq	112(%rbx), %rdi
.L290:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L335
	testq	%rsi, %rsi
	js	.L335
	movabsq	$9223372036854775807, %rdx
	call	oc_map_grow
	testq	%rax, %rax
	je	.L286
	movl	$4294967292, %ecx
	.p2align 4
	.p2align 3
.L288:
	cmpq	$0, 240(%rbx)
	jne	.L285
	movq	$1, 264(%rbx)
	jmp	.L285
.L296:
	cmpq	$96, %rcx
	je	.L335
	testq	%rsi, %rsi
	jne	.L335
	cmpq	$0, 32(%rdx)
	je	.L299
	.p2align 4
	.p2align 3
.L335:
	movl	$4294967295, %ecx
	jmp	.L288
	.p2align 4,,10
	.p2align 3
.L340:
	movq	248(%rbx), %rcx
	jmp	.L285
	.p2align 4,,10
	.p2align 3
.L292:
	movl	$4294967263, %eax
	cmpq	%rax, %rcx
	je	.L300
	leaq	-96(%rcx), %rax
	cmpq	$-4192, %rax
	ja	.L335
	cmpq	%rcx, 136(%rbx)
	jb	.L335
	movabsq	$3544386036615303240, %rsi
	movq	120(%rbx), %rdx
	cmpq	%rsi, (%rdx)
	jne	.L335
	movq	56(%rbx), %rsi
	movq	8(%rdx), %r8
	cmpq	8(%rsi), %r8
	jne	.L335
	movq	16(%rdx), %r10
	cmpq	$1, %r10
	ja	.L335
	movq	24(%rdx), %rsi
	cmpq	$2, %rsi
	ja	.L335
	movq	40(%rdx), %r9
	cmpq	$4095, %r9
	ja	.L335
	cmpq	48(%rdx), %rax
	jne	.L335
	cmpq	$0, 216(%rbx)
	jne	.L335
	cmpq	$0, 224(%rbx)
	jne	.L335
	cmpq	$0, 232(%rbx)
	jne	.L335
	movl	$64, %eax
	xorl	%edi, %edi
.L295:
	xorl	%r11d, %r11d
	cmpq	$0, (%rdx,%rax)
	setne	%r11b
	addq	$8, %rax
	orl	%r11d, %edi
	cmpq	$96, %rax
	jne	.L295
	testq	%r10, %r10
	jne	.L296
	cmpq	$96, %rcx
	jne	.L335
	testq	%r9, %r9
	jne	.L335
	cmpq	$2, %r8
	je	.L297
	xorl	%eax, %eax
	cmpq	$3, %r8
	sete	%al
	addq	%rax, %rax
	cmpq	%rsi, %rax
	jne	.L335
	movq	32(%rdx), %rax
	testq	%rsi, %rsi
	jne	.L298
	testq	%rax, %rax
	jne	.L335
.L299:
	testl	%edi, %edi
	jne	.L335
	movq	$1, 240(%rbx)
	movq	%rcx, 248(%rbx)
	jmp	.L285
.L308:
	movl	$4294967289, %ecx
	jmp	.L283
.L298:
	cmpq	$1, %rax
	ja	.L335
	jmp	.L299
.L297:
	subq	$1, %rsi
	jne	.L335
	movq	32(%rdx), %rax
	movabsq	$-4294967297, %rdx
	addq	$-2147483648, %rax
	cmpq	%rax, %rdx
	jnb	.L335
	jmp	.L299
	.size	runtime_pool_owned_child_poll_native, .-runtime_pool_owned_child_poll_native
	.p2align 4
	.globl	runtime_pool_owned_child_result_native
	.type	runtime_pool_owned_child_result_native, @function
runtime_pool_owned_child_result_native:
	movq	%rdi, %rcx
	testq	%rsi, %rsi
	je	.L349
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L354
	movq	$0, (%rdx)
	testq	%rdi, %rdi
	je	.L354
	cmpq	(%rdi), %rdi
	je	.L361
.L354:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L349:
	testq	%rdx, %rdx
	je	.L354
	movq	$0, (%rdx)
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L361:
	movabsq	$3553980310856155976, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L354
	cmpq	24(%rdi), %rdi
	jne	.L354
	movq	208(%rdi), %rdi
	movq	%rdx, %r8
	call	oc_valid
	testl	%eax, %eax
	je	.L354
	cmpq	$0, 240(%rcx)
	je	.L354
	cmpq	$0, 256(%rcx)
	jne	.L354
	cmpq	$0, 264(%rcx)
	jne	.L354
	movl	272(%rcx), %eax
	testl	%eax, %eax
	jne	.L354
	movq	120(%rcx), %rax
	movq	%rax, (%rsi)
	movq	248(%rcx), %rax
	movq	%rax, (%r8)
	ret
	.size	runtime_pool_owned_child_result_native, .-runtime_pool_owned_child_result_native
	.p2align 4
	.globl	runtime_pool_owned_child_drop_native
	.type	runtime_pool_owned_child_drop_native, @function
runtime_pool_owned_child_drop_native:
	movl	$4294967295, %ecx
	testq	%rdi, %rdi
	je	.L373
	pushq	%rbx
	movq	%rdi, %rbx
	cmpq	(%rdi), %rdi
	je	.L376
.L362:
	movq	%rcx, %rax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L376:
	movabsq	$3553980310856155976, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L362
	cmpq	24(%rdi), %rdi
	jne	.L362
	movq	208(%rdi), %rdi
	call	oc_valid
	testl	%eax, %eax
	je	.L362
	leaq	272(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L369
	movq	%rbx, %rdi
	call	oc_drop
	movq	%rax, %rcx
	movl	$0, 272(%rbx)
	movq	%rcx, %rax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L373:
	movq	%rcx, %rax
	ret
.L369:
	movl	$4294967289, %ecx
	jmp	.L362
	.size	runtime_pool_owned_child_drop_native, .-runtime_pool_owned_child_drop_native
	.p2align 4
	.globl	runtime_pool_owned_child_free_request_native
	.type	runtime_pool_owned_child_free_request_native, @function
runtime_pool_owned_child_free_request_native:
	pushq	%r14
	pushq	%r13
	pushq	%r12
	movl	$4294967295, %r12d
	pushq	%rbp
	pushq	%rbx
	subq	$32, %rsp
	testq	%rdi, %rdi
	je	.L377
	movq	%rdi, %rbx
	cmpq	%rdi, (%rdi)
	je	.L451
.L377:
	addq	$32, %rsp
	movq	%r12, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L451:
	movabsq	$3553980310856155976, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L377
	cmpq	24(%rdi), %rdi
	jne	.L377
	movq	208(%rdi), %rdi
	call	oc_valid
	testl	%eax, %eax
	je	.L377
	leaq	272(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L397
	movq	%rbx, %rdi
	call	oc_drop
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L452
	movdqu	16(%rbx), %xmm0
	movq	48(%rbx), %rdi
	movq	208(%rbx), %r14
	movaps	%xmm0, (%rsp)
	movdqu	32(%rbx), %xmm0
	movaps	%xmm0, 16(%rsp)
	testq	%rdi, %rdi
	je	.L380
	movq	64(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%r12, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L380:
	leaq	48(%rbx), %rax
	leaq	80(%rbx), %rbp
	.p2align 4
	.p2align 4
	.p2align 3
.L381:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbp, %rax
	jne	.L381
	movq	80(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L382
	movq	96(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L382:
	leaq	112(%rbx), %r13
	movq	%r13, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L383
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%r13, %rbp
	je	.L449
	.p2align 5
	.p2align 4
	.p2align 3
.L383:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%r13, %rbp
	jne	.L383
.L449:
	movq	112(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L384
	movq	128(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L384:
	leaq	144(%rbx), %rbp
	movq	%rbp, %rax
	subq	%r13, %rax
	testb	$1, %al
	je	.L385
	movb	$0, 0(%r13)
	addq	$1, %r13
	cmpq	%rbp, %r13
	je	.L448
	.p2align 5
	.p2align 4
	.p2align 3
.L385:
	movb	$0, 0(%r13)
	addq	$2, %r13
	movb	$0, -1(%r13)
	cmpq	%rbp, %r13
	jne	.L385
.L448:
	movq	144(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L386
	movq	160(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L386:
	leaq	176(%rbx), %r13
	movq	%r13, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L387
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%r13, %rbp
	je	.L447
	.p2align 5
	.p2align 4
	.p2align 3
.L387:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%r13, %rbp
	jne	.L387
.L447:
	movq	176(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L388
	movq	192(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L388:
	addq	$208, %rbx
	movq	%rbx, %rax
	subq	%r13, %rax
	testb	$1, %al
	je	.L389
	movb	$0, 0(%r13)
	addq	$1, %r13
	cmpq	%rbx, %r13
	je	.L446
	.p2align 5
	.p2align 4
	.p2align 3
.L389:
	movb	$0, 0(%r13)
	addq	$2, %r13
	movb	$0, -1(%r13)
	cmpq	%rbx, %r13
	jne	.L389
.L446:
	movq	(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L390
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	16(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L390:
	movq	%rsp, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L391:
	movb	$0, (%rax)
	leaq	32(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %rcx
	jne	.L391
	lock subq	$1, 224(%r14)
	addq	$32, %rsp
	movq	%r12, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L452:
	movq	%r12, %rax
	movl	$0, 272(%rbx)
	addq	$32, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
.L397:
	movl	$4294967289, %r12d
	jmp	.L377
	.size	runtime_pool_owned_child_free_request_native, .-runtime_pool_owned_child_free_request_native
	.p2align 4
	.globl	runtime_pool_owned_child_free_native
	.type	runtime_pool_owned_child_free_native, @function
runtime_pool_owned_child_free_native:
	pushq	%r15
	pushq	%r14
	pushq	%rbp
	movl	$4294967295, %ebp
	pushq	%rbx
	testq	%rdi, %rdi
	je	.L453
	movq	%rdi, %rbx
	cmpq	%rdi, (%rdi)
	je	.L482
.L453:
	popq	%rbx
	movq	%rbp, %rax
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L482:
	movabsq	$3553414062367851336, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L453
	cmpq	24(%rdi), %rdi
	jne	.L453
	cmpq	$0, 112(%rdi)
	je	.L453
	cmpq	$0, 120(%rdi)
	je	.L453
	cmpq	128(%rdi), %rbp
	jb	.L453
	movl	$2147483648, %eax
	cmpq	208(%rdi), %rax
	jb	.L453
	movq	224(%rdi), %rbp
	testq	%rbp, %rbp
	jne	.L456
	movq	248(%rdi), %rax
	cmpq	$1, %rax
	jne	.L456
	movq	208(%rdi), %rdi
	movq	$0, 208(%rbx)
	testq	%rdi, %rdi
	je	.L457
	xorl	%esi, %esi
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L457:
	movq	48(%rbx), %rdi
	movq	16(%rbx), %r14
	movq	32(%rbx), %r15
	testq	%rdi, %rdi
	je	.L458
	movq	64(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L458:
	leaq	48(%rbx), %rax
	addq	$80, %rbx
	.p2align 4
	.p2align 4
	.p2align 3
.L459:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbx, %rax
	jne	.L459
	movq	%r14, %rdi
	testq	%r14, %r14
	je	.L453
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r15, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/owned-child-build-source-v3/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	popq	%rbx
	movq	%rbp, %rax
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L456:
	movl	$4294967289, %ebp
	popq	%rbx
	movq	%rbp, %rax
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.size	runtime_pool_owned_child_free_native, .-runtime_pool_owned_child_free_native
	.p2align 4
	.globl	runtime_pool_owned_child_view_native
	.type	runtime_pool_owned_child_view_native, @function
runtime_pool_owned_child_view_native:
	testq	%rsi, %rsi
	je	.L484
	movq	$0, (%rsi)
.L484:
	testq	%rdx, %rdx
	je	.L485
	movq	$0, (%rdx)
.L485:
	testq	%rcx, %rcx
	je	.L486
	movq	$0, (%rcx)
.L486:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L483
	cmpq	(%rdi), %rdi
	je	.L507
.L483:
	ret
	.p2align 4,,10
	.p2align 3
.L507:
	movabsq	$3553414062367851336, %r8
	cmpq	%r8, 8(%rdi)
	jne	.L483
	cmpq	24(%rdi), %rdi
	jne	.L483
	cmpq	$0, 112(%rdi)
	je	.L483
	cmpq	$0, 120(%rdi)
	je	.L483
	movq	128(%rdi), %r9
	cmpq	%r9, %rax
	jb	.L483
	movl	$2147483648, %r8d
	cmpq	208(%rdi), %r8
	jb	.L483
	testq	%rsi, %rsi
	sete	%al
	testq	%rdx, %rdx
	sete	%r8b
	orb	%r8b, %al
	jne	.L496
	testq	%rcx, %rcx
	je	.L496
	movq	%r9, (%rsi)
	xorl	%eax, %eax
	cmpq	$0, 208(%rdi)
	setne	%al
	movq	%rax, (%rdx)
	movq	248(%rdi), %rax
	movq	%rax, (%rcx)
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L496:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_owned_child_view_native, .-runtime_pool_owned_child_view_native
	.hidden	hia_runtime_statx_native_validate
	.section	.note.GNU-stack,"",@progbits
