	.file	"pool_core_verification_native_bridge.c"
	.text
	.p2align 4
	.type	pc_map_drop, @function
pc_map_drop:
	pushq	%rbx
	movq	%rdi, %rbx
	movq	(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L2
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L2:
	pxor	%xmm0, %xmm0
	movups	%xmm0, (%rbx)
	movups	%xmm0, 16(%rbx)
	popq	%rbx
	ret
	.size	pc_map_drop, .-pc_map_drop
	.p2align 4
	.type	cv_valid, @function
cv_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L8
	cmpq	(%rdi), %rdi
	je	.L19
.L8:
	ret
	.p2align 4,,10
	.p2align 3
.L19:
	movabsq	$3553414143770841160, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L8
	cmpq	%rdi, 24(%rdi)
	jne	.L8
	cmpq	$0, 208(%rdi)
	je	.L8
	cmpq	$0, 144(%rdi)
	je	.L8
	cmpq	$0, 152(%rdi)
	je	.L8
	cmpq	$0, 160(%rdi)
	je	.L8
	xorl	%eax, %eax
	cmpq	$0, 168(%rdi)
	setne	%al
	ret
	.size	cv_valid, .-cv_valid
	.p2align 4
	.type	cv_owned, @function
cv_owned:
	xorl	%eax, %eax
	cmpq	96(%rdi), %rdi
	je	.L35
.L20:
	ret
	.p2align 4,,10
	.p2align 3
.L35:
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L20
	movq	64(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L20
	testl	$4095, %edx
	jne	.L20
	movq	80(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L20
	testl	$4095, %ecx
	jne	.L20
	movq	%rcx, %rsi
	addq	%rdx, %rsi
	jc	.L20
	movq	88(%rdi), %rsi
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L20
	subq	$4096, %rcx
	movq	72(%rdi), %r8
	subq	%rsi, %rcx
	addq	%rcx, %rdx
	cmpq	%rdx, %r8
	jne	.L20
	cmpq	(%rdi), %r8
	jne	.L20
	xorl	%eax, %eax
	cmpq	8(%rdi), %rsi
	setnb	%al
	ret
	.size	cv_owned, .-cv_owned
	.p2align 4
	.type	cv_profile_result, @function
cv_profile_result:
	call	cv_owned
	testl	%eax, %eax
	je	.L36
	movq	8(%rdi), %rsi
	xorl	%eax, %eax
	leaq	-256(%rsi), %rdx
	cmpq	$2096896, %rdx
	jbe	.L48
.L36:
	ret
	.p2align 4,,10
	.p2align 3
.L48:
	movq	(%rdi), %rcx
	movabsq	$3544421156780986440, %rdi
	cmpq	%rdi, (%rcx)
	jne	.L36
	movq	8(%rcx), %rdi
	cmpq	$1, %rdi
	ja	.L36
	cmpq	16(%rcx), %rdx
	jne	.L36
	leaq	24(%rcx), %rax
	addq	$256, %rcx
	jmp	.L38
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L50:
	addq	$8, %rax
	cmpq	%rcx, %rax
	je	.L49
.L38:
	cmpq	$0, (%rax)
	je	.L50
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L49:
	cmpq	$256, %rsi
	sete	%al
	xorl	%eax, %edi
	movl	%edi, %eax
	andl	$1, %eax
	ret
	.size	cv_profile_result, .-cv_profile_result
	.p2align 4
	.type	cv_validation_event, @function
cv_validation_event:
	movq	(%rdi), %rdx
	xorl	%ecx, %ecx
	testq	%rdx, %rdx
	je	.L51
	movq	8(%rdi), %rax
	movl	$4294966943, %esi
	subq	$96, %rax
	cmpq	%rax, %rsi
	jnb	.L57
.L51:
	movl	%ecx, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L57:
	movabsq	$3544386036934070344, %rsi
	cmpq	%rsi, (%rdx)
	jne	.L51
	xorl	%ecx, %ecx
	cmpq	%rax, 48(%rdx)
	sete	%cl
	jmp	.L51
	.size	cv_validation_event, .-cv_validation_event
	.p2align 4
	.type	cv_action, @function
cv_action:
	pushq	%r15
	pushq	%r14
	pushq	%rbp
	pushq	%rbx
	subq	$360, %rsp
	movq	88(%rdi), %rsi
	leaq	224(%rsp), %rdx
	leaq	256(%rsi), %rax
	leaq	384(%rsi), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L59:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rcx, %rax
	jne	.L59
	movabsq	$3544386062703087688, %rax
	cmpq	%rax, 224(%rsp)
	jne	.L61
	cmpq	$0, 232(%rsp)
	je	.L61
	movq	240(%rsp), %rdx
	leaq	-1(%rdx), %rax
	cmpq	$13, %rax
	ja	.L61
	movq	264(%rsp), %rax
	orq	304(%rsp), %rax
	orq	312(%rsp), %rax
	orq	320(%rsp), %rax
	orq	328(%rsp), %rax
	orq	336(%rsp), %rax
	orq	344(%rsp), %rax
	jne	.L61
	movq	272(%rsp), %r8
	movq	104(%rdi), %rcx
	cmpq	%r8, %rcx
	jb	.L61
	movq	%rcx, %r10
	movq	280(%rsp), %r9
	subq	%r8, %r10
	cmpq	%r9, %r10
	jb	.L61
	movq	288(%rsp), %r10
	movq	%r10, %r14
	cmpq	%r10, %rcx
	jb	.L61
	movq	296(%rsp), %r11
	subq	%r10, %rcx
	cmpq	%r11, %rcx
	jb	.L61
	movq	144(%rdi), %r10
	movq	%rdi, %r15
	movl	$14, %ecx
	pxor	%xmm0, %xmm0
	leaq	112(%rsp), %rdi
	movaps	%xmm0, 32(%rsp)
	movq	$0, 16(%rsp)
	movq	%rdi, %rbp
	movq	$0, 24(%rsp)
	rep stosq
	cmpq	$13, %rdx
	ja	.L63
	leaq	.L65(%rip), %rcx
	movslq	(%rcx,%rdx,4), %rax
	addq	%rcx, %rax
	notrack jmp	*%rax
	.section	.rodata
	.align 4
	.align 4
.L65:
	.long	.L63-.L65
	.long	.L74-.L65
	.long	.L73-.L65
	.long	.L72-.L65
	.long	.L71-.L65
	.long	.L70-.L65
	.long	.L70-.L65
	.long	.L70-.L65
	.long	.L70-.L65
	.long	.L69-.L65
	.long	.L68-.L65
	.long	.L67-.L65
	.long	.L66-.L65
	.long	.L64-.L65
	.text
.L69:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	%r14, %rax
	orq	%r11, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	184(%r10), %rdi
	call	*200(%r10)
	movq	%rax, %rcx
	cmpq	$1, %rax
	jbe	.L80
.L61:
	movl	$4294967295, %ecx
.L58:
	addq	$360, %rsp
	movq	%rcx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
.L70:
	orq	%r9, %r8
	jne	.L61
	cmpq	$5, %rdx
	je	.L87
	movq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	cmpq	$6, %rdx
	je	.L190
	cmpq	$7, %rdx
	jne	.L103
	cmpq	$0, 176(%r15)
	je	.L61
	movq	160(%r15), %rsi
	leaq	32(%rsp), %rcx
	leaq	32(%rsp), %r14
	movq	168(%r15), %rdx
	movq	208(%r10), %rdi
	call	runtime_pool_validation_native_finish@PLT
	testl	%eax, %eax
	jne	.L189
	leaq	32(%rsp), %rdi
	call	cv_validation_event
	testl	%eax, %eax
	je	.L123
.L102:
	xorl	%edx, %edx
	movq	%rdx, 176(%r15)
.L97:
	movq	%r14, %rdi
	call	cv_validation_event
	testl	%eax, %eax
	je	.L123
	movq	32(%rsp), %rax
.L106:
	movq	%rax, 24(%rsp)
	movq	40(%rsp), %rax
	movq	%rax, 16(%rsp)
.L77:
	xorl	%ecx, %ecx
.L80:
	movq	16(%rsp), %rax
	movq	24(%rsp), %rdi
	testq	%rax, %rax
	je	.L120
	testq	%rdi, %rdi
	jne	.L120
.L123:
	movl	$4294967295, %eax
	jmp	.L75
.L71:
	movq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	232(%r10), %rax
	addq	$64, %rax
	cmpq	%r9, %rax
	jne	.L61
	cmpq	$4288, %r11
	jne	.L61
	movq	152(%r15), %rdi
	testq	%rdi, %rdi
	je	.L191
.L85:
	call	runtime_pool_agent_snapshot_poll_native@PLT
	movq	%rax, %rcx
	movl	$4294967263, %eax
	cmpq	%rax, %rcx
	je	.L80
	leaq	-192(%rcx), %rax
	cmpq	$4096, %rax
	jbe	.L86
	movl	$4294967039, %eax
	cmpq	%rcx, %rax
	jb	.L58
	jmp	.L61
.L72:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	cmpq	$16, %r11
	jne	.L61
	leaq	64(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$228, %eax
	movl	$1, %edi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L83
	movq	64(%rsp), %rax
	testq	%rax, %rax
	js	.L83
	movq	72(%rsp), %rsi
	cmpq	$999999999, %rsi
	ja	.L83
	movl	$1000000000, %edx
	movq	%rsi, %rdi
	movq	$16, 16(%rsp)
	mulq	%rdx
	sarq	$63, %rdi
	addq	%rsi, %rax
	movq	%rax, 48(%rsp)
	adcq	%rdi, %rdx
	leaq	48(%rsp), %rax
	movq	%rdx, 56(%rsp)
	movq	%rax, 24(%rsp)
.L107:
	xorl	%ecx, %ecx
	jmp	.L84
.L86:
	movq	152(%r15), %rdi
	leaq	16(%rsp), %rdx
	leaq	24(%rsp), %rsi
	movq	%rcx, (%rsp)
	call	runtime_pool_agent_snapshot_result_native@PLT
	movq	(%rsp), %rcx
	cmpq	%rax, %rcx
	jne	.L61
	cmpq	%rcx, 16(%rsp)
	jne	.L61
	cmpq	$0, 24(%rsp)
	je	.L61
.L84:
	movq	16(%rsp), %rax
	movq	24(%rsp), %rdi
.L120:
	cmpq	%rax, 296(%rsp)
	jb	.L123
	movq	288(%rsp), %rdx
	movq	104(%r15), %rsi
	cmpq	%rdx, %rsi
	jb	.L123
	subq	%rdx, %rsi
	cmpq	%rax, %rsi
	jb	.L123
	xorl	%esi, %esi
	addq	88(%r15), %rdx
	jmp	.L110
.L111:
	movzbl	(%rdi,%rsi), %r8d
	movb	%r8b, (%rdx,%rsi)
	addq	$1, %rsi
.L110:
	cmpq	%rax, %rsi
	jne	.L111
	movq	88(%r15), %rax
	movq	16(%rsp), %rdx
	movabsq	$3544385963918839880, %rsi
	movq	%rsi, 256(%rax)
	movq	88(%r15), %rax
	movq	%rcx, 336(%rax)
	movq	88(%r15), %rax
	movq	%rdx, 344(%rax)
	xorl	%eax, %eax
.L75:
	movq	176(%rsp), %rsi
	testq	%rsi, %rsi
	je	.L112
	movq	208(%rsp), %rdx
	movl	$4294967295, %ecx
	testq	%rdx, %rdx
	je	.L113
	cmpq	%rbp, %rdx
	jne	.L113
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 216(%rsp)
	jne	.L113
	testl	$4095, %esi
	jne	.L113
	movq	192(%rsp), %rdx
	cmpq	$12287, %rdx
	jbe	.L113
	testl	$4095, %edx
	jne	.L113
	movq	%rdx, %rbx
	xorl	%ecx, %ecx
	addq	%rsi, %rbx
	setc	%cl
	jc	.L135
	movq	200(%rsp), %rdi
	leaq	-8192(%rdx), %r8
	cmpq	%rdi, %r8
	jb	.L135
	subq	$4096, %rdx
	movq	184(%rsp), %r8
	subq	%rdi, %rdx
	addq	%rdx, %rsi
	cmpq	%rsi, %r8
	jne	.L135
	cmpq	112(%rsp), %r8
	jne	.L135
	cmpq	120(%rsp), %rdi
	jb	.L135
	leaq	176(%rsp), %rdi
	movq	%rax, (%rsp)
	movq	%rcx, 8(%rsp)
	call	pc_map_drop
	movq	8(%rsp), %rcx
	movq	(%rsp), %rax
	xorl	%edx, %edx
.L116:
	movb	$0, 0(%rbp,%rdx)
	addq	$1, %rdx
	cmpq	$112, %rdx
	jne	.L116
	jmp	.L113
.L83:
	movl	$4294967292, %ecx
	jmp	.L58
.L135:
	movl	$4294967295, %ecx
.L113:
	testq	%rax, %rax
	je	.L117
.L112:
	movq	%rax, %rcx
.L117:
	cmpq	$0, 32(%rsp)
	je	.L58
	leaq	32(%rsp), %rdi
	movq	%rcx, (%rsp)
	call	runtime_pool_validation_native_event_free@PLT
	movq	(%rsp), %rcx
	jmp	.L58
.L191:
	leaq	(%rsi,%r8), %rdx
	movq	160(%r10), %rsi
	movq	%r9, %rcx
	leaq	96(%r10), %rdi
	leaq	152(%r15), %r8
	call	runtime_pool_agent_snapshot_new_native@PLT
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L58
	movq	152(%r15), %rdi
	testq	%rdi, %rdi
	jne	.L85
	jmp	.L61
.L103:
	movq	208(%r10), %rdi
	leaq	32(%rsp), %rsi
	movq	%rsi, %r14
	call	runtime_pool_validation_native_freeze@PLT
	testl	%eax, %eax
	je	.L97
.L189:
	movl	$4294967292, %eax
	jmp	.L75
.L190:
	cmpq	$0, 176(%r15)
	je	.L61
	movq	160(%r15), %rsi
	leaq	32(%rsp), %rcx
	leaq	32(%rsp), %r14
	movq	168(%r15), %rdx
	movq	208(%r10), %rdi
	call	runtime_pool_validation_native_poll@PLT
	testl	%eax, %eax
	jne	.L189
	leaq	32(%rsp), %rdi
	call	cv_validation_event
	testl	%eax, %eax
	je	.L123
	movq	32(%rsp), %rax
	cmpq	$1, 16(%rax)
	jne	.L106
	jmp	.L102
.L87:
	cmpq	$0, 176(%r15)
	jne	.L61
	leaq	cv_worker_full(%rip), %rbx
	xorl	%esi, %esi
	leaq	32(%rsp), %r14
	movq	%r10, (%rsp)
	movq	%r10, 64(%rsp)
	movq	256(%rsp), %rcx
	movq	%r14, %r9
	leaq	160(%r15), %r8
	movq	%rbx, 72(%rsp)
	movq	208(%r10), %rdi
	leaq	cv_owner_full(%rip), %rbx
	movq	248(%rsp), %rdx
	movq	%rbx, 80(%rsp)
	leaq	cv_owner_boundary(%rip), %rbx
	movq	%rsi, 96(%rsp)
	leaq	64(%rsp), %rsi
	movq	%rbx, 88(%rsp)
	call	runtime_pool_validation_native_submit@PLT
	testl	%eax, %eax
	jne	.L189
	movq	%r14, %rdi
	call	cv_validation_event
	testl	%eax, %eax
	je	.L97
	movq	32(%rsp), %rax
	movq	(%rsp), %r10
	movq	16(%rax), %rdx
	movq	8(%rax), %rax
	cmpq	$1, %rax
	jne	.L92
	cmpq	$2, %rdx
	jne	.L92
	movq	$1, 176(%r15)
	jmp	.L97
.L73:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	152(%r10), %rdi
	movq	%rbp, %rsi
	call	runtime_pool_private_root_verify_native@PLT
	testq	%rax, %rax
	jne	.L75
	movq	%rbp, %rdi
	call	cv_owned
	testl	%eax, %eax
	je	.L123
.L188:
	movq	112(%rsp), %rax
	xorl	%ecx, %ecx
	movq	%rax, 24(%rsp)
	movq	120(%rsp), %rax
	movq	%rax, 16(%rsp)
	jmp	.L80
.L66:
	movq	%r14, %rax
	orq	%r11, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	cmpq	$192, %r9
	jne	.L61
	cmpq	$0, 216(%r15)
	jne	.L61
	movabsq	$3544423424272060488, %rax
	addq	%r8, %rsi
	cmpq	%rax, (%rsi)
	jne	.L61
	cmpq	$0, 8(%rsi)
	jne	.L61
	cmpq	$0, 24(%rsi)
	jne	.L61
	movq	248(%r10), %rax
	movl	$1, %ecx
	testq	%rax, %rax
	jne	.L80
.L108:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, 260(%r10,%rax)
	addq	$1, %rax
	cmpq	$192, %rax
	jne	.L108
	xorl	%ecx, %ecx
	movq	$1, 248(%r10)
	jmp	.L80
.L67:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	%r14, %rax
	orq	%r11, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	152(%r15), %rdi
	testq	%rdi, %rdi
	je	.L107
	call	runtime_pool_agent_snapshot_free_native@PLT
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L58
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	movq	%rax, 152(%r15)
	jmp	.L80
.L68:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	%r14, %rax
	orq	%r11, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	168(%r10), %rax
	movq	(%rax), %rcx
	cmpq	$1, %rcx
	jbe	.L80
	jmp	.L61
.L63:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	cmpq	$192, %r11
	jne	.L61
	movq	248(%r10), %rax
	cmpq	$1, %rax
	ja	.L61
	testq	%rax, %rax
	je	.L77
	addq	$260, %r10
	movl	$1, %ecx
	movq	$192, 16(%rsp)
	movq	%r10, 24(%rsp)
	jmp	.L84
.L64:
	movq	%r9, %rax
	orq	%r8, %rax
	orq	%r14, %rax
	orq	%r11, %rax
	orq	248(%rsp), %rax
	orq	256(%rsp), %rax
	jne	.L61
	movq	184(%r10), %rdi
	call	*192(%r10)
	movq	%rax, %rcx
	cmpq	$1, %rax
	jbe	.L80
	jmp	.L61
.L74:
	cmpq	$1, 248(%rsp)
	jne	.L61
	orq	%r9, %r8
	orq	256(%rsp), %r8
	jne	.L61
	movq	144(%r10), %rdi
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	%rbp, %r9
	movl	$1, %esi
	call	runtime_pool_profile_verify_native@PLT
	testq	%rax, %rax
	jne	.L75
	movq	%rbp, %rdi
	call	cv_profile_result
	testl	%eax, %eax
	jne	.L188
	jmp	.L123
.L92:
	cmpq	$13, %rax
	jne	.L93
	cmpq	$1, %rdx
	jne	.L93
	movq	208(%r10), %rdi
	leaq	48(%rsp), %rbx
	pxor	%xmm0, %xmm0
	movq	$1, 176(%r15)
	movq	160(%r15), %rsi
	movq	168(%r15), %rdx
	movq	%rbx, %rcx
	movaps	%xmm0, 48(%rsp)
	call	runtime_pool_validation_native_drop@PLT
	movq	%rbx, %rdi
	testl	%eax, %eax
	je	.L192
	call	runtime_pool_validation_native_event_free@PLT
	jmp	.L189
.L93:
	subq	$1, %rax
	jne	.L123
	subq	$1, %rdx
	je	.L97
	jmp	.L123
.L192:
	call	cv_validation_event
	testl	%eax, %eax
	je	.L95
	movq	48(%rsp), %rax
	cmpq	$4, 8(%rax)
	je	.L193
.L95:
	movq	%rbx, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	cmpq	$0, 176(%r15)
	je	.L97
	jmp	.L123
.L193:
	cmpq	$7, 16(%rax)
	jne	.L95
	testb	$4, 24(%rax)
	je	.L95
	xorl	%ecx, %ecx
	movq	%rcx, 176(%r15)
	jmp	.L95
	.size	cv_action, .-cv_action
	.p2align 4
	.type	cv_drop, @function
cv_drop:
	cmpq	$0, 200(%rdi)
	jne	.L207
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$32, %rsp
	cmpq	$0, 176(%rdi)
	jne	.L211
	movq	152(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L199
.L213:
	call	runtime_pool_agent_snapshot_free_native@PLT
	testq	%rax, %rax
	jne	.L194
	movq	$0, 152(%rbx)
.L199:
	movq	$1, 200(%rbx)
	xorl	%eax, %eax
.L194:
	addq	$32, %rsp
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L211:
	movq	144(%rdi), %rax
	movq	160(%rdi), %rsi
	leaq	16(%rsp), %rcx
	pxor	%xmm0, %xmm0
	movq	168(%rdi), %rdx
	movq	%rcx, 8(%rsp)
	movq	208(%rax), %rdi
	movaps	%xmm0, 16(%rsp)
	call	runtime_pool_validation_native_drop@PLT
	movq	8(%rsp), %rcx
	testl	%eax, %eax
	jne	.L197
	movq	16(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L197
	movq	24(%rsp), %rax
	movl	$4294966943, %esi
	subq	$96, %rax
	cmpq	%rax, %rsi
	jnb	.L212
.L197:
	movq	%rcx, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	movl	$4294967292, %eax
	jmp	.L194
	.p2align 4,,10
	.p2align 3
.L207:
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L212:
	movabsq	$3544386036934070344, %rsi
	cmpq	%rsi, (%rdx)
	jne	.L197
	cmpq	48(%rdx), %rax
	jne	.L197
	movq	$0, 176(%rbx)
	movq	%rcx, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	movq	152(%rbx), %rdi
	testq	%rdi, %rdi
	jne	.L213
	jmp	.L199
	.size	cv_drop, .-cv_drop
	.p2align 4
	.type	cv_check_profile, @function
cv_check_profile:
	movq	%rdx, %rax
	movl	$22, %edx
	testq	%rdi, %rdi
	je	.L236
	cmpq	(%rdi), %rdi
	je	.L239
.L236:
	movl	%edx, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L239:
	movabsq	$3553414143770841160, %r8
	cmpq	%r8, 8(%rdi)
	jne	.L236
	cmpq	24(%rdi), %rdi
	jne	.L236
	cmpq	$0, 208(%rdi)
	je	.L236
	movq	144(%rdi), %r11
	testq	%r11, %r11
	je	.L236
	cmpq	$0, 152(%rdi)
	je	.L236
	cmpq	$0, 160(%rdi)
	je	.L236
	movq	168(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L236
	movq	(%rsi), %r8
	cmpq	%rdi, %r8
	jne	.L236
	pushq	%r15
	movq	%rcx, %r10
	movq	%rax, %r15
	movl	$14, %ecx
	pushq	%r14
	xorl	%eax, %eax
	pushq	%rbx
	addq	$-128, %rsp
	movq	8(%rsi), %rdx
	leaq	16(%rsp), %rdi
	leaq	16(%rsp), %r9
	rep stosq
	movq	16(%rsi), %rcx
	movq	%r11, %rdi
	movq	%r10, %rsi
	call	runtime_pool_profile_verify_native@PLT
	movl	$71, %edx
	testq	%rax, %rax
	jne	.L216
	leaq	16(%rsp), %rdi
	movl	%edx, 12(%rsp)
	call	cv_profile_result
	movl	$71, %edx
	testl	%eax, %eax
	jne	.L240
.L216:
	cmpq	$0, 80(%rsp)
	je	.L214
	leaq	16(%rsp), %rdi
	movl	%edx, 12(%rsp)
	call	runtime_pool_profile_result_free_native@PLT
	movl	12(%rsp), %edx
	testq	%rax, %rax
	movl	$71, %eax
	cmovne	%eax, %edx
.L214:
	subq	$-128, %rsp
	movl	%edx, %eax
	popq	%rbx
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L240:
	movq	16(%rsp), %rax
	movq	24(%rsp), %rbx
	movq	%r15, %rdi
	movq	8(%rax), %rsi
	leaq	256(%rax), %rdx
	leaq	-256(%rbx), %rcx
	call	runtime_pool_validation_native_error_copy@PLT
	movl	%eax, %edx
	jmp	.L216
	.size	cv_check_profile, .-cv_check_profile
	.p2align 4
	.type	cv_owner_boundary, @function
cv_owner_boundary:
	endbr64
	movl	$3, %ecx
	jmp	cv_check_profile
	.size	cv_owner_boundary, .-cv_owner_boundary
	.p2align 4
	.type	cv_worker_full, @function
cv_worker_full:
	endbr64
	movl	$2, %ecx
	jmp	cv_check_profile
	.size	cv_worker_full, .-cv_worker_full
	.p2align 4
	.type	cv_owner_full, @function
cv_owner_full:
	endbr64
	movl	$2, %ecx
	jmp	cv_check_profile
	.size	cv_owner_full, .-cv_owner_full
	.p2align 4
	.type	pc_map_grow, @function
pc_map_grow:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L250
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L250
	leaq	4095(%rsi), %rbx
	movq	%rdi, %rbp
	xorl	%edi, %edi
	xorl	%r9d, %r9d
	andq	$-4096, %rbx
	movl	$34, %r10d
	movl	$9, %eax
	movq	%rdi, %rdx
	leaq	8192(%rbx), %r15
	movq	$-1, %r8
	movq	%r15, %rsi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L244
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbx, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L262
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L247
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L247
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L248:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L248
.L247:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L249
	movq	16(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L249:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L244:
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
.L262:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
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
.L250:
	movq	$-22, %r14
	jmp	.L244
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.globl	runtime_pool_core_verification_new_native
	.type	runtime_pool_core_verification_new_native, @function
runtime_pool_core_verification_new_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$104, %rsp
	cmpq	$0, 168(%rsp)
	je	.L266
	movq	168(%rsp), %rax
	movq	%rdi, %rbp
	movq	$0, (%rax)
	testq	%rdi, %rdi
	je	.L266
	testq	%rsi, %rsi
	je	.L266
	testq	%rdx, %rdx
	sete	%al
	testq	%rcx, %rcx
	sete	%dil
	orb	%dil, %al
	jne	.L266
	movq	%r8, %rbx
	testq	%r8, %r8
	je	.L266
	testb	$7, %r8b
	jne	.L266
	movq	(%r8), %rax
	cmpq	$1, %rax
	ja	.L266
	movq	%r9, %rdi
	movq	%r9, (%rsp)
	movq	%rcx, %r12
	movq	%rdx, %r15
	movq	%rcx, 8(%rsp)
	movq	%rsi, %r14
	movq	%rsi, %r13
	call	pool_validation_native_serial_valid@PLT
	cmpq	$0, 160(%rsp)
	je	.L266
	testl	%eax, %eax
	je	.L266
	movq	160(%rsp), %rax
	cmpq	$0, 8(%rax)
	je	.L266
	cmpq	$0, 16(%rax)
	je	.L266
	movq	%r12, %rdi
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L266
	movq	%r12, %rdx
	movq	%r14, %rsi
	movq	%r15, %rdi
	call	runtime_pool_private_root_core_identity_native@PLT
	testq	%rax, %rax
	jne	.L266
	movq	%rbp, %rax
	leaq	64(%rbp), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L267:
	cmpq	$0, (%rax)
	je	.L266
	addq	$8, %rax
	cmpq	%rax, %rdx
	jne	.L267
	leaq	56(%rsp), %rdx
	leaq	48(%rsp), %rsi
	movq	%r13, %rdi
	movq	$0, 48(%rsp)
	movq	$0, 56(%rsp)
	call	runtime_pool_profile_view_native@PLT
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L263
	movq	48(%rsp), %rcx
	movq	%rcx, 16(%rsp)
	testq	%rcx, %rcx
	je	.L266
	movq	56(%rsp), %rax
	leaq	-256(%rax), %rdx
	cmpq	$2096896, %rdx
	ja	.L266
	movabsq	$3544421156780986440, %rdx
	cmpq	%rdx, (%rcx)
	jne	.L266
	cmpq	$0, 8(%rcx)
	jne	.L266
	movq	16(%rcx), %rdx
	testq	%rdx, %rdx
	jne	.L266
	movq	$0, 24(%rsp)
	movl	$256, %ecx
	movq	$0, 32(%rsp)
.L271:
	movq	16(%rsp), %rsi
	movq	32(%rsi,%rdx,8), %rsi
	cmpq	%rcx, %rax
	jb	.L266
	cmpq	$4096, %rsi
	ja	.L266
	movq	%rax, %rdi
	subq	%rcx, %rdi
	cmpq	%rsi, %rdi
	jb	.L266
	leaq	(%rsi,%rcx), %rdi
	cmpq	$2, %rdx
	je	.L298
	addq	$1, %rdx
	cmpq	$4, %rdx
	jne	.L269
	movq	16(%rsp), %rcx
	subq	%rdi, %rax
	cmpq	192(%rcx), %rax
	jne	.L266
	leaq	200(%rcx), %rax
	leaq	256(%rcx), %rdx
.L272:
	movq	(%rax), %r12
	testq	%r12, %r12
	jne	.L266
	addq	$8, %rax
	cmpq	%rdx, %rax
	jne	.L272
	xorl	%eax, %eax
	leaq	64(%rsp), %rdi
	movl	$8, %ecx
	movl	$456, %edx
	rep stosl
	leaq	64(%rsp), %rax
	movl	$456, %esi
	movq	%rax, %rdi
	movq	%rax, 40(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L273
	movq	72(%rsp), %r14
	movq	%rbp, %rsi
	movl	$16, %ecx
	xorl	%r10d, %r10d
	movdqa	64(%rsp), %xmm0
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%r12, %rdx
	movabsq	$3553414143770841160, %rax
	movq	%r14, (%r14)
	leaq	80(%r14), %rdi
	movq	%rax, 8(%r14)
	movq	8(%rsp), %rax
	movups	%xmm0, 16(%r14)
	movdqa	80(%rsp), %xmm0
	movups	%xmm0, 32(%r14)
	rep movsl
	movq	%rax, 160(%r14)
	movq	(%rsp), %rax
	movq	%r12, %rdi
	movq	%r13, 144(%r14)
	movq	%r12, %rsi
	movq	%rax, 176(%r14)
	movq	160(%rsp), %rax
	movq	%r15, 152(%r14)
	movq	%rbx, 168(%r14)
	movdqu	(%rax), %xmm0
	movups	%xmm0, 184(%r14)
	movq	16(%rax), %rax
	movq	%rax, 200(%r14)
	movl	$186, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	32(%rsp), %rsi
	movq	%rax, 216(%r14)
	subq	$1, %rax
	leaq	48(%r14), %r15
	movq	%rsi, 224(%r14)
	movq	24(%rsp), %rsi
	movq	%rsi, 232(%r14)
	cmpq	$-4097, %rax
	ja	.L274
	movq	56(%rsp), %rsi
	movl	$2097152, %edx
	leaq	48(%r14), %rdi
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L274
	movq	56(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L278
	movq	56(%r14), %rcx
	movq	16(%rsp), %rdi
	xorl	%eax, %eax
.L277:
	movzbl	(%rdi,%rax), %esi
	movb	%sil, (%rcx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rdx
	jne	.L277
.L278:
	movq	48(%r14), %rax
	movq	64(%r14), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	%rax, 8(%rsp)
	leaq	4096(%rax), %rdi
	subq	$8192, %rsi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L274
	movq	8(%rbp), %rdi
	movq	(%rsp), %rdx
	movq	%rbx, %rsi
	call	runtime_pool_validation_native_create@PLT
	movq	%rax, 208(%r14)
	testq	%rax, %rax
	je	.L274
	movq	168(%rsp), %rax
	movq	%r14, (%rax)
	jmp	.L263
	.p2align 4,,10
	.p2align 3
.L266:
	movl	$4294967295, %r12d
.L263:
	addq	$104, %rsp
	movq	%r12, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L298:
	movq	%rsi, 24(%rsp)
	movl	$3, %edx
	movq	%rcx, 32(%rsp)
.L269:
	movq	%rdi, %rcx
	jmp	.L271
.L274:
	movq	%r15, %rdi
	call	pc_map_drop
	movq	40(%rsp), %rdi
	movq	%r14, 72(%rsp)
	call	pc_map_drop
.L273:
	movl	$4294967292, %r12d
	jmp	.L263
	.size	runtime_pool_core_verification_new_native, .-runtime_pool_core_verification_new_native
	.p2align 4
	.globl	runtime_pool_core_verification_start_native
	.type	runtime_pool_core_verification_start_native, @function
runtime_pool_core_verification_start_native:
	endbr64
	testq	%r8, %r8
	je	.L352
	pushq	%r15
	movq	%rdx, %r15
	pushq	%r14
	movq	%rcx, %r14
	pushq	%r13
	movq	%r8, %r13
	pushq	%r12
	movq	%rsi, %r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$56, %rsp
	movq	$0, (%r8)
	call	cv_valid
	testb	$1, %al
	je	.L302
	cmpq	$3, %rsi
	ja	.L302
	testq	%rsi, %rsi
	jne	.L305
	movq	%r15, %rax
	orq	%rcx, %rax
	jne	.L302
	xorl	%eax, %eax
	movl	$1, %edx
	lock cmpxchgl	%edx, 256(%rdi)
	jne	.L353
.L305:
	movq	240(%rbx), %rax
	leaq	240(%rbx), %rdx
.L304:
	cmpq	$-1, %rax
	je	.L351
	leaq	1(%rax), %rcx
	lock cmpxchgq	%rcx, (%rdx)
	jne	.L304
	pxor	%xmm0, %xmm0
	leaq	16(%rsp), %rdi
	movl	$232, %edx
	movl	$232, %esi
	movaps	%xmm0, 16(%rsp)
	movaps	%xmm0, 32(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L309
	movq	24(%rsp), %rbp
	movdqa	16(%rsp), %xmm0
	movabsq	$3553992486887051336, %rax
	movups	%xmm0, 16(%rbp)
	movdqa	32(%rsp), %xmm0
	movq	%rbp, 0(%rbp)
	movq	%rax, 8(%rbp)
	movq	%rbx, 144(%rbp)
	movq	%r12, 216(%rbp)
	movups	%xmm0, 32(%rbp)
	movq	248(%rbx), %rcx
	cmpq	$1, %rcx
	ja	.L310
	leaq	(%rcx,%rcx,2), %rax
	movq	%rcx, 8(%rsp)
	leaq	48(%rbp), %rdi
	movl	$4416, %edx
	salq	$6, %rax
	movq	%rax, %rcx
	movq	232(%rbx), %rax
	movq	%rcx, (%rsp)
	leaq	128(%rcx,%rax), %rsi
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L310
	leaq	80(%rbp), %rdi
	movl	$4259840, %edx
	movl	$512, %esi
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L310
	leaq	112(%rbp), %rdi
	movl	$2097216, %edx
	movl	$256, %esi
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L310
	movq	56(%rbp), %rax
	movq	8(%rsp), %rcx
	movabsq	$3544386032638316616, %rsi
	movq	%rsi, (%rax)
	movq	56(%rbp), %rax
	movq	(%rsp), %rsi
	movq	%r12, 8(%rax)
	movq	56(%rbp), %rax
	movq	%r15, 16(%rax)
	movq	56(%rbp), %rax
	movq	%r14, 24(%rax)
	movq	56(%rbp), %rax
	movq	%rcx, 32(%rax)
	movq	216(%rbx), %rdx
	movq	56(%rbp), %rax
	movq	%rdx, 40(%rax)
	movq	56(%rbp), %rax
	movq	232(%rbx), %rdx
	movq	%rdx, 72(%rax)
	movq	56(%rbp), %rax
	movq	%rsi, 80(%rax)
	movq	232(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L311
	movq	56(%rbp), %r8
	movq	224(%rbx), %rsi
	xorl	%eax, %eax
	addq	56(%rbx), %rsi
	.p2align 5
	.p2align 4
	.p2align 3
.L312:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, 128(%r8,%rax)
	addq	$1, %rax
	cmpq	%rax, %rdi
	jne	.L312
.L311:
	testq	%rcx, %rcx
	je	.L313
	movq	232(%rbx), %rcx
	xorl	%eax, %eax
	addq	56(%rbp), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L314:
	movzbl	260(%rbx,%rax), %edx
	movb	%dl, 128(%rcx,%rax)
	addq	$1, %rax
	cmpq	$192, %rax
	jne	.L314
.L313:
	movq	64(%rbp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	48(%rbp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L310
	movq	%rbp, 0(%r13)
	jmp	.L299
	.p2align 4,,10
	.p2align 3
.L310:
	movq	48(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L315
	movq	64(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L315:
	movq	80(%rbp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 48(%rbp)
	movups	%xmm0, 64(%rbp)
	testq	%rdi, %rdi
	je	.L316
	movq	96(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L316:
	movq	112(%rbp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 80(%rbp)
	movups	%xmm0, 96(%rbp)
	testq	%rdi, %rdi
	je	.L317
	movq	128(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L317:
	pxor	%xmm0, %xmm0
	movups	%xmm0, 112(%rbp)
	movups	%xmm0, 128(%rbp)
.L309:
	movq	16(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L318
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	32(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L318:
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 16(%rsp)
	movaps	%xmm0, 32(%rsp)
	lock subq	$1, 240(%rbx)
.L351:
	testq	%r12, %r12
	je	.L307
.L308:
	movl	$4294967292, %eax
.L299:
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
.L302:
	addq	$56, %rsp
	movl	$4294967295, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L307:
	movl	$0, 256(%rbx)
	jmp	.L308
	.p2align 4,,10
	.p2align 3
.L352:
	movl	$4294967295, %eax
	ret
.L353:
	movl	$4294967289, %eax
	jmp	.L299
	.size	runtime_pool_core_verification_start_native, .-runtime_pool_core_verification_start_native
	.p2align 4
	.globl	runtime_pool_core_verification_poll_native
	.type	runtime_pool_core_verification_poll_native, @function
runtime_pool_core_verification_poll_native:
	endbr64
	movl	$4294967295, %ecx
	testq	%rdi, %rdi
	je	.L399
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
	cmpq	(%rdi), %rdi
	je	.L402
.L354:
	addq	$8, %rsp
	movq	%rcx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L402:
	movabsq	$3553992486887051336, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L354
	cmpq	24(%rdi), %rdi
	jne	.L354
	movq	144(%rdi), %rdi
	call	cv_valid
	testl	%eax, %eax
	je	.L354
	leaq	224(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %esi
	lock cmpxchgl	%esi, (%rdx)
	jne	.L374
	cmpq	$0, 200(%rbx)
	jne	.L356
	cmpq	$0, 208(%rbx)
	jne	.L356
	cmpq	$0, 184(%rbx)
	jne	.L397
	movl	$4294967248, %ebp
	movl	$4294967280, %r12d
	movabsq	$3616443635283937096, %r13
	.p2align 4
	.p2align 3
.L357:
	movq	144(%rbx), %rax
	movq	136(%rbx), %rcx
	movq	120(%rbx), %rdx
	movq	72(%rbx), %rsi
	movq	56(%rbx), %rdi
	movq	104(%rbx), %r9
	movq	88(%rbx), %r8
	call	*80(%rax)
	movq	%rax, %rcx
	cmpq	%rbp, %rax
	je	.L403
	cmpq	%r12, %rax
	jne	.L364
	movq	%rbx, %rdi
	call	cv_action
	movq	%rax, %rcx
	testq	%rax, %rax
	je	.L357
	movl	$4294967263, %eax
	cmpq	%rax, %rcx
	jne	.L359
.L367:
	movl	$4294967263, %ecx
.L356:
	movq	%rcx, %rax
	movl	$0, 224(%rbx)
	addq	$8, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L399:
	movq	%rcx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L403:
	movq	120(%rbx), %rax
	cmpq	%r13, (%rax)
	jne	.L393
	cmpq	$0, 24(%rax)
	jne	.L393
	movq	8(%rax), %rdx
	cmpq	$1, %rdx
	je	.L404
	cmpq	$2, %rdx
	jne	.L393
	leaq	112(%rbx), %rdi
	movl	$2097216, %edx
.L361:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L393
	cmpq	%rsi, %rdx
	jb	.L393
	call	pc_map_grow
	testq	%rax, %rax
	je	.L357
	movl	$4294967292, %ecx
	.p2align 4
	.p2align 3
.L359:
	cmpq	$0, 184(%rbx)
	jne	.L356
	movq	$1, 208(%rbx)
	jmp	.L356
	.p2align 4,,10
	.p2align 3
.L404:
	leaq	80(%rbx), %rdi
	movl	$4259840, %edx
	jmp	.L361
	.p2align 4,,10
	.p2align 3
.L393:
	movl	$4294967295, %ecx
	jmp	.L359
	.p2align 4,,10
	.p2align 3
.L397:
	movq	192(%rbx), %rcx
	jmp	.L356
	.p2align 4,,10
	.p2align 3
.L364:
	movl	$4294967263, %eax
	cmpq	%rax, %rcx
	je	.L367
	leaq	-64(%rcx), %rax
	movl	$4294966975, %edx
	cmpq	%rax, %rdx
	jb	.L393
	cmpq	%rcx, 136(%rbx)
	jb	.L393
	movabsq	$3544386036933283912, %rsi
	movq	120(%rbx), %rdx
	cmpq	%rsi, (%rdx)
	jne	.L393
	movq	8(%rdx), %rsi
	cmpq	%rsi, 216(%rbx)
	jne	.L393
	movq	16(%rdx), %rsi
	cmpq	$2, %rsi
	ja	.L393
	cmpq	$1, 24(%rdx)
	ja	.L393
	cmpq	32(%rdx), %rax
	jne	.L393
	cmpq	$0, 48(%rdx)
	jne	.L393
	cmpq	$0, 56(%rdx)
	jne	.L393
	testq	%rsi, %rsi
	sete	%dl
	cmpq	$64, %rcx
	sete	%al
	cmpb	%al, %dl
	jne	.L393
	cmpq	$0, 152(%rbx)
	jne	.L393
	cmpq	$0, 176(%rbx)
	jne	.L393
	movq	$1, 184(%rbx)
	movq	%rcx, 192(%rbx)
	jmp	.L356
.L374:
	movl	$4294967289, %ecx
	jmp	.L354
	.size	runtime_pool_core_verification_poll_native, .-runtime_pool_core_verification_poll_native
	.p2align 4
	.globl	runtime_pool_core_verification_result_native
	.type	runtime_pool_core_verification_result_native, @function
runtime_pool_core_verification_result_native:
	endbr64
	movq	%rdi, %rcx
	testq	%rsi, %rsi
	je	.L406
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L411
	movq	$0, (%rdx)
	testq	%rdi, %rdi
	je	.L411
	cmpq	(%rdi), %rdi
	je	.L418
.L411:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L406:
	testq	%rdx, %rdx
	je	.L411
	movq	$0, (%rdx)
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L418:
	movabsq	$3553992486887051336, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L411
	cmpq	24(%rdi), %rdi
	jne	.L411
	movq	144(%rdi), %rdi
	movq	%rdx, %r8
	call	cv_valid
	testl	%eax, %eax
	je	.L411
	cmpq	$0, 184(%rcx)
	je	.L411
	cmpq	$0, 200(%rcx)
	jne	.L411
	cmpq	$0, 208(%rcx)
	jne	.L411
	movl	224(%rcx), %eax
	testl	%eax, %eax
	jne	.L411
	movq	120(%rcx), %rax
	movq	%rax, (%rsi)
	movq	192(%rcx), %rax
	movq	%rax, (%r8)
	ret
	.size	runtime_pool_core_verification_result_native, .-runtime_pool_core_verification_result_native
	.p2align 4
	.globl	runtime_pool_core_verification_drop_native
	.type	runtime_pool_core_verification_drop_native, @function
runtime_pool_core_verification_drop_native:
	endbr64
	movl	$4294967295, %ecx
	testq	%rdi, %rdi
	je	.L430
	pushq	%rbx
	movq	%rdi, %rbx
	cmpq	(%rdi), %rdi
	je	.L433
.L419:
	movq	%rcx, %rax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L433:
	movabsq	$3553992486887051336, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L419
	cmpq	24(%rdi), %rdi
	jne	.L419
	movq	144(%rdi), %rdi
	call	cv_valid
	testl	%eax, %eax
	je	.L419
	leaq	224(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L426
	movq	%rbx, %rdi
	call	cv_drop
	movq	%rax, %rcx
	movl	$0, 224(%rbx)
	movq	%rcx, %rax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L430:
	movq	%rcx, %rax
	ret
.L426:
	movl	$4294967289, %ecx
	jmp	.L419
	.size	runtime_pool_core_verification_drop_native, .-runtime_pool_core_verification_drop_native
	.p2align 4
	.globl	runtime_pool_core_verification_free_request_native
	.type	runtime_pool_core_verification_free_request_native, @function
runtime_pool_core_verification_free_request_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%rbp
	movl	$4294967295, %ebp
	pushq	%rbx
	subq	$40, %rsp
	testq	%rdi, %rdi
	je	.L434
	movq	%rdi, %rbx
	cmpq	(%rdi), %rdi
	je	.L464
.L434:
	addq	$40, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L464:
	movabsq	$3553992486887051336, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L434
	cmpq	24(%rdi), %rdi
	jne	.L434
	movq	144(%rdi), %rdi
	call	cv_valid
	testl	%eax, %eax
	je	.L434
	leaq	224(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L448
	movq	%rbx, %rdi
	call	cv_drop
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L465
	movdqu	16(%rbx), %xmm0
	movq	48(%rbx), %rdi
	movq	144(%rbx), %r14
	movq	216(%rbx), %r15
	movaps	%xmm0, (%rsp)
	movdqu	32(%rbx), %xmm0
	movaps	%xmm0, 16(%rsp)
	testq	%rdi, %rdi
	je	.L437
	movq	64(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%rbp, %rdx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L437:
	movq	80(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 48(%rbx)
	movups	%xmm0, 64(%rbx)
	testq	%rdi, %rdi
	je	.L438
	movq	96(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L438:
	movq	112(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 80(%rbx)
	movups	%xmm0, 96(%rbx)
	testq	%rdi, %rdi
	je	.L439
	movq	128(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L439:
	movq	(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 112(%rbx)
	movups	%xmm0, 128(%rbx)
	testq	%rdi, %rdi
	je	.L440
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	16(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L440:
	lock subq	$1, 240(%r14)
	testq	%r15, %r15
	jne	.L434
	movq	%rbp, %rax
	movl	$0, 256(%r14)
	addq	$40, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L465:
	movq	%rbp, %rax
	movl	$0, 224(%rbx)
	addq	$40, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
.L448:
	movl	$4294967289, %ebp
	jmp	.L434
	.size	runtime_pool_core_verification_free_request_native, .-runtime_pool_core_verification_free_request_native
	.p2align 4
	.globl	runtime_pool_core_verification_snapshot_native
	.type	runtime_pool_core_verification_snapshot_native, @function
runtime_pool_core_verification_snapshot_native:
	endbr64
	testq	%rsi, %rsi
	je	.L467
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L491
	pushq	%r14
	movq	%rsi, %r14
	pushq	%rbx
	movq	%rdx, %rbx
	subq	$40, %rsp
	movq	$0, (%rdx)
	call	cv_valid
	testl	%eax, %eax
	je	.L493
	leaq	16(%rsp), %rdx
	movq	208(%rdi), %rdi
	pxor	%xmm0, %xmm0
	movq	%rdx, %rsi
	movq	%rdx, 8(%rsp)
	movaps	%xmm0, 16(%rsp)
	call	runtime_pool_validation_native_snapshot@PLT
	movq	8(%rsp), %rdx
	testl	%eax, %eax
	movl	$4294967295, %eax
	je	.L494
.L473:
	movq	%rdx, %rdi
	movq	%rax, 8(%rsp)
	call	runtime_pool_validation_native_event_free@PLT
	movq	8(%rsp), %rax
	addq	$40, %rsp
	popq	%rbx
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L494:
	movq	16(%rsp), %rcx
	testq	%rcx, %rcx
	je	.L473
	movq	24(%rsp), %rsi
	movl	$4294966943, %r8d
	leaq	-96(%rsi), %rdi
	cmpq	%rdi, %r8
	jb	.L473
	movabsq	$3544386036934070344, %r8
	cmpq	%r8, (%rcx)
	jne	.L473
	cmpq	%rdi, 48(%rcx)
	jne	.L473
	cmpq	$96, %rsi
	jne	.L473
	cmpq	$12, 8(%rcx)
	jne	.L473
	movq	16(%rcx), %rax
	testq	%rax, %rax
	jne	.L481
	movq	56(%rcx), %rsi
	movq	%rsi, (%r14)
	movq	24(%rcx), %rcx
	andl	$1, %ecx
	movq	%rcx, (%rbx)
	jmp	.L473
	.p2align 4,,10
	.p2align 3
.L467:
	testq	%rdx, %rdx
	je	.L491
	movq	$0, (%rdx)
.L491:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L493:
	addq	$40, %rsp
	movl	$4294967295, %eax
	popq	%rbx
	popq	%r14
	ret
.L481:
	movl	$4294967295, %eax
	jmp	.L473
	.size	runtime_pool_core_verification_snapshot_native, .-runtime_pool_core_verification_snapshot_native
	.p2align 4
	.globl	runtime_pool_core_verification_wake_fd_native
	.type	runtime_pool_core_verification_wake_fd_native, @function
runtime_pool_core_verification_wake_fd_native:
	endbr64
	testq	%rdi, %rdi
	je	.L495
	cmpq	(%rdi), %rdi
	jne	.L495
	movabsq	$3553414143770841160, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L495
	cmpq	24(%rdi), %rdi
	je	.L508
.L495:
	movl	$-1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L508:
	movq	208(%rdi), %rax
	testq	%rax, %rax
	je	.L495
	cmpq	$0, 144(%rdi)
	je	.L495
	cmpq	$0, 152(%rdi)
	je	.L495
	cmpq	$0, 160(%rdi)
	je	.L495
	cmpq	$0, 168(%rdi)
	je	.L495
	movq	%rax, %rdi
	jmp	runtime_pool_validation_native_wake_descriptor@PLT
	.size	runtime_pool_core_verification_wake_fd_native, .-runtime_pool_core_verification_wake_fd_native
	.p2align 4
	.globl	runtime_pool_core_verification_free_native
	.type	runtime_pool_core_verification_free_native, @function
runtime_pool_core_verification_free_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%rbp
	movl	$4294967295, %ebp
	pushq	%rbx
	subq	$8, %rsp
	testq	%rdi, %rdi
	je	.L509
	movq	%rdi, %rbx
	cmpq	(%rdi), %rdi
	je	.L536
.L509:
	addq	$8, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L536:
	movabsq	$3553414143770841160, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L509
	cmpq	24(%rdi), %rdi
	jne	.L509
	cmpq	$0, 208(%rdi)
	je	.L509
	cmpq	$0, 144(%rdi)
	je	.L509
	cmpq	$0, 152(%rdi)
	je	.L509
	cmpq	$0, 160(%rdi)
	je	.L509
	cmpq	$0, 168(%rdi)
	je	.L509
	movq	240(%rdi), %rbp
	testq	%rbp, %rbp
	jne	.L513
	movq	208(%rdi), %rdi
	call	runtime_pool_validation_native_destroy@PLT
	testl	%eax, %eax
	je	.L512
	movl	$4294967292, %ebp
	cmpl	$16, %eax
	jne	.L509
.L513:
	addq	$8, %rsp
	movl	$4294967289, %ebp
	popq	%rbx
	movq	%rbp, %rax
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L512:
	movq	48(%rbx), %rdi
	movq	16(%rbx), %r14
	movq	32(%rbx), %r15
	testq	%rdi, %rdi
	je	.L514
	movq	64(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L514:
	pxor	%xmm0, %xmm0
	movq	%r14, %rdi
	movups	%xmm0, 48(%rbx)
	movups	%xmm0, 64(%rbx)
	testq	%r14, %r14
	je	.L509
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r15, %rsi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	addq	$8, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.size	runtime_pool_core_verification_free_native, .-runtime_pool_core_verification_free_native
	.hidden	hia_runtime_statx_native_validate
	.section	.note.GNU-stack,"",@progbits
	.section	.note.gnu.property,"a"
	.align 8
	.long	1f - 0f
	.long	4f - 1f
	.long	5
0:
	.string	"GNU"
1:
	.align 8
	.long	0xc0000002
	.long	3f - 2f
2:
	.long	0x3
3:
	.align 8
4:
