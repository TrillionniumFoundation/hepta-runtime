	.file	"pool_agent_snapshot_native_bridge.c"
	.text
	.p2align 4
	.type	agent_map_valid, @function
agent_map_valid:
	movq	(%rdi), %rax
	xorl	%edx, %edx
	testq	%rax, %rax
	je	.L1
	testl	$4095, %eax
	jne	.L1
	movq	16(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L1
	testl	$4095, %ecx
	jne	.L1
	movq	%rcx, %rsi
	addq	%rax, %rsi
	jc	.L1
	movq	24(%rdi), %rsi
	testq	%rsi, %rsi
	je	.L1
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L1
	subq	$4096, %rcx
	xorl	%edx, %edx
	subq	%rsi, %rcx
	addq	%rcx, %rax
	cmpq	%rax, 8(%rdi)
	sete	%dl
.L1:
	movl	%edx, %eax
	ret
	.size	agent_map_valid, .-agent_map_valid
	.p2align 4
	.type	agent_valid, @function
agent_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L15
	cmpq	(%rdi), %rdi
	je	.L40
.L15:
	ret
	.p2align 4,,10
	.p2align 3
.L40:
	movabsq	$3544418949218190152, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L15
	movq	%rdi, %r9
	leaq	48(%rdi), %rdi
	call	agent_map_valid
	testl	%eax, %eax
	je	.L15
	xorl	%eax, %eax
	cmpq	%r9, 56(%r9)
	jne	.L15
	cmpq	$288, 72(%r9)
	jne	.L15
	leaq	80(%r9), %rdi
	call	agent_map_valid
	testl	%eax, %eax
	je	.L15
	xorl	%eax, %eax
	cmpq	$4160, 104(%r9)
	ja	.L15
	leaq	112(%r9), %rdi
	call	agent_map_valid
	testl	%eax, %eax
	je	.L15
	xorl	%eax, %eax
	cmpq	$4288, 136(%r9)
	ja	.L15
	leaq	144(%r9), %rdi
	call	agent_map_valid
	testl	%eax, %eax
	je	.L15
	xorl	%eax, %eax
	cmpq	$196608, 168(%r9)
	ja	.L15
	cmpl	$-1, 232(%r9)
	jl	.L15
	cmpq	$2, 24(%r9)
	ja	.L15
	xorl	%eax, %eax
	cmpl	$0, 236(%r9)
	sete	%al
	ret
	.size	agent_valid, .-agent_valid
	.p2align 4
	.type	agent_result_valid, @function
agent_result_valid:
	xorl	%eax, %eax
	cmpq	$191, %rsi
	jbe	.L41
	cmpq	%rsi, 136(%rdi)
	jb	.L41
	movabsq	$3544423424272060488, %rcx
	movq	120(%rdi), %rdx
	cmpq	%rcx, (%rdx)
	jne	.L41
	movq	8(%rdx), %rcx
	cmpq	$2, %rcx
	ja	.L41
	movq	16(%rdx), %rdi
	cmpq	$4095, %rdi
	ja	.L41
	leaq	-192(%rsi), %r8
	cmpq	24(%rdx), %r8
	jne	.L41
	cmpq	$0, 56(%rdx)
	jne	.L41
	cmpq	$0, 176(%rdx)
	jne	.L41
	cmpq	$0, 184(%rdx)
	jne	.L41
	testq	%rcx, %rcx
	jne	.L43
	movq	32(%rdx), %rcx
	movslq	%ecx, %r8
	cmpq	%rcx, %r8
	jne	.L41
	cmpq	$192, %rsi
	jne	.L62
	testq	%rdi, %rdi
	je	.L76
.L62:
	xorl	%eax, %eax
.L41:
	ret
.L76:
	movl	$4294967295, %ecx
	cmpq	40(%rdx), %rcx
	jb	.L41
	cmpq	48(%rdx), %rcx
	jb	.L41
	cmpq	80(%rdx), %rcx
	jb	.L41
	xorl	%eax, %eax
	cmpq	88(%rdx), %rcx
	setnb	%al
	ret
	.p2align 4,,10
	.p2align 3
.L43:
	xorl	%eax, %eax
	cmpq	$192, %rsi
	je	.L41
	testq	%rdi, %rdi
	je	.L63
	cmpq	$2, %rcx
	je	.L41
.L63:
	leaq	32(%rdx), %rax
	addq	$192, %rdx
	jmp	.L45
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L78:
	addq	$8, %rax
	cmpq	%rdx, %rax
	je	.L77
.L45:
	cmpq	$0, (%rax)
	je	.L78
	xorl	%eax, %eax
	ret
.L77:
	movl	$1, %eax
	ret
	.size	agent_result_valid, .-agent_result_valid
	.p2align 4
	.type	agent_effect, @function
agent_effect:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$296, %rsp
	cmpq	$196608, 168(%rdi)
	jne	.L81
	movq	152(%rdi), %rbx
	leaq	160(%rsp), %rdx
	leaq	256(%rbx), %rax
	leaq	384(%rbx), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L82:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rax, %rcx
	jne	.L82
	movabsq	$3544430021341827144, %rax
	cmpq	%rax, 160(%rsp)
	jne	.L81
	movq	40(%rdi), %rax
	cmpq	$-1, %rax
	je	.L81
	addq	$1, %rax
	cmpq	%rax, 168(%rsp)
	jne	.L81
	cmpq	$0, 200(%rsp)
	jne	.L81
	movq	208(%rsp), %rax
	cmpq	$196608, %rax
	ja	.L81
	movl	$196608, %ecx
	movq	216(%rsp), %rsi
	movq	%rcx, %rdx
	subq	%rax, %rdx
	movq	%rsi, %r14
	cmpq	%rsi, %rdx
	jb	.L81
	movq	224(%rsp), %rsi
	cmpq	$196608, %rsi
	ja	.L81
	movq	232(%rsp), %rdx
	subq	%rsi, %rcx
	cmpq	%rdx, %rcx
	jb	.L81
	leaq	240(%rsp), %rcx
.L84:
	movq	(%rcx), %rbp
	testq	%rbp, %rbp
	jne	.L81
	addq	$8, %rcx
	leaq	288(%rsp), %r11
	cmpq	%r11, %rcx
	jne	.L84
	cmpq	$14, 176(%rsp)
	ja	.L81
	movq	176(%rsp), %rcx
	movq	%rdi, %r12
	leaq	.L86(%rip), %rdi
	movslq	(%rdi,%rcx,4), %rcx
	addq	%rdi, %rcx
	notrack jmp	*%rcx
	.section	.rodata
	.align 4
	.align 4
.L86:
	.long	.L81-.L86
	.long	.L99-.L86
	.long	.L98-.L86
	.long	.L97-.L86
	.long	.L96-.L86
	.long	.L95-.L86
	.long	.L94-.L86
	.long	.L93-.L86
	.long	.L92-.L86
	.long	.L91-.L86
	.long	.L90-.L86
	.long	.L89-.L86
	.long	.L88-.L86
	.long	.L87-.L86
	.long	.L85-.L86
	.text
.L133:
	leaq	-32768(%rsi), %rax
	cmpq	$65535, %rax
	ja	.L81
	movl	$98304, %eax
	subq	%rsi, %rax
	cmpq	%rdx, %rax
	jnb	.L134
	.p2align 4
	.p2align 3
.L81:
	movl	$4294967295, %ebp
.L79:
	addq	$296, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L85:
	cmpq	$1, 184(%rsp)
	jne	.L81
	movl	232(%r12), %ecx
	testl	%ecx, %ecx
	js	.L81
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	%rsi, %rax
	orq	%rdx, %rax
	orq	192(%rsp), %rax
	movq	%rax, %r15
	jne	.L81
	movslq	%ecx, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%r15, %rsi
	movq	%r15, %rdx
	movl	$-1, 232(%r12)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L100:
	movq	%rax, 336(%rbx)
	movabsq	$3544404732574388296, %rax
	movq	%rax, 256(%rbx)
	movq	168(%rsp), %rax
	movq	%r15, 344(%rbx)
	movq	%rax, 40(%r12)
	addq	$1, 240(%r12)
	jmp	.L79
.L87:
	cmpq	$114696, %rax
	setne	%al
	cmpq	$16, %r14
	setne	%cl
	orl	%ecx, %eax
	cmpq	$180560, %rsi
	setne	%cl
	orl	%ecx, %eax
	cmpq	$4096, %rdx
	setne	%dl
	orb	%dl, %al
	jne	.L81
	movdqu	184(%rsp), %xmm0
	movdqa	%xmm0, %xmm1
	psrldq	$8, %xmm1
	por	%xmm1, %xmm0
	movq	%xmm0, %rax
	testq	%rax, %rax
	jne	.L81
	movl	$8, %r9d
	leaq	180560(%rbx), %rdx
	leaq	114696(%rbx), %rdi
	movl	$4096, %ecx
	leaq	184656(%rbx), %r8
	movl	$16, %esi
	call	*208(%r12)
	xorl	%edx, %edx
	cmpq	$4097, %rax
	cmovb	%rax, %rdx
	movq	%rdx, %r15
	jmp	.L100
.L88:
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	184(%rsp), %rax
	orq	%rdi, %rax
	orq	192(%rsp), %rax
	jne	.L81
	cmpq	$24752, %rsi
	setne	%al
	cmpq	$16, %rdx
	setne	%dl
	orb	%dl, %al
	jne	.L81
	leaq	48(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$228, %eax
	movl	$1, %edi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L135
	movq	48(%rsp), %rax
	testq	%rax, %rax
	js	.L144
	movq	56(%rsp), %rsi
	cmpq	$999999999, %rsi
	ja	.L144
	movl	$1000000000, %edx
	movq	%rsi, %rdi
	mulq	%rdx
	sarq	$63, %rdi
	addq	%rsi, %rax
	adcq	%rdi, %rdx
	movq	%rax, 24752(%rbx)
	movq	%rdx, 24760(%rbx)
.L135:
	addq	$1, 280(%r12)
	xorl	%edx, %edx
	testq	%rcx, %rcx
	movq	%rcx, %rax
	sete	%dl
	salq	$4, %rdx
	movq	%rdx, %r15
	jmp	.L100
.L90:
	cmpq	$114696, %rax
	setne	%al
	cmpq	$180304, %rsi
	movq	%r14, %rsi
	setne	%cl
	orl	%ecx, %eax
	cmpq	$256, %rdx
	setne	%dl
	orl	%edx, %eax
	leaq	-64(%r14), %rdx
	cmpq	$65536, %rdx
	seta	%dl
	orb	%dl, %al
	jne	.L81
	movdqu	184(%rsp), %xmm0
	movdqa	%xmm0, %xmm1
	psrldq	$8, %xmm1
	por	%xmm1, %xmm0
	movq	%xmm0, %rax
	testq	%rax, %rax
	jne	.L81
	leaq	180304(%rbx), %rdx
	leaq	114696(%rbx), %rdi
	movl	$8, %r9d
	movl	$256, %ecx
	leaq	184656(%rbx), %r8
	call	*192(%r12)
	xorl	%edx, %edx
	cmpq	$257, %rax
	cmovb	%rax, %rdx
	movq	%rdx, %r15
	jmp	.L100
.L91:
	cmpq	$1, 184(%rsp)
	jne	.L81
	movl	232(%r12), %ecx
	testl	%ecx, %ecx
	js	.L81
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	192(%rsp), %rax
	jne	.L81
	testq	%rdx, %rdx
	je	.L81
	leaq	-24800(%rsi), %rax
	cmpq	$3, %rax
	ja	.L133
	movl	$24804, %eax
	subq	%rsi, %rax
	cmpq	%rax, %rdx
	jne	.L81
.L134:
	addq	%rbx, %rsi
	movslq	%ecx, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$45, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	addq	$1, 248(%r12)
	xorl	%r15d, %r15d
	testq	%rax, %rax
	js	.L100
	addq	%rax, 264(%r12)
	movq	%rax, %r15
	jmp	.L100
.L89:
	movq	184(%rsp), %rdi
	movq	%rdi, %r15
	testq	%rdi, %rdi
	jne	.L81
	movq	192(%rsp), %rcx
	cmpq	$98304, %rax
	setne	%al
	cmpq	$2, %rcx
	seta	%dil
	orl	%edi, %eax
	cmpq	$24768, %rsi
	setne	%sil
	orl	%esi, %eax
	cmpq	$32, %rdx
	setne	%dl
	orb	%dl, %al
	jne	.L81
	leaq	-1(%r14), %rax
	cmpq	$16384, %rax
	ja	.L81
	movzbl	98304(%rbx), %eax
	cmpq	%rax, %rcx
	jne	.L81
	movq	%r14, %rsi
	leaq	24768(%rbx), %rdx
	leaq	98304(%rbx), %rdi
	movl	$1184, %r9d
	leaq	184672(%rbx), %r8
	movl	$32, %ecx
	call	*200(%r12)
	movq	%r15, %rsi
	addq	$1, 272(%r12)
	cmpq	$32, %rax
	cmovbe	%rax, %rsi
	movq	%rsi, %r15
	jmp	.L100
.L92:
	cmpq	$1, 184(%rsp)
	jne	.L81
	movl	232(%r12), %ecx
	testl	%ecx, %ecx
	js	.L81
	cmpq	$16384, 192(%rsp)
	jne	.L81
	leaq	-24808(%rax), %rdi
	cmpq	$4, %rdi
	ja	.L81
	movl	$24813, %edi
	subq	%rax, %rdi
	cmpq	%r14, %rdi
	jne	.L81
	orq	%rdx, %rsi
	jne	.L81
	leaq	(%rbx,%rax), %rsi
	movslq	%ecx, %rdi
	movl	$16384, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$44, %eax
	movq	%r14, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jle	.L132
	addq	%rax, 256(%r12)
.L132:
	xorl	%r15d, %r15d
	jmp	.L100
.L93:
	cmpq	$1, 184(%rsp)
	jne	.L81
	cmpl	$0, 232(%r12)
	js	.L81
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	192(%rsp), %rax
	setne	%al
	cmpq	$24736, %rsi
	setne	%cl
	orb	%cl, %al
	jne	.L81
	cmpq	$16, %rdx
	jne	.L81
	xorl	%edx, %edx
	movl	$12, 16(%rsp)
	xorl	%eax, %eax
	movl	%edx, 56(%rsp)
	movq	%rax, 48(%rsp)
	xorl	%eax, %eax
.L128:
	movb	$0, 24736(%rbx,%rax)
	addq	$1, %rax
	cmpq	$16, %rax
	jne	.L128
	movslq	232(%r12), %rdi
	leaq	48(%rsp), %r10
	leaq	16(%rsp), %r8
	xorl	%r9d, %r9d
	movl	$55, %eax
	movl	$1, %esi
	movl	$17, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%r15d, %r15d
	testq	%rax, %rax
	jne	.L100
	movq	224(%rsp), %rcx
	xorl	%edx, %edx
	addq	%rbx, %rcx
.L130:
	movzbl	48(%rsp,%rdx), %esi
	movb	%sil, (%rcx,%rdx)
	addq	$1, %rdx
	cmpq	$12, %rdx
	jne	.L130
	movl	16(%rsp), %r15d
	jmp	.L100
.L94:
	cmpq	$1, 184(%rsp)
	jne	.L81
	cmpl	$0, 232(%r12)
	js	.L81
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	192(%rsp), %rax
	setne	%al
	cmpq	$24752, %rsi
	setne	%cl
	orb	%cl, %al
	jne	.L81
	cmpq	$8, %rdx
	jne	.L81
	xorl	%ecx, %ecx
	movl	$4, 48(%rsp)
	xorl	%eax, %eax
	movl	%ecx, 16(%rsp)
.L123:
	movb	$0, 24752(%rbx,%rax)
	addq	$1, %rax
	cmpq	$8, %rax
	jne	.L123
	movslq	232(%r12), %rdi
	leaq	16(%rsp), %r10
	leaq	48(%rsp), %r8
	xorl	%r9d, %r9d
	movl	$55, %eax
	movl	$1, %esi
	movl	$4, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%r15d, %r15d
	testq	%rax, %rax
	jne	.L100
	movq	224(%rsp), %rdx
	movl	16(%rsp), %esi
	movq	%rsi, (%rbx,%rdx)
	movl	48(%rsp), %r15d
	jmp	.L100
.L96:
	cmpq	$1, 184(%rsp)
	jne	.L81
	movslq	232(%r12), %rdi
	testl	%edi, %edi
	js	.L81
	orq	%rdx, %rsi
	orq	192(%rsp), %rsi
	setne	%dl
	cmpq	$576, %rax
	setne	%al
	orb	%al, %dl
	jne	.L81
	leaq	-1(%r14), %rax
	cmpq	$106, %rax
	ja	.L81
	xorl	%eax, %eax
	leaq	48(%rsp), %r13
.L113:
	movb	$0, 0(%r13,%rax)
	addq	$1, %rax
	cmpq	$110, %rax
	jne	.L113
	movw	$1, 48(%rsp)
	xorl	%eax, %eax
.L115:
	movzbl	576(%rbx,%rax), %edx
	movb	%dl, 50(%rsp,%rax)
	addq	$1, %rax
	cmpq	%r14, %rax
	jb	.L115
	leaq	3(%r14), %rdx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$42, %eax
	movq	%r13, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%r15d, %r15d
	jmp	.L100
.L95:
	cmpq	$1, 184(%rsp)
	jne	.L81
	movl	232(%r12), %r8d
	testl	%r8d, %r8d
	js	.L81
	movq	192(%rsp), %rdi
	cmpq	$1, %rdi
	setne	%cl
	cmpq	$4, %rdi
	setne	%r9b
	andl	%r9d, %ecx
	cmpq	$24752, %rsi
	setne	%sil
	cmpq	$8, %rdx
	setne	%dl
	orl	%edx, %esi
	orb	%sil, %cl
	jne	.L81
	orq	%r14, %rax
	jne	.L81
	movl	%r8d, 48(%rsp)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movw	%di, 52(%rsp)
	movl	$7, %eax
	leaq	48(%rsp), %rdi
	xorl	%edx, %edx
	movw	$0, 54(%rsp)
	movl	$1, %esi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%r15d, %r15d
	testq	%rax, %rax
	js	.L100
	movzwl	54(%rsp), %ecx
	movq	224(%rsp), %rdx
	movl	$8, %r15d
	movq	%rcx, (%rbx,%rdx)
	jmp	.L100
.L98:
	cmpq	$8192, %rax
	setne	%al
	cmpq	$16384, %rsi
	setne	%cl
	orl	%ecx, %eax
	cmpq	$4240, %rdx
	setne	%dl
	orl	%edx, %eax
	leaq	-64(%r14), %rdx
	cmpq	$4096, %rdx
	seta	%dl
	orb	%dl, %al
	jne	.L103
	movdqu	184(%rsp), %xmm0
	movdqa	%xmm0, %xmm1
	psrldq	$8, %xmm1
	por	%xmm1, %xmm0
	movq	%xmm0, %rax
	testq	%rax, %rax
	je	.L163
.L103:
	movl	$4294967295, %eax
.L104:
	movq	%rax, %rbp
	jmp	.L79
.L97:
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	%rsi, %rax
	orq	%rdx, %rax
	orq	184(%rsp), %rax
	orq	192(%rsp), %rax
	movq	%rax, %r15
	jne	.L81
	cmpl	$0, 232(%r12)
	jns	.L81
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$41, %eax
	movl	$1, %edi
	movl	$526337, %esi
	movq	%r15, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdi
	testq	%rax, %rax
	js	.L100
	cmpq	$2147483647, %rax
	ja	.L164
	movl	%eax, 232(%r12)
	movl	$1, %eax
	jmp	.L100
.L99:
	movq	%r14, %rdi
	orq	%rax, %rdi
	movq	%rdi, %rax
	orq	%rsi, %rax
	orq	%rdx, %rax
	orq	184(%rsp), %rax
	orq	192(%rsp), %rax
	movq	%rax, %r15
	jne	.L81
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$107, %eax
	movq	%r15, %rdi
	movq	%r15, %rsi
	movq	%r15, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L100
.L163:
	leaq	48(%rsp), %rdi
	movq	208(%r12), %rax
	movl	$28, %ecx
	movq	224(%r12), %rsi
	leaq	48(%rsp), %r8
	leaq	8192(%rbx), %rdx
	movq	%rax, %xmm0
	movq	184(%r12), %rax
	movq	%r8, %r13
	movhps	216(%r12), %xmm0
	movaps	%xmm0, 32(%rsp)
	movq	%rax, %xmm1
	movq	%rax, 8(%rsp)
	xorl	%eax, %eax
	movhps	192(%r12), %xmm1
	rep stosl
	leaq	16(%rsp), %rdi
	movq	%r14, %rcx
	movaps	%xmm1, 16(%rsp)
	call	runtime_pool_profile_directory_run_native@PLT
	testq	%rax, %rax
	jne	.L104
	movq	48(%rsp), %rax
	testq	%rax, %rax
	je	.L105
	movq	56(%rsp), %rdx
	cmpq	$4240, %rdx
	ja	.L105
	movq	104(%rsp), %rsi
	movq	%rsi, %r15
	testq	%rsi, %rsi
	je	.L106
	jmp	.L105
	.p2align 5
.L107:
	movzbl	(%rax,%r15), %ecx
	movb	%cl, 16384(%rbx,%r15)
	addq	$1, %r15
.L106:
	cmpq	%r15, %rdx
	jne	.L107
	movq	64(%rsp), %rax
	addq	%rax, 240(%r12)
	movq	%r13, %rdi
	call	runtime_pool_profile_directory_result_free_native@PLT
	testq	%rax, %rax
	je	.L100
	jmp	.L103
.L164:
	movl	$3, %eax
	movq	%r15, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L81
.L105:
	movq	%r13, %rdi
	call	runtime_pool_profile_directory_result_free_native@PLT
	jmp	.L103
.L144:
	movq	$-75, %rcx
	jmp	.L135
	.size	agent_effect, .-agent_effect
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
	jnb	.L171
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L171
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
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L165
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbx, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L183
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L168
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L168
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L169:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L169
.L168:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L170
	movq	16(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L170:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L165:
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
.L183:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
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
.L171:
	movq	$-22, %r14
	jmp	.L165
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.globl	runtime_pool_agent_snapshot_new_native
	.type	runtime_pool_agent_snapshot_new_native, @function
runtime_pool_agent_snapshot_new_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$72, %rsp
	testq	%r8, %r8
	je	.L185
	movq	$0, (%r8)
	testq	%rdi, %rdi
	je	.L185
	cmpq	$0, (%rdi)
	je	.L185
	cmpq	$0, 8(%rdi)
	je	.L185
	cmpq	$0, 16(%rdi)
	je	.L185
	cmpq	$0, 24(%rdi)
	je	.L185
	cmpq	$0, 32(%rdi)
	je	.L185
	cmpq	$0, 40(%rdi)
	je	.L185
	leaq	-64(%rcx), %rax
	cmpq	$4096, %rax
	ja	.L185
	testq	%rdx, %rdx
	je	.L185
	movq	%rdi, 8(%rsp)
	movq	%rsi, %rdi
	movq	%r8, %r13
	movq	%rcx, %r14
	movq	%rdx, %r15
	movq	%rsi, %r12
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L185
	pxor	%xmm0, %xmm0
	leaq	32(%rsp), %rdi
	movl	$288, %edx
	movl	$288, %esi
	movq	$0, 56(%rsp)
	movq	$0, 48(%rsp)
	movaps	%xmm0, 32(%rsp)
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L184
	movq	32(%rsp), %rax
	movq	40(%rsp), %rbp
	pxor	%xmm0, %xmm0
	movq	8(%rsp), %rcx
	movq	%rax, 16(%rsp)
	movq	48(%rsp), %rax
	leaq	288(%rbp), %rdx
	movq	%rax, 24(%rsp)
	movq	%rbp, %rax
	.p2align 4
	.p2align 4
	.p2align 3
.L187:
	movups	%xmm0, (%rax)
	addq	$32, %rax
	movups	%xmm0, -16(%rax)
	cmpq	%rdx, %rax
	jne	.L187
	movdqa	32(%rsp), %xmm0
	leaq	80(%rbp), %rdi
	movl	$4160, %edx
	movq	%r14, %rsi
	movl	$-1, 232(%rbp)
	movups	%xmm0, 48(%rbp)
	movdqa	48(%rsp), %xmm0
	movups	%xmm0, 64(%rbp)
	movdqu	(%rcx), %xmm0
	movups	%xmm0, 176(%rbp)
	movdqu	16(%rcx), %xmm0
	movups	%xmm0, 192(%rbp)
	movdqu	32(%rcx), %xmm0
	movq	%r12, 224(%rbp)
	movups	%xmm0, 208(%rbp)
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L217
.L188:
	movslq	232(%rbp), %rdi
	testl	%edi, %edi
	js	.L190
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$-1, 232(%rbp)
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L190:
	movq	80(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L191
	movq	96(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L191:
	movq	112(%rbp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 80(%rbp)
	movups	%xmm0, 96(%rbp)
	testq	%rdi, %rdi
	je	.L192
	movq	128(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L192:
	movq	144(%rbp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 112(%rbp)
	movups	%xmm0, 128(%rbp)
	testq	%rdi, %rdi
	je	.L193
	movq	160(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L193:
	movq	16(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 144(%rbp)
	movups	%xmm0, 160(%rbp)
	testq	%rdi, %rdi
	je	.L184
	movq	24(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L184
	.p2align 4,,10
	.p2align 3
.L185:
	movl	$4294967295, %ebx
.L184:
	addq	$72, %rsp
	movq	%rbx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L217:
	leaq	112(%rbp), %rdi
	movl	$4288, %edx
	movl	$32, %esi
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L188
	leaq	144(%rbp), %rdi
	movl	$196608, %edx
	movl	$8, %esi
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L188
	movq	88(%rbp), %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L189:
	movzbl	(%r15,%rbx), %eax
	movb	%al, (%rdx,%rbx)
	addq	$1, %rbx
	cmpq	%r14, %rbx
	jb	.L189
	movq	96(%rbp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	80(%rbp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L188
	movabsq	$3544418949218190152, %rax
	movq	%rbp, 0(%rbp)
	movq	%rax, 8(%rbp)
	movq	%rbp, 0(%r13)
	jmp	.L184
	.size	runtime_pool_agent_snapshot_new_native, .-runtime_pool_agent_snapshot_new_native
	.p2align 4
	.globl	runtime_pool_agent_snapshot_poll_native
	.type	runtime_pool_agent_snapshot_poll_native, @function
runtime_pool_agent_snapshot_poll_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
	call	agent_valid
	testl	%eax, %eax
	je	.L221
	leaq	16(%rbx), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgq	%rcx, (%rdx)
	jne	.L221
	movq	24(%rbx), %rax
	testq	%rax, %rax
	jne	.L250
	movl	$4294967280, %r12d
	movl	$4294967248, %r13d
	movabsq	$3616443635283937096, %r14
.L222:
	movq	136(%rbx), %rcx
	movq	120(%rbx), %rdx
	movq	104(%rbx), %rsi
	movq	88(%rbx), %rdi
	movq	168(%rbx), %r9
	movq	152(%rbx), %r8
	call	*176(%rbx)
	movq	%rax, %rbp
	cmpq	%r12, %rax
	je	.L252
	cmpq	%r13, %rax
	jne	.L228
	cmpq	$31, 136(%rbx)
	jbe	.L226
	movq	120(%rbx), %rax
	cmpq	%r14, (%rax)
	jne	.L226
	cmpq	$0, 24(%rax)
	jne	.L226
	movq	8(%rax), %rdx
	movq	16(%rax), %rsi
	cmpq	$1, %rdx
	je	.L253
	cmpq	$2, %rdx
	jne	.L226
	movl	$4288, %edx
	leaq	112(%rbx), %rdi
	call	pc_map_grow
.L233:
	testq	%rax, %rax
	je	.L222
.L226:
	movl	232(%rbx), %r9d
.L230:
	testl	%r9d, %r9d
	js	.L235
	xorl	%esi, %esi
	movslq	%r9d, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movl	$-1, 232(%rbx)
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L235:
	movq	$2, 24(%rbx)
.L238:
	movl	$4294967295, %ebp
.L224:
	movq	$0, 16(%rbx)
.L218:
	addq	$8, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L250:
	cmpq	$1, %rax
	jne	.L238
	movq	32(%rbx), %rbp
	jmp	.L224
	.p2align 4,,10
	.p2align 3
.L221:
	movl	$4294967295, %ebp
	jmp	.L218
	.p2align 4,,10
	.p2align 3
.L252:
	movq	%rbx, %rdi
	call	agent_effect
	testq	%rax, %rax
	jne	.L226
	jmp	.L222
	.p2align 4,,10
	.p2align 3
.L253:
	leaq	144(%rbx), %rdi
	movl	$196608, %edx
	call	pc_map_grow
	jmp	.L233
	.p2align 4,,10
	.p2align 3
.L228:
	movl	$4294967263, %eax
	movl	232(%rbx), %r9d
	cmpq	%rax, %rbp
	je	.L254
	movq	%rbp, %rsi
	movq	%rbx, %rdi
	call	agent_result_valid
	testl	%eax, %eax
	je	.L230
	cmpl	$-1, %r9d
	jne	.L230
	movq	128(%rbx), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rbp, 32(%rbx)
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	112(%rbx), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L226
	movq	$1, 24(%rbx)
	jmp	.L224
.L254:
	cmpq	$196608, 168(%rbx)
	jne	.L230
	movq	152(%rbx), %rax
	cmpq	$24, 8(%rax)
	jne	.L230
	testl	%r9d, %r9d
	jns	.L224
	jmp	.L235
	.size	runtime_pool_agent_snapshot_poll_native, .-runtime_pool_agent_snapshot_poll_native
	.p2align 4
	.globl	runtime_pool_agent_snapshot_result_native
	.type	runtime_pool_agent_snapshot_result_native, @function
runtime_pool_agent_snapshot_result_native:
	endbr64
	testq	%rsi, %rsi
	je	.L267
	testq	%rdx, %rdx
	je	.L267
	pushq	%rbx
	movq	%rdi, %r10
	movq	%rdx, %rbx
	movq	%rsi, %r11
	movq	$0, (%rsi)
	movq	$0, (%rdx)
	call	agent_valid
	testl	%eax, %eax
	je	.L259
	movq	16(%r10), %rax
	testq	%rax, %rax
	jne	.L259
	cmpq	$1, 24(%r10)
	jne	.L259
	movq	32(%r10), %rsi
	movq	%r10, %rdi
	call	agent_result_valid
	testl	%eax, %eax
	je	.L259
	movq	120(%r10), %rax
	movq	%rax, (%r11)
	movq	%rsi, (%rbx)
	movq	32(%r10), %rax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L259:
	movl	$4294967295, %eax
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L267:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_agent_snapshot_result_native, .-runtime_pool_agent_snapshot_result_native
	.p2align 4
	.globl	runtime_pool_agent_snapshot_free_native
	.type	runtime_pool_agent_snapshot_free_native, @function
runtime_pool_agent_snapshot_free_native:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	call	agent_valid
	testl	%eax, %eax
	je	.L270
	movq	16(%rbx), %rbp
	testq	%rbp, %rbp
	jne	.L270
	movslq	232(%rbx), %rdi
	movq	48(%rbx), %r14
	movq	64(%rbx), %r15
	testl	%edi, %edi
	js	.L271
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movl	$-1, 232(%rbx)
	movq	%rbp, %rsi
	movq	%rbp, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L271:
	movq	80(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L272
	movq	96(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L272:
	movq	112(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 80(%rbx)
	movups	%xmm0, 96(%rbx)
	testq	%rdi, %rdi
	je	.L273
	movq	128(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L273:
	movq	144(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 112(%rbx)
	movups	%xmm0, 128(%rbx)
	testq	%rdi, %rdi
	je	.L274
	movq	160(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L274:
	pxor	%xmm0, %xmm0
	movq	%rbx, %rax
	leaq	288(%rbx), %rdx
	movups	%xmm0, 144(%rbx)
	movups	%xmm0, 160(%rbx)
	.p2align 4
	.p2align 4
	.p2align 3
.L275:
	movups	%xmm0, (%rax)
	addq	$32, %rax
	movups	%xmm0, -16(%rax)
	cmpq	%rdx, %rax
	jne	.L275
	movq	%r14, %rdi
	testq	%r14, %r14
	je	.L269
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r15, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-agent-snapshot-v1/images-v3/source/pool_profile_native_support.h" 1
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
.L270:
	movl	$4294967295, %ebp
.L269:
	popq	%rbx
	movq	%rbp, %rax
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.size	runtime_pool_agent_snapshot_free_native, .-runtime_pool_agent_snapshot_free_native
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
