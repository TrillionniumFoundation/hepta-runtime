	.file	"pool_entropy_native_bridge.c"
	.text
	.p2align 4
	.type	en_map.constprop.0, @function
en_map.constprop.0:
	leaq	-1(%rsi), %rax
	cmpq	$-12289, %rax
	ja	.L8
	pushq	%r14
	movl	$34, %r10d
	xorl	%r9d, %r9d
	movl	$9, %eax
	pushq	%r13
	movq	%rdi, %r13
	xorl	%edi, %edi
	movq	$-1, %r8
	pushq	%r12
	movq	%rdi, %rdx
	movq	%rsi, %r12
	pushq	%rbp
	pushq	%rbx
	leaq	4095(%rsi), %rbx
	andq	$-4096, %rbx
	leaq	8192(%rbx), %r14
	movq	%r14, %rsi
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbp
	cmpq	$-4096, %rax
	ja	.L3
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbx, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L12
	subq	%r12, %rbx
	movq	%rbp, 0(%r13)
	leaq	4096(%rbp,%rbx), %rax
	movq	%r14, 16(%r13)
	movq	%rax, 8(%r13)
	movl	$1, %eax
	movq	%r12, 24(%r13)
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L12:
	movl	$11, %eax
	movq	%rbp, %rdi
	movq	%r14, %rsi
	xorl	%edx, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L3:
	popq	%rbx
	xorl	%eax, %eax
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L8:
	xorl	%eax, %eax
	ret
	.size	en_map.constprop.0, .-en_map.constprop.0
	.p2align 4
	.globl	runtime_pool_entropy_anchor_validate_native
	.type	runtime_pool_entropy_anchor_validate_native, @function
runtime_pool_entropy_anchor_validate_native:
	testq	%rdi, %rdi
	je	.L20
	movq	%rdi, %rdx
	andl	$7, %edx
	jne	.L20
	cmpq	(%rdi), %rdi
	jne	.L20
	movabsq	$3544406910407364680, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L20
	leaq	36(%rdi), %rax
	addq	$64, %rdi
	jmp	.L15
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L22:
	addq	$1, %rax
	cmpq	%rdi, %rax
	je	.L13
.L15:
	cmpb	$0, (%rax)
	je	.L22
.L20:
	movl	$4294967295, %edx
.L13:
	movq	%rdx, %rax
	ret
	.size	runtime_pool_entropy_anchor_validate_native, .-runtime_pool_entropy_anchor_validate_native
	.p2align 4
	.globl	runtime_pool_entropy_anchor_init_native
	.type	runtime_pool_entropy_anchor_init_native, @function
runtime_pool_entropy_anchor_init_native:
	testq	%rdi, %rdi
	je	.L36
	movq	%rdi, %rcx
	andl	$7, %ecx
	jne	.L36
	cmpq	$0, (%rdi)
	jne	.L25
	cmpq	$0, 8(%rdi)
	jne	.L25
	leaq	64(%rdi), %rdx
	movq	%rdi, %rax
	jmp	.L29
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L40:
	addq	$1, %rax
	cmpq	%rdx, %rax
	je	.L39
.L29:
	cmpb	$0, (%rax)
	je	.L40
.L36:
	movl	$4294967295, %ecx
.L37:
	movq	%rcx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L25:
	subq	$24, %rsp
	movq	%rcx, 8(%rsp)
	movq	%rdi, (%rsp)
	call	runtime_pool_entropy_anchor_validate_native@PLT
	testq	%rax, %rax
	jne	.L24
	movq	(%rsp), %rdi
	movq	16(%rdi), %rax
	movq	24(%rdi), %rdx
	subq	$2, %rax
	cmpq	$-4, %rax
	ja	.L41
.L24:
	movl	$4294967295, %ecx
.L23:
	movq	%rcx, %rax
	addq	$24, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L41:
	addq	$-2147483648, %rdx
	movq	8(%rsp), %rcx
	movabsq	$-2147483650, %rax
	cmpq	%rdx, %rax
	jnb	.L24
	movl	32(%rdi), %eax
	cmpl	$2, %eax
	ja	.L24
	jmp	.L23
	.p2align 4,,10
	.p2align 3
.L39:
	movabsq	$3544406910407364680, %rax
	movq	$-1, 16(%rdi)
	movq	$-1, 24(%rdi)
	movq	%rdi, (%rdi)
	movq	%rax, 8(%rdi)
	jmp	.L37
	.size	runtime_pool_entropy_anchor_init_native, .-runtime_pool_entropy_anchor_init_native
	.p2align 4
	.globl	runtime_pool_entropy_native
	.type	runtime_pool_entropy_native, @function
runtime_pool_entropy_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$360, %rsp
	testq	%rdi, %rdi
	je	.L43
	movq	%rdi, %r15
	movq	%rsi, %rdi
	movq	%rdx, (%rsp)
	movq	%rsi, %rbp
	movq	%r9, %r13
	movq	%r8, %r14
	movq	%rcx, %rbx
	movq	%rdx, %r12
	call	runtime_pool_entropy_anchor_validate_native@PLT
	testq	%rax, %rax
	jne	.L43
	cmpq	$4096, %rbx
	ja	.L43
	testq	%rbx, %rbx
	je	.L198
	testq	%r12, %r12
	je	.L43
.L198:
	testq	%r13, %r13
	je	.L199
	testq	%r14, %r14
	je	.L43
.L199:
	leaq	64(%rbx), %rsi
	movl	$4294967294, %r12d
	movq	%rsi, 24(%rsp)
	cmpq	%rsi, %r13
	jb	.L42
	leaq	128(%rsp), %r13
	pxor	%xmm0, %xmm0
	movq	$-1, 104(%rsp)
	movq	%r13, %rdi
	movaps	%xmm0, 128(%rsp)
	movaps	%xmm0, 144(%rsp)
	movaps	%xmm0, 160(%rsp)
	movaps	%xmm0, 176(%rsp)
	movaps	%xmm0, 192(%rsp)
	movaps	%xmm0, 208(%rsp)
	call	en_map.constprop.0
	testl	%eax, %eax
	leaq	160(%rsp), %rax
	movq	%rax, 8(%rsp)
	jne	.L287
	leaq	192(%rsp), %rax
	movq	%rax, 16(%rsp)
.L47:
	leaq	224(%rsp), %rax
	movl	$4294967292, %r12d
	movq	%rax, (%rsp)
.L163:
	movq	192(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L165
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	208(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L165:
	movq	16(%rsp), %rax
	movq	(%rsp), %rdx
.L166:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L166
	movq	160(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L168
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	176(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L168:
	movq	8(%rsp), %rax
	movq	16(%rsp), %rdx
.L169:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L169
	movq	128(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L171
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	144(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L171:
	movq	8(%rsp), %rdx
	movq	%r13, %rax
.L172:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L172
	jmp	.L42
	.p2align 4,,10
	.p2align 3
.L43:
	movl	$4294967295, %r12d
.L42:
	addq	$360, %rsp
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
.L287:
	movq	24(%rsp), %rsi
	movq	%rax, %rdi
	call	en_map.constprop.0
	leaq	192(%rsp), %rcx
	movq	%rcx, 16(%rsp)
	testl	%eax, %eax
	je	.L47
	movl	$12288, %esi
	movq	%rcx, %rdi
	call	en_map.constprop.0
	movl	%eax, 56(%rsp)
	testl	%eax, %eax
	je	.L47
	movq	136(%rsp), %rax
	xorl	%ecx, %ecx
	movabsq	$3544422303570153544, %rsi
	.p2align 5
	.p2align 4
	.p2align 3
.L48:
	movq	%rsi, %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L48
	movq	136(%rsp), %rax
	xorl	%ecx, %ecx
	addq	$8, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L49:
	movq	%rbx, %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L49
	testq	%rbx, %rbx
	je	.L54
	movq	(%rsp), %rax
	movq	136(%rsp), %rcx
	leaq	(%rax,%rbx), %rsi
	leaq	64(%rcx), %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L53:
	movzbl	(%rax), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rdx)
	cmpq	%rsi, %rax
	jne	.L53
.L54:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	144(%rsp), %rax
	leaq	-8192(%rax), %rsi
	movq	128(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$0, 36(%rsp)
	testq	%rax, %rax
	jne	.L180
	leaq	224(%rsp), %rax
	movl	$-1, 60(%rsp)
	movq	%rax, (%rsp)
	movq	%r13, 40(%rsp)
	movq	%rbx, 72(%rsp)
.L52:
	movq	216(%rsp), %r9
	movq	200(%rsp), %r8
	movl	$4294967280, %ebx
	movq	184(%rsp), %rcx
	movq	168(%rsp), %rdx
	movq	152(%rsp), %rsi
	movq	136(%rsp), %rdi
	call	*%r15
	cmpq	%rbx, %rax
	jne	.L55
	movq	200(%rsp), %rbx
	movq	(%rsp), %rax
	leaq	256(%rbx), %r12
	movq	%r12, %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L56:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	leaq	352(%rsp), %rcx
	cmpq	%rcx, %rax
	jne	.L56
	movabsq	$3544430000151547976, %rax
	cmpq	%rax, 224(%rsp)
	jne	.L298
	cmpq	$0, 232(%rsp)
	je	.L107
	cmpq	$0, 256(%rsp)
	jne	.L298
	cmpq	$0, 264(%rsp)
	jne	.L298
	cmpq	$0, 272(%rsp)
	jne	.L298
	cmpq	$0, 280(%rsp)
	jne	.L298
	movq	(%rsp), %rax
	addq	$80, %rax
.L65:
	movq	(%rax), %rdx
	testq	%rdx, %rdx
	jne	.L298
	addq	$8, %rax
	leaq	352(%rsp), %rcx
	cmpq	%rcx, %rax
	jne	.L65
	movq	288(%rsp), %rsi
	movq	%rdx, 48(%rsp)
	movq	240(%rsp), %rax
	testq	%rsi, %rsi
	jne	.L66
	cmpq	$0, 296(%rsp)
	jne	.L298
	cmpq	$1, %rax
	je	.L330
	cmpq	$11, %rax
	je	.L298
	cmpq	$2, %rax
	je	.L298
.L177:
	cmpq	$3, %rax
	je	.L331
	cmpq	$4, %rax
	je	.L332
	cmpq	$5, %rax
	je	.L333
	cmpq	$6, %rax
	je	.L334
	cmpq	$7, %rax
	je	.L335
	cmpq	$8, %rax
	je	.L336
	cmpq	$9, %rax
	je	.L337
	cmpq	$10, %rax
	jne	.L298
	testq	%rsi, %rsi
	jne	.L298
	movq	296(%rsp), %r13
	testq	%r13, %r13
	jne	.L107
	cmpl	$0, 36(%rsp)
	je	.L298
	movl	108(%rsp), %eax
	movl	%eax, 60(%rsp)
	testl	%eax, %eax
	js	.L338
	movq	248(%rsp), %rax
	movslq	60(%rsp), %rdi
	cmpq	%rdi, %rax
	je	.L141
	movl	104(%rsp), %eax
	movq	40(%rsp), %r13
	testl	%eax, %eax
	js	.L327
	movslq	%eax, %rdi
.L326:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	movslq	108(%rsp), %rdi
	movl	$4294967295, %r12d
	testl	%edi, %edi
	js	.L131
	.p2align 4
	.p2align 3
.L133:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L161:
	movl	36(%rsp), %ecx
	testl	%ecx, %ecx
	je	.L163
.L162:
	leaq	32(%rbp), %rdi
	xorl	%eax, %eax
	xchgl	(%rdi), %eax
	cmpl	$2, %eax
	jne	.L163
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$1, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L163
.L82:
	testq	%rax, %rax
	jle	.L181
	cmpq	%rax, 64(%rsp)
	jb	.L181
	cmpq	%rax, 296(%rsp)
	jnb	.L339
	.p2align 4
	.p2align 3
.L298:
	movq	40(%rsp), %r13
.L194:
	movl	$4294967295, %r12d
.L51:
	movslq	104(%rsp), %rdi
	testl	%edi, %edi
	js	.L325
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L325:
	movslq	108(%rsp), %rdi
	testl	%edi, %edi
	jns	.L133
	jmp	.L161
	.p2align 4,,10
	.p2align 3
.L180:
	leaq	224(%rsp), %rax
	movl	$4294967292, %r12d
	movq	%rax, (%rsp)
	jmp	.L51
.L55:
	movq	40(%rsp), %r13
	movq	72(%rsp), %rbx
	movq	%rax, %r12
	cmpq	%rax, 24(%rsp)
	je	.L148
	movl	$4294967292, %eax
	cmpq	%rax, %r12
	jne	.L194
	jmp	.L51
.L66:
	cmpq	$2, %rax
	je	.L69
	cmpq	$11, %rax
	jne	.L298
.L69:
	cmpq	$8191, %rsi
	jbe	.L298
	cmpq	$12288, %rsi
	ja	.L298
	movl	$12288, %edx
	subq	%rsi, %rdx
	cmpq	296(%rsp), %rdx
	jb	.L298
	cmpq	$2, %rax
	je	.L178
	cmpq	$11, %rax
	jne	.L177
.L178:
	movq	296(%rsp), %rcx
	movl	$12288, %edx
	subq	%rsi, %rdx
	movq	%rcx, 64(%rsp)
	cmpq	%rcx, %rdx
	jb	.L298
	cmpq	$2, %rax
	je	.L340
	movl	60(%rsp), %eax
	testl	%eax, %eax
	js	.L298
	movslq	%eax, %rdi
	cmpq	%rdi, 248(%rsp)
	jne	.L298
	addq	%rbx, %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%eax, %eax
	movq	64(%rsp), %rdx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L81:
	movq	%rax, %r13
	cmpq	$-4096, %rax
	jbe	.L82
	negq	%rax
	movq	$-1, %r13
.L83:
	xorl	%edx, %edx
	movq	%rax, 48(%rsp)
	movq	%rdx, 64(%rsp)
.L75:
	xorl	%ecx, %ecx
.L143:
	movabsq	$3544404711384109128, %rdx
	addq	$1, %r12
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%r12)
	cmpl	$64, %ecx
	jne	.L143
	leaq	336(%rbx), %rax
	xorl	%ecx, %ecx
.L145:
	movq	%r13, %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L145
	leaq	344(%rbx), %rax
	xorl	%ecx, %ecx
.L146:
	movq	48(%rsp), %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L146
	addq	$352, %rbx
	xorl	%ecx, %ecx
.L147:
	movq	64(%rsp), %rax
	addq	$1, %rbx
	shrq	%cl, %rax
	addl	$8, %ecx
	movb	%al, -1(%rbx)
	cmpl	$64, %ecx
	jne	.L147
	jmp	.L52
.L148:
	cmpl	$0, 36(%rsp)
	jne	.L194
	movabsq	$-9223372034707292160, %rax
	movq	104(%rsp), %rdx
	andq	%rax, %rdx
	cmpq	%rax, %rdx
	jne	.L194
	movq	168(%rsp), %rax
	xorl	%edx, %edx
	xorl	%esi, %esi
.L150:
	movzbl	(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L150
	movabsq	$3544423403081781320, %rdx
	cmpq	%rdx, %rsi
	jne	.L157
	xorl	%edx, %edx
	xorl	%esi, %esi
.L151:
	movzbl	8(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L151
	cmpq	$1, %rsi
	ja	.L194
	xorl	%edx, %edx
	xorl	%esi, %esi
.L152:
	movzbl	24(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L152
	cmpq	%rsi, %rbx
	jne	.L194
	xorl	%edx, %edx
	xorl	%esi, %esi
.L153:
	movzbl	8(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L153
	testq	%rsi, %rsi
	sete	%r8b
	xorl	%edx, %edx
	xorl	%esi, %esi
.L154:
	movzbl	16(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L154
	testq	%rsi, %rsi
	sete	%dl
	cmpb	%dl, %r8b
	jne	.L194
	xorl	%edx, %edx
	xorl	%esi, %esi
.L155:
	movzbl	16(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L155
	movl	$4294967295, %edx
	cmpq	%rsi, %rdx
	jb	.L195
	movl	$32, %edx
.L156:
	xorl	%ecx, %ecx
	cmpb	$0, (%rax,%rdx)
	sete	%cl
	addq	$1, %rdx
	andl	%ecx, 56(%rsp)
	cmpq	$64, %rdx
	jne	.L156
	cmpl	$0, 56(%rsp)
	je	.L157
	xorl	%edx, %edx
.L158:
	leaq	(%rax,%rdx), %rsi
	leaq	(%r14,%rdx), %rcx
	addq	$1, %rdx
	movzbl	(%rsi), %esi
	movb	%sil, (%rcx)
	cmpq	%r12, %rdx
	jb	.L158
	jmp	.L51
.L330:
	movq	248(%rsp), %rax
	movq	%rax, 48(%rsp)
	testq	%rax, %rax
	jne	.L298
	xorl	%ecx, %ecx
	movq	16(%rbp), %r13
	movq	%rcx, 64(%rsp)
	jmp	.L75
.L341:
	movl	108(%rsp), %eax
	movq	40(%rsp), %r13
	testl	%eax, %eax
	js	.L131
	movslq	%eax, %rdi
.L327:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L131:
	movl	$4294967295, %r12d
	jmp	.L162
.L141:
	movq	%rax, 24(%rbp)
	xorl	%r11d, %r11d
	movl	$-1, 108(%rsp)
	movq	%r11, 64(%rsp)
.L322:
	xorl	%r10d, %r10d
	movq	%r10, 48(%rsp)
	jmp	.L75
.L107:
	movq	40(%rsp), %r13
	movl	$4294967295, %r12d
	jmp	.L51
.L338:
	movslq	104(%rsp), %rdi
	movq	40(%rsp), %r13
	testl	%edi, %edi
	jns	.L326
	jmp	.L131
.L337:
	testq	%rsi, %rsi
	jne	.L298
	movq	296(%rsp), %rax
	movq	%rax, 64(%rsp)
	testq	%rax, %rax
	jne	.L298
	cmpl	$0, 36(%rsp)
	je	.L318
	movslq	104(%rsp), %rdi
	testl	%edi, %edi
	js	.L341
	cmpq	%rdi, 248(%rsp)
	je	.L132
	movq	40(%rsp), %r13
	jmp	.L326
.L332:
	cmpq	$0, 248(%rsp)
	jne	.L298
	testq	%rsi, %rsi
	jne	.L298
	movq	296(%rsp), %rax
	movq	%rax, 48(%rsp)
	testq	%rax, %rax
	jne	.L298
	movq	24(%rbp), %r13
	cmpq	$-1, %r13
	je	.L183
	cmpq	$2147483647, %r13
	ja	.L298
	xorl	%eax, %eax
	movl	%r13d, 60(%rsp)
	movq	%rax, 64(%rsp)
	jmp	.L75
.L331:
	movq	248(%rsp), %rax
	cmpq	$1, %rax
	ja	.L298
	testq	%rsi, %rsi
	jne	.L298
	movq	296(%rsp), %r13
	testq	%r13, %r13
	jne	.L298
	movq	%rax, 16(%rbp)
	xorl	%edx, %edx
	movq	%rdx, 64(%rsp)
	movq	%rdx, 48(%rsp)
	jmp	.L75
.L318:
	movq	40(%rsp), %r13
.L157:
	xorl	%esi, %esi
	movl	$4294967295, %r12d
	movl	%esi, 36(%rsp)
	jmp	.L51
.L132:
	movl	$-1, 104(%rsp)
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
.L329:
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	xorl	%eax, %eax
	movq	%rax, 48(%rsp)
	cmpq	$-4096, %r13
	jbe	.L75
.L323:
	negq	%r13
	movq	%r13, 48(%rsp)
	movq	$-1, %r13
	jmp	.L75
.L183:
	xorl	%r9d, %r9d
	movq	%r9, 64(%rsp)
	jmp	.L75
.L336:
	orq	296(%rsp), %rsi
	movq	%rsi, 64(%rsp)
	jne	.L298
	cmpl	$0, 36(%rsp)
	je	.L298
	movl	104(%rsp), %eax
	testl	%eax, %eax
	js	.L298
	movslq	%eax, %rdx
	cmpq	%rdx, 248(%rsp)
	jne	.L298
	movl	%eax, 80(%rsp)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$7, %eax
	leaq	80(%rsp), %rdi
	movl	$1, 84(%rsp)
	movl	$1, %esi
	movq	$-1, %rdx
	jmp	.L329
.L335:
	cmpq	$1, 248(%rsp)
	ja	.L107
	orq	296(%rsp), %rsi
	movq	%rsi, 64(%rsp)
	jne	.L107
	cmpl	$0, 36(%rsp)
	je	.L107
	movabsq	$-9223372034707292160, %rax
	movq	104(%rsp), %rdx
	andq	%rax, %rdx
	cmpq	%rax, %rdx
	jne	.L107
	xorl	%eax, %eax
	leaq	80(%rsp), %r13
.L108:
	leaq	0(%r13,%rax), %rdx
	addq	$1, %rax
	movb	$0, (%rdx)
	cmpq	$16, %rax
	jne	.L108
	movq	%r13, %rax
	xorl	%ecx, %ecx
.L109:
	movabsq	$7953763965088392239, %rsi
	addq	$1, %rax
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L109
	cmpq	$0, 248(%rsp)
	jne	.L185
	leaq	8(%r13), %rax
	xorl	%ecx, %ecx
.L111:
	movl	$7171940, %esi
	addq	$1, %rax
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L111
.L115:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movq	$-100, %rdi
	movl	$524288, %edx
	movq	%r13, %rsi
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	cmpq	$-4096, %rax
	ja	.L323
	cmpq	$2147483647, %rax
	ja	.L322
	cmpq	$0, 248(%rsp)
	jne	.L118
	movl	%eax, 104(%rsp)
	jmp	.L322
.L334:
	cmpq	$0, 248(%rsp)
	jne	.L107
	testq	%rsi, %rsi
	jne	.L107
	movq	296(%rsp), %r13
	testq	%r13, %r13
	jne	.L107
	cmpl	$0, 36(%rsp)
	je	.L107
	leaq	32(%rbp), %rdi
	xchgl	(%rdi), %esi
	cmpl	$2, %esi
	je	.L342
	xorl	%edi, %edi
	xorl	%r8d, %r8d
	movq	%rdi, 64(%rsp)
	movq	%rdi, 48(%rsp)
	movl	%r8d, 36(%rsp)
	jmp	.L75
.L333:
	cmpq	$0, 248(%rsp)
	jne	.L298
	testq	%rsi, %rsi
	jne	.L298
	movq	296(%rsp), %r13
	testq	%r13, %r13
	jne	.L298
	cmpl	$0, 36(%rsp)
	jne	.L107
	movl	36(%rsp), %eax
	leaq	32(%rbp), %rdi
	movl	$1, %edx
	lock cmpxchgl	%edx, (%rdi)
	jne	.L343
.L98:
	xorl	%eax, %eax
	movq	%rax, 64(%rsp)
	movq	%rax, 48(%rsp)
	movl	56(%rsp), %eax
	movl	%eax, 36(%rsp)
	jmp	.L75
.L342:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$1, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%eax, %eax
	movq	%rax, 64(%rsp)
	movq	%rax, 48(%rsp)
	xorl	%eax, %eax
	movl	%eax, 36(%rsp)
	jmp	.L75
.L343:
	movl	$128, %esi
	movl	$2, %edx
.L99:
	movl	$2, %eax
	xchgl	(%rdi), %eax
	testl	%eax, %eax
	je	.L98
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L99
.L340:
	cmpq	$0, 248(%rsp)
	jne	.L298
	leaq	(%rbx,%rsi), %rdi
	xorl	%r10d, %r10d
	movq	64(%rsp), %rsi
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$318, %eax
	xorl	%edx, %edx
#APP
# 23 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L81
.L339:
	movq	%rax, 64(%rsp)
	jmp	.L75
.L181:
	xorl	%eax, %eax
	jmp	.L83
.L185:
	movq	%r13, %rax
	xorl	%ecx, %ecx
.L110:
	movabsq	$7021803615734293551, %rsi
	addq	$1, %rax
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L110
	leaq	8(%r13), %rax
	xorl	%ecx, %ecx
.L114:
	movl	$1836016750, %esi
	addq	$1, %rax
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L114
	jmp	.L115
.L118:
	movl	%eax, 108(%rsp)
	jmp	.L322
.L195:
	movq	%rdx, %r12
	jmp	.L51
	.size	runtime_pool_entropy_native, .-runtime_pool_entropy_native
	.section	.note.GNU-stack,"",@progbits
