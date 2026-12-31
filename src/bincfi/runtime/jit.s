# SPDX-License-Identifier: 0BSD
# JIT engines' part of the lookup routines (docs/design.md, "JIT engines"; jit/emit.py).
# Assembled before runtime/lookup.s, into JIT engine modules' copies only. Macros only:
# lookup.s expands them under `.if __bincfi_jit_engine` (or a routine's `jit` argument), so in
# every other module those lines are skipped and nothing here is assembled.

# The per-thread header's words 88-111 (lookup.s BINCFI_SS_*): the zone a gate last found
# (runtime/ldso/jit.c, rt.c's op 9), its end, and its engine.
	.set	BINCFI_SS_ZLO, 88
	.set	BINCFI_SS_ZHI, 96
	.set	BINCFI_SS_ZENG, 104

# A JIT engine module's call or tail call into a zone of its engine (rt.c rt_dispatch: %rax =
# the zone address | bit 63). JIT code is native and returns with a plain `ret`, so the
# frame's return slot (at `slot`(%rsp), holding R, the top entry's) gets R', the top entry's
# twin, and the entry is popped: the JIT code's return lands where the return stack buffer
# predicted. 8(%rsp) := the zone address, where the site goes. Anything else on the shadow
# stack is a violation, `bad`. Clobbers %rax, %rcx, %rdx (the routine restores them).
.macro BINCFI_JIT slot, bad
	btr	$63, %rax
	mov	%rax, 8(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	\slot(%rsp), %rcx		# R
	cmp	(%rax), %rcx
	jne	\bad
	mov	%gs:BINCFI_SS_TWIN, %rdx
	mov	(%rax,%rdx), %rcx		# R'
	add	$8, %rax
	mov	%rax, %gs:BINCFI_SS_SSP	# pop
	mov	%rcx, \slot(%rsp)
.endm

# A boundary routine's (icall) or a jump routine's (tail) target in another module, in an
# engine module: the dispatcher may answer a zone of its engine (rt.c rt_dispatch,
# CLS_JCALL): BINCFI_JIT, then `go` (the routine's exit with 8(%rsp) set); any other answer
# is a translation, at `found`. `slot`: the call's return slot, from the routine's %rsp.
.macro BINCFI_JIT_OTHER found, go, bad, slot
	BINCFI_OTHER __bincfi_link_jcall, \bad
	bt	$63, %rax
	jnc	\found
	BINCFI_JIT \slot, \bad
	jmp	\go
.endm

# A jump routine's (ijmp) target in another module, in an engine module: the dispatcher may
# answer a zone of its engine (rt.c rt_dispatch, CLS_JIJMP), which the site enters natively,
# on the jumping function's frame: nothing on the stack changes (an interpreter's dispatch
# into the code its JIT compiled). Any other answer is a translation, at `found`.
.macro BINCFI_JIT_JUMP found, go, bad
	BINCFI_OTHER __bincfi_link_jijmp, \bad
	btr	$63, %rax
	jnc	\found
	mov	%rax, 8(%rsp)
	jmp	\go
.endm

# A routine's target inside this engine module's span that is in none of its tables (%rax
# module-relative): the module's static zone (rt.c rt_dispatch -> runtime/ldso/jit.c: V8's
# blob, entered by the module's own calls and jumps), converted as a zone of another module
# is; anything else as lookup.s BINCFI_INSIDE (a hole of the span: the vDSO).
.macro BINCFI_JIT_INSIDE found, go, bad, slot
	lea	__bincfi_base(%rip), %rcx
	add	%rcx, %rax
	BINCFI_JIT_OTHER \found, \go, \bad, \slot
.endm

.macro BINCFI_JIT_JUMP_INSIDE found, go, bad
	lea	__bincfi_base(%rip), %rcx
	add	%rcx, %rax
	BINCFI_JIT_JUMP \found, \go, \bad
.endm

# The gate and its slow check (op 9 of the shadow stack hooks, rt.c -> runtime/ldso/jit.c).
.macro BINCFI_JIT_ROUTINES
	BINCFI_SS_HOOK .Lbincfi_jit_zone, 9		# %rdi = R, %rsi = engine
	BINCFI_SS_HOOK .Lbincfi_jit_moved, 11		# %rdi = R, %rsi = engine
	BINCFI_SS_HOOK .Lbincfi_jit_resolve, 12		# %rsi = the gate; 8(%rsp) = the result

# The `ret` of a function during which the engine may move the JIT code that called it, and then
# changes the function's return address to follow the code (jit/core.py Allowed.moved: V8's
# RegExpMacroAssemblerX64::CheckStackGuardState). `call __bincfi_jit_ret; nopl; ret`, as
# __bincfi_ret: if the top entry is not R, the loader looks at the change (op 11 ->
# runtime/ldso/jit.c jit_moved) and updates the entry if it accepts it. __bincfi_ret then
# checks the return as any other. No other `ret` of the module comes here.
	.type	__bincfi_jit_ret, @function
__bincfi_jit_ret:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rcx
	.cfi_adjust_cfa_offset 8
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	24(%rsp), %rcx			# R
	cmp	(%rax), %rcx
	je	1f
	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	mov	%rcx, %rdi
	mov	$__bincfi_jit_engine, %esi
	call	.Lbincfi_jit_moved
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
1:	pop	%rcx
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	jmp	__bincfi_ret
	.cfi_endproc

# The engine looked a function up by name (jit/core.py Allowed.resolvers: libLLVM's `dlsym`): %rax =
# its address, for JIT code to call. The loader replaces it by a stub if the function has no
# entry (op 12 -> runtime/ldso/jit.c jit_resolved). Every other register is preserved.
	.type	__bincfi_jit_resolved, @function
__bincfi_jit_resolved:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	lea	__bincfi_jit_gate(%rip), %rsi
	call	.Lbincfi_jit_resolve
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc

# JIT code called one of its engine's allowed targets T (jit/core.py): the entry over T's
# first bytes jumped to T's gate stub, `call __bincfi_jit_gate; nopl T; jmp T'`. 8(%rsp) = R, the
# caller's return address. R must lie in a zone of this module's engine (the per-thread cache,
# which jit.c fills on a miss, op 9) or in this module's translated code (a tail jump from a
# frame whose return slot holds R'). The gate then pushes {R, R}, so T' returns to R through
# __bincfi_ret, and returns to the stub. It is a function's entry: the flags are dead; every
# register is preserved.
	.type	__bincfi_jit_gate, @function
__bincfi_jit_gate:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rcx
	.cfi_adjust_cfa_offset 8
	mov	24(%rsp), %rax			# R
	lea	__bincfi_seg(%rip), %rcx
	cmp	%rcx, %rax
	jb	1f
	lea	__bincfi_end(%rip), %rcx
	cmp	%rcx, %rax
	jb	3f
1:	cmp	%gs:BINCFI_SS_ZLO, %rax
	jb	2f
	cmp	%gs:BINCFI_SS_ZHI, %rax
	jae	2f
	cmpq	$__bincfi_jit_engine, %gs:BINCFI_SS_ZENG
	je	3f
2:	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	mov	%rax, %rdi
	mov	$__bincfi_jit_engine, %esi
	call	.Lbincfi_jit_zone
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
	cmp	%gs:BINCFI_SS_ZLO, %rax
	jb	4f
	cmp	%gs:BINCFI_SS_ZHI, %rax
	jae	4f
	cmpq	$__bincfi_jit_engine, %gs:BINCFI_SS_ZENG
	jne	4f
3:	mov	%gs:BINCFI_SS_SSP, %rcx
	sub	$8, %rcx
	mov	%rcx, %gs:BINCFI_SS_SSP	# SSP first, as __bincfi_ss_push
	mov	%rax, (%rcx)			# R
	add	%gs:BINCFI_SS_TWIN, %rcx
	mov	%rax, (%rcx)			# and R as its twin: T' returns to the caller
	pop	%rcx
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
4:	add	$16, %rsp			# (%rsp): the stub's nopl, naming T; 8(%rsp): R
	.cfi_adjust_cfa_offset -16
	lea	.Lbincfi_kind_jit(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.Lbincfi_kind_jit:	.asciz	"JIT call (return address outside its engine's JIT code)"
.endm
