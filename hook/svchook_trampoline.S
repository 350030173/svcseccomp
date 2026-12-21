// svchook_trampoline.S — SvcHook 热点路径（AArch64 汇编）
//
// 本文件包含两类汇编代码：
//   1. svchook_tpl_start：每个被 hook 的 svc #0 站点所用的跳板模板。
//      C 代码会把模板复制到站点 ±128MB 内的跳板页，并改写末尾的字面量
//      （日志开关指针、站点描述指针、C 处理函数指针）和回跳分支。
//   2. svchook_raw_syscall6：C 侧直连 syscall 的汇编实现，避免经过 libc 包装。
//
// 跳板先检查日志开关：
//   - 日志关闭（达到 20000 条上限）时走快路径，只执行 svc 再回跳，不保存寄存器；
//   - 日志开启时保存完整用户态上下文，调用 C 日志处理函数，再恢复并回跳。
// 快路径仅使用 x16/x17，并临时压栈保存；不改变 NZCV，不触碰其他寄存器。

    .text
    .p2align 2

    .global svchook_tpl_start
svchook_tpl_start:
    // 临时保存 x16/x17，检查日志开关（ldr/cbnz 不改 NZCV）。
    stp x16, x17, [sp, #-16]!
    ldr x16, svchook_tpl_flag_literal
    ldr w16, [x16]
    cbnz w16, svchook_tpl_full_save
    // 快路径：日志已关闭，直接执行原始 svc + 回跳。
    ldp x16, x17, [sp], #16
    svc #0
    b svchook_tpl_back_branch

svchook_tpl_full_save:
    ldp x16, x17, [sp], #16
    // 完整上下文：x0-x30、NZCV、q0-q31、FPCR、FPSR。
    sub sp, sp, #0x310
    stp x0, x1, [sp, #0x000]
    stp x2, x3, [sp, #0x010]
    stp x4, x5, [sp, #0x020]
    stp x6, x7, [sp, #0x030]
    stp x8, x9, [sp, #0x040]
    stp x10, x11, [sp, #0x050]
    stp x12, x13, [sp, #0x060]
    stp x14, x15, [sp, #0x070]
    stp x16, x17, [sp, #0x080]
    stp x18, x19, [sp, #0x090]
    stp x20, x21, [sp, #0x0A0]
    stp x22, x23, [sp, #0x0B0]
    stp x24, x25, [sp, #0x0C0]
    stp x26, x27, [sp, #0x0D0]
    stp x28, x29, [sp, #0x0E0]
    str x30, [sp, #0x0F0]
    mrs x30, nzcv
    str x30, [sp, #0x0F8]
    stp q0, q1, [sp, #0x100]
    stp q2, q3, [sp, #0x120]
    stp q4, q5, [sp, #0x140]
    stp q6, q7, [sp, #0x160]
    stp q8, q9, [sp, #0x180]
    stp q10, q11, [sp, #0x1A0]
    stp q12, q13, [sp, #0x1C0]
    stp q14, q15, [sp, #0x1E0]
    stp q16, q17, [sp, #0x200]
    stp q18, q19, [sp, #0x220]
    stp q20, q21, [sp, #0x240]
    stp q22, q23, [sp, #0x260]
    stp q24, q25, [sp, #0x280]
    stp q26, q27, [sp, #0x2A0]
    stp q28, q29, [sp, #0x2C0]
    stp q30, q31, [sp, #0x2E0]
    mrs x30, fpcr
    str x30, [sp, #0x300]
    mrs x30, fpsr
    str x30, [sp, #0x308]

    // 调用 C 处理函数：x0 = 保存的寄存器区，x1 = 站点描述。
    mov x0, sp
    ldr x1, svchook_tpl_meta_literal
    ldr x16, svchook_tpl_handler_literal
    blr x16

    // 恢复 NZCV、FPCR、FPSR、q0-q31、x0-x30。
    ldr x30, [sp, #0x0F8]
    msr nzcv, x30
    ldr x30, [sp, #0x300]
    msr fpcr, x30
    ldr x30, [sp, #0x308]
    msr fpsr, x30
    ldp q0, q1, [sp, #0x100]
    ldp q2, q3, [sp, #0x120]
    ldp q4, q5, [sp, #0x140]
    ldp q6, q7, [sp, #0x160]
    ldp q8, q9, [sp, #0x180]
    ldp q10, q11, [sp, #0x1A0]
    ldp q12, q13, [sp, #0x1C0]
    ldp q14, q15, [sp, #0x1E0]
    ldp q16, q17, [sp, #0x200]
    ldp q18, q19, [sp, #0x220]
    ldp q20, q21, [sp, #0x240]
    ldp q22, q23, [sp, #0x260]
    ldp q24, q25, [sp, #0x280]
    ldp q26, q27, [sp, #0x2A0]
    ldp q28, q29, [sp, #0x2C0]
    ldp q30, q31, [sp, #0x2E0]
    ldp x2, x3, [sp, #0x010]
    ldp x4, x5, [sp, #0x020]
    ldp x6, x7, [sp, #0x030]
    ldp x8, x9, [sp, #0x040]
    ldp x10, x11, [sp, #0x050]
    ldp x12, x13, [sp, #0x060]
    ldp x14, x15, [sp, #0x070]
    ldp x16, x17, [sp, #0x080]
    ldp x18, x19, [sp, #0x090]
    ldp x20, x21, [sp, #0x0A0]
    ldp x22, x23, [sp, #0x0B0]
    ldp x24, x25, [sp, #0x0C0]
    ldp x26, x27, [sp, #0x0D0]
    ldp x28, x29, [sp, #0x0E0]
    ldr x30, [sp, #0x0F0]
    ldp x0, x1, [sp, #0x000]
    add sp, sp, #0x310

    // 回跳分支：C 复制模板后会把它改写成 b 站点的下一条指令。
    .global svchook_tpl_back_branch
svchook_tpl_back_branch:
    b .

    // 三个待 C 填写的 64 位字面量。
    .p2align 3
    .global svchook_tpl_flag_literal
svchook_tpl_flag_literal:
    .quad 0x3333333333333333
    .p2align 3
    .global svchook_tpl_meta_literal
svchook_tpl_meta_literal:
    .quad 0x1111111111111111
    .p2align 3
    .global svchook_tpl_handler_literal
svchook_tpl_handler_literal:
    .quad 0x2222222222222222

    .global svchook_tpl_end
svchook_tpl_end:

// ---------------------------------------------------------------------
// long svchook_raw_syscall6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
// AArch64 ABI: x0=nr, x1=a0, x2=a1, x3=a2, x4=a3, x5=a4, x6=a5。
// 只使用调用者保存寄存器，x19-x28、x29、x30 不变；返回值在 x0。
// ---------------------------------------------------------------------
    .text
    .p2align 2
    .global svchook_raw_syscall6
svchook_raw_syscall6:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
    ret
