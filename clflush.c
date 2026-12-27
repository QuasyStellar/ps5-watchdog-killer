/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CLFLUSH stub rider.  See clflush.h for the mechanism.  Everything
 * here is a minimal port of the existing kernel-patch cache coherency pattern.
 */
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "include/kutil.h"
#include "include/clflush.h"
#include "include/wk_log.h"

/* --------- 11.40 sysent/ppid offsets (same as the 11.40 symbol tables) --- */
#define WK_OFF_SYSENT       0xEE0B20
#define WK_SYSENT_SIZE      0x30
#define WK_SYSENT_SY_CALL   0x08
#define WK_SYS_GETPPID      20
/*
 * Two stub sizes.  A plain CLFLUSH or WBINVD stub fits in 16 bytes
 * and must NOT grow: the sys_getppid impl region in the Sony kernel
 * contains adjacent functions/aligned padding past the first ~16-20
 * bytes, and overwriting them has been observed to kill the loader.
 * The atomic CR0.WP write stub is longer (~45 bytes) because it has
 * two imm64 operands; its write stays contained by leaving the
 * remainder of the 64-byte scratch untouched on the small-stub path.
 * hot_save covers the full 64 bytes so we can restore after either
 * write size.
 */
#define WK_HOOK_PATCH_SIZE  64
#define WK_STUB_SMALL       16

static uint64_t s_orig_h = 0;
static uint8_t  s_hot_save[WK_HOOK_PATCH_SIZE];
static int      s_ready = 0;

int wk_clflush_init(uint64_t ktext_base)
{
    uint64_t sysent      = ktext_base + WK_OFF_SYSENT;
    uint64_t ppid_entry  = sysent + WK_SYS_GETPPID * WK_SYSENT_SIZE;
    uint64_t sy_call     = kread64(ppid_entry + WK_SYSENT_SY_CALL);

    uint8_t prolog[WK_HOOK_PATCH_SIZE];
    kread(sy_call, prolog, sizeof(prolog));

    /* Decode JMP rel32 trampoline if present (PS5 ships it this way). */
    uint64_t impl = sy_call;
    if (prolog[0] == 0xE9) {
        int32_t rel;
        memcpy(&rel, &prolog[1], 4);
        impl = sy_call + 5 + (int64_t)rel;
        DBG("clflush: sys_getppid trampoline, impl at 0x%lx\n",
            (unsigned long)impl);
    } else {
        DBG("clflush: sys_getppid direct at 0x%lx\n", (unsigned long)impl);
    }

    /* Warm L1I: a plain getppid() ensures the impl prolog is cached
     * on this core before we overwrite it. */
    (void)getppid();
    usleep(50000);

    kread(impl, s_hot_save, sizeof(s_hot_save));
    s_orig_h = impl;
    s_ready  = 1;

    OK("clflush: ready (orig_h=0x%lx)\n", (unsigned long)s_orig_h);
    return 0;
}

void wk_clflush_line(uint64_t kaddr)
{
    if (!s_ready) {
        ERR("clflush: not initialised, skipping flush of 0x%lx\n",
            (unsigned long)kaddr);
        return;
    }
    uint64_t line = kaddr & ~63ULL;

    /* Small 16-byte stub.  DO NOT widen: writing past byte 16 into
     * sys_getppid has been observed to kill the loader (adjacent
     * kernel code gets clobbered). */
    uint8_t stub[WK_STUB_SMALL] = {
        0x48, 0xBF,
        0, 0, 0, 0, 0, 0, 0, 0,       /* mov rdi, line */
        0x0F, 0xAE, 0x3F,             /* clflush [rdi] */
        0x31, 0xC0,                   /* xor eax, eax  */
        0xC3                          /* ret           */
    };
    memcpy(&stub[2], &line, 8);

    kwrite(s_orig_h, stub, sizeof(stub));
    (void)getppid();
}

void wk_clflush_region(uint64_t kaddr, size_t len)
{
    uint64_t start = kaddr & ~63ULL;
    uint64_t end   = (kaddr + len + 63ULL) & ~63ULL;
    for (uint64_t a = start; a < end; a += 64)
        wk_clflush_line(a);
}

void wk_clflush_finish(void)
{
    if (!s_ready) return;
    kwrite(s_orig_h, s_hot_save, sizeof(s_hot_save));
    s_ready = 0;
    OK("clflush: sys_getppid prolog restored\n");
}

/* --- Extended rider primitives (need byepervisor-1140-extended) --- */

void wk_wbinvd_global(void)
{
    if (!s_ready) {
        ERR("wbinvd: rider not initialised\n");
        return;
    }
    /*
     *   wbinvd        0F 09
     *   xor eax, eax  31 C0
     *   ret           C3
     * Padded to the small-stub slot (16 bytes); DO NOT widen (see
     * wk_clflush_line).
     */
    static const uint8_t stub[WK_STUB_SMALL] = {
        0x0F, 0x09,
        0x31, 0xC0,
        0xC3,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
    };
    kwrite(s_orig_h, stub, sizeof(stub));
    (void)getppid();
}

void wk_cr0wp_write_bytes(uint64_t kaddr, const void *src, size_t len)
{
    if (!s_ready) {
        ERR("cr0wp: rider not initialised\n");
        return;
    }
    /*
     * clear_stub:
     *   mov  rax, cr0      0F 20 C0
     *   and  rax, ~0x10000 48 25 FF FF FE FF   (imm32 sign-extended to clear bit 16 only)
     *   mov  cr0, rax      0F 22 C0
     *   xor  eax, eax      31 C0
     *   ret                C3
     * = 15 bytes, padded to 16.
     */
    static const uint8_t clear_stub[WK_STUB_SMALL] = {
        0x0F, 0x20, 0xC0,
        0x48, 0x25, 0xFF, 0xFF, 0xFE, 0xFF,
        0x0F, 0x22, 0xC0,
        0x31, 0xC0,
        0xC3,
        0x90
    };
    /*
     * set_stub:
     *   mov  rax, cr0       0F 20 C0
     *   or   rax, 0x10000   48 0D 00 00 01 00
     *   mov  cr0, rax       0F 22 C0
     *   xor  eax, eax       31 C0
     *   ret                 C3
     */
    static const uint8_t set_stub[WK_STUB_SMALL] = {
        0x0F, 0x20, 0xC0,
        0x48, 0x0D, 0x00, 0x00, 0x01, 0x00,
        0x0F, 0x22, 0xC0,
        0x31, 0xC0,
        0xC3,
        0x90
    };

    DBG("cr0wp: clearing WP via sys_getppid stub\n");
    kwrite(s_orig_h, clear_stub, sizeof(clear_stub));
    (void)getppid();

    DBG("cr0wp: kernel_copyin %zu bytes @ 0x%lx\n", len, (unsigned long)kaddr);
    kwrite(kaddr, src, len);

    DBG("cr0wp: setting WP via sys_getppid stub\n");
    kwrite(s_orig_h, set_stub, sizeof(set_stub));
    (void)getppid();

    /* Global cache + instruction fetch flush so the patch is visible
     * everywhere.  On a byepervisor-extended host this is a single
     * wbinvd instruction, far cheaper than a per-line CLFLUSH loop. */
    wk_wbinvd_global();
}

void wk_cr0wp_write_dword_atomic(uint64_t kaddr, uint32_t value)
{
    if (!s_ready) {
        ERR("cr0wp_atomic: rider not initialised\n");
        return;
    }
    /*
     * Build one stub that does everything between save-CR0 and
     * restore-CR0, so no other kernel code ever observes CR0.WP == 0.
     * Layout (45 bytes):
     *
     *   0F 20 C0                         mov    rax, cr0
     *   49 89 C0                         mov    r8,  rax          ; save original
     *   48 25 FF FF FE FF                and    rax, 0xFFFFFFFFFFFEFFFF  (clear bit 16)
     *   0F 22 C0                         mov    cr0, rax
     *   48 BF <8 bytes = kaddr>          mov    rdi, kaddr
     *   C7 07 <4 bytes = value>          mov    DWORD PTR [rdi], value
     *   4C 89 C0                         mov    rax, r8
     *   0F 22 C0                         mov    cr0, rax
     *   31 C0                            xor    eax, eax
     *   C3                               ret
     */
    uint8_t stub[WK_HOOK_PATCH_SIZE];
    for (size_t i = 0; i < sizeof(stub); i++) stub[i] = 0x90; /* NOP pad */

    size_t o = 0;
    stub[o++] = 0x0F; stub[o++] = 0x20; stub[o++] = 0xC0;              /* mov rax, cr0 */
    stub[o++] = 0x49; stub[o++] = 0x89; stub[o++] = 0xC0;              /* mov r8,  rax */
    stub[o++] = 0x48; stub[o++] = 0x25;
    stub[o++] = 0xFF; stub[o++] = 0xFF; stub[o++] = 0xFE; stub[o++] = 0xFF; /* and rax, ~0x10000 */
    stub[o++] = 0x0F; stub[o++] = 0x22; stub[o++] = 0xC0;              /* mov cr0, rax */

    stub[o++] = 0x48; stub[o++] = 0xBF;                                /* mov rdi, imm64 */
    memcpy(&stub[o], &kaddr, 8); o += 8;

    stub[o++] = 0xC7; stub[o++] = 0x07;                                /* mov [rdi], imm32 */
    memcpy(&stub[o], &value, 4); o += 4;

    stub[o++] = 0x4C; stub[o++] = 0x89; stub[o++] = 0xC0;              /* mov rax, r8 */
    stub[o++] = 0x0F; stub[o++] = 0x22; stub[o++] = 0xC0;              /* mov cr0, rax */

    stub[o++] = 0x31; stub[o++] = 0xC0;                                /* xor eax, eax */
    stub[o++] = 0xC3;                                                  /* ret */

    DBG("cr0wp_atomic: stub built (%zu bytes used), installing\n", o);
    kwrite(s_orig_h, stub, sizeof(stub));
    (void)getppid();

    /* Flush caches so I-fetch at the patched address sees the DRAM
     * copy (also invalidates the stub bytes in L1D on this core). */
    wk_wbinvd_global();
    DBG("cr0wp_atomic: done\n");
}
