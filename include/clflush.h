/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Cache-line flush helper for kernel-text patches.
 *
 * Context: PS5 runs on AMD Zen 2.  kernel_copyin writes land in L1D of
 * the issuing core.  I-fetch on ANY core walks L1I -> L2 -> DRAM and
 * does NOT snoop L1D (this is the SMC trap configuration PS5 uses), so
 * a kwrite is invisible to execution until the dirty L1D line is
 * written back to DRAM.
 *
 * Pattern (copied minimally from an existing sys_getppid stub rider pattern):
 *   1. Warm sys_getppid via getppid() so its prolog is HOT in L1I.
 *   2. Save that prolog.
 *   3. For every cache line we need flushed:
 *        - write a 16-byte CLFLUSH stub into the sys_getppid prolog:
 *            mov  rdi, <line_addr>   ; 48 BF <8 bytes>
 *            clflush [rdi]           ; 0F AE 3F
 *            xor  eax, eax           ; 31 C0
 *            ret                     ; C3
 *        - call getppid() so the kernel executes it.
 *   4. Restore the saved prolog.
 */
#ifndef WK_CLFLUSH_H
#define WK_CLFLUSH_H

#include <stdint.h>

int  wk_clflush_init(uint64_t ktext_base);
void wk_clflush_line(uint64_t kaddr);     /* kaddr need not be aligned */
void wk_clflush_region(uint64_t kaddr, size_t len);
void wk_clflush_finish(void);

/*
 * Extended rider primitives (require byepervisor-1140-extended TIER 1):
 *
 *   wk_wbinvd_global      - one wbinvd instruction, flushes every
 *                           cache level on every core.  Requires the
 *                           WBINVD intercept to be off.  Much simpler
 *                           than the per-line CLFLUSH loop.
 *
 *   wk_cr0wp_write_bytes  - write to a kernel page whose guest-level
 *                           FreeBSD PTE marks RW=0 (kdata .rodata,
 *                           CFI config DWORD, etc.) by temporarily
 *                           clearing CR0.WP from ring 0 before the
 *                           kernel_copyin and setting it back after.
 *                           Requires the CR0 write intercept to be
 *                           off (TIER 1 CR_CLR_T1 bit 16).
 */
void wk_wbinvd_global(void);
/* Deprecated split path (two separate stub rounds, CR0.WP stays off
 * across a syscall boundary - Sony kernel observed to kill the loader
 * during the window).  Kept for reference only.
 */
void wk_cr0wp_write_bytes(uint64_t kaddr, const void *src, size_t len);

/*
 * Atomic CR0.WP-flip write: build one stub that saves CR0, clears WP,
 * writes `value` (dword) to `kaddr`, restores CR0, returns.  Executed
 * via one getppid() call so CR0.WP is never seen as cleared by any
 * other code path.  Requires byepervisor-1140-extended TIER 1 (CR0
 * write intercept off).
 */
void wk_cr0wp_write_dword_atomic(uint64_t kaddr, uint32_t value);

#endif
