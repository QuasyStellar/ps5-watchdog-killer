/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * PS5 10.40 (raw 0x10400007, regular retail) watchdog-table.
 *
 * Every non-zero write site below is backed by a local 10.40 static
 * reference from dumps/kernel_text_1040_w32.bin (RVA == file offset):
 *
 *   0x48CF00  KERNEL_CFI_CHECK / FUN_0048cf00: CFI fail handler, string
 *             "cfi_check_fail: data %p, caller %p, callee %p" xref at
 *             0x48cf68; same offset in the proven loader off_1040.
 *   0x55D1D0  FUN_0055d1d0: "[KERNEL][INSECURE] pid %d pasid %d"
 *             string xref at 0x55d20a.
 *   0x715370  FUN_00715370: "SceCpumodeWatchDog" string xref at
 *             0x71537a; loop calls 0x715450.
 *   0x715450  FUN_00715450: "cpumode_check_invariants ..." string xrefs
 *             at 0x71555d/0x715596/0x7155cc/0x715617/0x715654.
 *   0x52CFC0  gc_initialize_watchdog: "gc_initialize_watchdog" string
 *             xref inside; "SceGcWatchdog" xref at 0x52cfea.
 *   0x7C0EE0  FUN_007c0ee0: target-proc permission validator on the mDBG
 *             rwmem path (called by FUN_007c0f60 / FUN_007c0d00 /
 *             FUN_007c0d40 / FUN_007c17f0 before debug_rwmem).  It resolves
 *             the target proc with FUN_005612b0(pid) and rejects it unless
 *             the target carries a debug authid or FUN_00627370() passes.
 *             10.40 patch is a 5-byte tail-jump to FUN_005612b0 (pfind),
 *             so the returned proc skips the authid restriction while
 *             preserving the exact return ABI.  (The 11.40 site is a
 *             status-returning validator and uses xor rax,rax;ret.)
 *   0x7C0810  FUN_007c0810: mDBG signal delivery; string
 *             "mDBG: Sending signal(pid: %d, tid: %d, signo: 0x%x)"
 *             @0x104402d has its unique lea xref at 0x7c0965.
 *
 * Unresolved sites are left with offset 0 (no guessed offsets).  The
 * MUST-class unresolved entries are reported as blockers by
 * patches.c and make the run return failure; they are not silently
 * treated as neutralized.
 *
 * 10.40 has only the NP-only extended strike (NESTED_CTRL 9 -> 8, no
 * TIER 1/2/3 intercepts).  Therefore WBINVD and CR0.WP flip paths are
 * NOT available: patches are flushed with the CLFLUSH rider, and the
 * 10.40 build never uses CR0WP/IOMMU patch kinds.
 */
#ifndef WK_OFFSETS_1040_H
#define WK_OFFSETS_1040_H

#include <stddef.h>
#include <stdint.h>

enum wk_class {
    WK_MUST,
    WK_NICE,
    WK_LOW,
    WK_VERIFY_ONLY
};

enum wk_kind {
    WK_WRITE_BYTES,
    WK_WRITE_DWORD,
    WK_WRITE_DWORD_IOMMU,
    WK_WRITE_BYTES_IOMMU,
    WK_WRITE_DWORD_CR0WP,
    WK_WRITE_BYTES_CR0WP,
    WK_READ_BACK
};

struct wk_patch {
    const char       *name;
    const char       *category;
    enum wk_class     cls;
    enum wk_kind      kind;
    uint64_t          offset;
    const uint8_t    *bytes;
    uint32_t          dword;
    uint32_t          size;
    const char       *rationale;
};

static const uint8_t WK_BYTES_RET0_PAD4[4] = { 0xC3, 0x90, 0x90, 0x90 };
static const uint8_t WK_BYTES_XOR_RAX_RET[3] = { 0x31, 0xC0, 0xC3 };
/* E9 rel32 -> FUN_005612b0 from 0x7c0ee0 (0x5612b0 - 0x7c0ee5 = -0x25fc35). */
static const uint8_t WK_BYTES_1040_PFIND_JMP[5] = { 0xE9, 0xCB, 0x03, 0xDA, 0xFF };

#define WK_PATCH_COUNT 15

static const struct wk_patch WK_PATCHES[WK_PATCH_COUNT] = {
    /* #1  CFI fatal check handler (10.40 FUN_0048cf00 / KERNEL_CFI_CHECK) */
    {
        .name     = "cfi_check_fail (ret early)",
        .category = "D",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x48CF00,
        .bytes    = WK_BYTES_RET0_PAD4,
        .size     = 4,
        .rationale= "10.40 FUN_0048cf00 CFI fail handler (cfi_check_fail string xref 0x48cf68); ret early",
    },
    /* #2  CFI mode predicate: 10.40 FUN_00b033d0 (kernel-type predicate) */
    {
        .name     = "cfi_mode_is_fatal (FUN_00b033d0, verify-only)",
        .category = "D",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0xB033D0,
        .bytes    = NULL,
        .size     = 19,
        .rationale= "10.40 FUN_00b033d0 loads DAT_018bb994 and returns (value==4); called by FUN_0048cf00 at 0x48cf10/0x48cf22; matches 11.40 cfi_mode_is_fatal 0xB77BB0 (delta 0x747E0); inline check at 0x48cf19",
    },
    /* #3  CFI config / kernel-type DWORD (10.40 DAT_018bb994, read-back only) */
    {
        .name     = "cfi_config_dword (kernel type DAT_018bb994, verify-only)",
        .category = "D",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0x18BB994,
        .bytes    = NULL,
        .dword    = 0x00000001,
        .size     = 4,
        .rationale= "10.40 kernel-type/config DWORD at 0x18BB994 (dump value 1=CEX; 00b03450 names 1..5 CEX/TestKit/DevKit/DevKit Intdev/CRONOS CEX; 0xB033D0 tests ==4); maps to 11.40 cfi_config_dword 0x193E15C (delta 0x827C8), read-back only; 0x1a3918f is a security_flags gate byte, not this dword",
    },
    /* #4  Cross-proc memory access validator (10.40 FUN_007c0ee0) */
    {
        .name     = "proc_rwmem_validator (bypass to pfind)",
        .category = "A",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x7C0EE0,
        .bytes    = WK_BYTES_1040_PFIND_JMP,
        .size     = 5,
        .rationale= "10.40 FUN_007c0ee0 is the mDBG rwmem target-proc permission check; tail-jump to pfind (0x5612b0) keeps proc ABI and drops the authid rejection",
    },
    /* #5  KERNEL_INSECURE logger (10.40 FUN_0055d1d0) */
    {
        .name     = "insecure_logger (xor rax,rax; ret)",
        .category = "A",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x55D1D0,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "10.40 FUN_0055d1d0 ([KERNEL][INSECURE] string xref 0x55d20a); silence anomaly logger",
    },
    /* #6  mDBG signal delivery (10.40 FUN_007c0810) */
    {
        .name     = "mDBG_signal_delivery (xor rax,rax; ret)",
        .category = "E",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x7C0810,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "10.40 FUN_007c0810; 'mDBG: Sending signal(pid: %d, tid: %d, signo: 0x%x)' @0x104402d lea xref 0x7c0965",
    },
    /* #7  vm_map_protect (10.40 FUN_00317b30, verify-only) */
    {
        .name     = "vm_map_protect (verify-only)",
        .category = "C",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x317B30,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 FUN_00317b30 (5195 B) contains '[KERNEL] mprotect: page table exhausted' xrefs 0x318053/0x31824d; maps to 11.40 vm_map_protect 0x373F80",
    },
    /* #8  mprotect_check (inner jne at vm_map_protect+0x23D, verify-only) */
    {
        .name     = "mprotect_check (verify-only)",
        .category = "C",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x317D6D,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 FUN_00317b30+0x23D (0x317D6D) is test dx,si / jne 0x318e8b, exactly 11.40 offset 0x3741BD = 0x373F80+0x23D; same W^X/mprotect inner check, verify-only",
    },
    /* #9  SceGcWatchdog init / gc_initialize_watchdog (verify-only first) */
    {
        .name     = "gc_initialize_watchdog (verify-only)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_READ_BACK,
        .offset   = 0x52CFC0,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 FUN_0052cfc0 (gc_initialize_watchdog + SceGcWatchdog string xrefs 0x52cfea/0x52d091)",
    },
    /* #10 SceCpumodeWatchDog (10.40 FUN_00715370) */
    {
        .name     = "cpumode_watchdog (ret early)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x715370,
        .bytes    = WK_BYTES_RET0_PAD4,
        .size     = 4,
        .rationale= "10.40 FUN_00715370 (SceCpumodeWatchDog string xref 0x71537a; calls 0x715450)",
    },
    /* #11 sceSblAuthMgrSmIsLoadable2 (10.40 FUN_0037eea0, verify-only) */
    {
        .name     = "sceSblAuthMgrSmIsLoadable2 (verify-only)",
        .category = "B",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x37EEA0,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 FUN_0037eea0 (474 B) references _sceSblAuthMgrSmIsLoadable2 string @0x10dde6f at xrefs 0x37efe4/0x37f007; maps to 11.40 0x3DD9A0",
    },
    /* #12 sceSblServiceMailbox (10.40 FUN_005c7380, verify-only) */
    {
        .name     = "sceSblServiceMailbox (verify-only)",
        .category = "F",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x5C7380,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 FUN_005c7380 (183 B) validates <=0x200 and calls SBL mailbox FUN_007c8140; sceSblServiceMailbox string @0x104b7e2 xref 0x5c7531 in adjacent wrapper",
    },
    /* #13 panic INSECURE callsites (covered by #5) */
    {
        .name     = "panic_insecure_callsites (covered by #5)",
        .category = "G",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0,
        .bytes    = NULL,
        .size     = 0,
        .rationale= "10.40: single INSECURE xref is inside FUN_0055d1d0 (#5)",
    },
    /* #14 p_canptrace / debug: real 10.40 ptrace handler (SYS_ptrace=26) */
    {
        .name     = "p_canptrace_debug (ptrace handler 0xA35760, verify-only)",
        .category = "I",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0xA35760,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "10.40 SYS_ptrace=26 (SDK sys/syscall.h): sysent 26 thunk 0x2B53A8 -> handler 0xA35760 (moves request/pid/addr/data, calls priv gate 0xADC5F0(0x2A7) and worker 0xA35A00, then read/write regs); worker checks visibility at 0x2F3BF0/0x2F5EB0; no separate p_canptrace symbol/string, verify-only at handler",
    },
    /* #15 cpumode_check_invariants (10.40 FUN_00715450) */
    {
        .name     = "cpumode_check_invariants (xor rax,rax; ret)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x715450,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "10.40 FUN_00715450 (cpumode_check_invariants string xrefs 0x71555d..0x715654)",
    },
};

#endif
