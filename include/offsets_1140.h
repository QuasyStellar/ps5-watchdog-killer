/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * PS5 11.40 watchdog neutralizer offsets.
 *
 * All offsets are relative to KERNEL_ADDRESS_TEXT_BASE unless noted.
 * Sourced from /tmp/claude-1000/.../watchdog_neutralizer_report.md
 * (kernel_1140.bin scanning + string xrefs).
 *
 * Categories (from research report):
 *   A  process-level monitors
 *   B  ShellCore/SceLncApp integrity triggers
 *   C  memory corruption / VM subsystem
 *   D  code integrity (CFI, text-section monitors)
 *   E  signal / IPC anomaly delivery
 *   F  SAMU mailbox watchdog
 *   G  kernel panic triggers
 *   H  timer-based periodic checks
 *   I  context switch hooks
 *   J  hypervisor-residual (covered by Byepervisor)
 */
#ifndef WK_OFFSETS_1140_H
#define WK_OFFSETS_1140_H

#include <stdint.h>

/* Patch classification */
enum wk_class {
    WK_MUST,            /* required for defeating the sub-kernel kill path */
    WK_NICE,            /* complements must-haves      */
    WK_LOW,             /* speculative / future-proof  */
    WK_VERIFY_ONLY      /* already hooked by another live payload: only read-back */
};

/* How to apply a patch */
enum wk_kind {
    WK_WRITE_BYTES,       /* overwrite bytes at offset               */
    WK_WRITE_DWORD,       /* overwrite 4-byte word at offset         */
    WK_WRITE_DWORD_IOMMU, /* same, but via IOMMU (legacy, unreliable) */
    WK_WRITE_BYTES_IOMMU, /* bytes via IOMMU (legacy, unreliable)    */
    WK_WRITE_DWORD_CR0WP, /* CR0.WP flip + normal kernel_copyin      */
    WK_WRITE_BYTES_CR0WP, /* CR0.WP flip + normal kernel_copyin      */
    WK_READ_BACK          /* verify-only; no write                   */
};

struct wk_patch {
    const char       *name;       /* human label                                      */
    const char       *category;   /* A..J                                             */
    enum wk_class     cls;
    enum wk_kind      kind;
    uint64_t          offset;     /* relative to ktext_base (unless data_region != 0) */
    const uint8_t    *bytes;      /* bytes to write (or expected for verify_only)     */
    uint32_t          dword;      /* used when kind == WK_WRITE_DWORD                 */
    uint32_t          size;       /* bytes length                                     */
    const char       *rationale;  /* what this defeats, one line                      */
};

/*
 * 14 candidates from the research report, arranged by # as listed.
 * Patch bytes come straight from the "Patch bytes" column of the
 * neutralizer package table; rationale lines are compressed from the
 * per-candidate deep dive.
 */

/* ret   = 0xC3                                          */
/* ret_pad4 = C3 90 90 90  (one-byte ret + 3 NOP sled)   */
/* xor_rax_rax_ret = 31 C0 C3                            */
/* mov_eax_1_ret = B8 01 00 00 00 C3                     */

static const uint8_t WK_BYTES_RET0_PAD4[4] = { 0xC3, 0x90, 0x90, 0x90 };
static const uint8_t WK_BYTES_XOR_RAX_RET[3] = { 0x31, 0xC0, 0xC3 };
static const uint8_t WK_BYTES_MOV_EAX1_RET[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };

/*
 * The 14-candidate table.  Offsets already covered externally are read-back only
 * so we can corroborate that those already-live patches look correct
 * before we touch anything else.
 */
#define WK_PATCH_COUNT 15

static const struct wk_patch WK_PATCHES[WK_PATCH_COUNT] = {
    /* #1  CFI fatal check: ret early so unsan_handle_cfi_check_fail never aborts */
    {
        .name     = "cfi_check_fail (ret early)",
        .category = "D",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x4EC9A0,
        .bytes    = WK_BYTES_RET0_PAD4,
        .size     = 4,
        .rationale= "Neuters __ubsan_handle_cfi_check_fail so CFI mismatches no longer panic",
    },
    /* #2  CFI mode predicate.  Alternative to patching #3's DWORD (we patch #3 instead) */
    {
        .name     = "cfi_mode_is_fatal (force non-fatal) [ALT, not applied]",
        .category = "D",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0xB77BB0,
        .bytes    = WK_BYTES_MOV_EAX1_RET,
        .size     = 6,
        .rationale= "Alternative to DWORD patch @ 0x193E15C; not applied, verify only",
    },
    /* #3  CFI config DWORD in .data (kdata): fatal(1) -> log(4)
     *     v0.1: plain kernel_copyin -> kernel panic (CR0.WP respects
     *           FreeBSD PTE RW=0 on kdata).
     *     v0.4: IOMMU path (kernel_iommu_copyin) -> returns rc=-1
     *           because kdata is not mapped in the IOMMU device page
     *           tables.  Not fatal, but no write landed.
     *     v0.5: split CR0.WP flip (clear via stub -> kernel_copyin ->
     *           set via stub).  Loader killed mid-syscall.
     *     v0.6..0.8: atomic CR0.WP flip (one stub does everything in
     *           ring 0 between save-CR0 and restore-CR0).  Crashes
     *           the WHOLE CONSOLE within nanoseconds.
     *     Empirical conclusion: Sony has a sub-kernel watchdog
     *     (likely SMM or A53 SAMU) that detects any CR0.WP mutation
     *     and panics before our stub finishes.  See
     *     project-cr0wp-watchdog-todo for the pending research.
     *     Current state: READ_BACK only.  Patch #1 (ret early from
     *     handle_cfi_check_fail) already neutralises the CFI code
     *     path before this DWORD ever gets read, so #3 is not needed
     *     to defeat CFI; it is just a belt-and-braces upgrade that
     *     turns out to be gated by hardware.
     */
    {
        .name     = "cfi_config_dword (read-back: CR0.WP write unsafe)",
        .category = "D",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0x193E15C,
        .bytes    = NULL,
        .dword    = 0x00000004,
        .size     = 4,
        .rationale= "READ ONLY (any CR0.WP flip crashes console); #1 covers CFI anyway",
    },
    /* #4  Cross-proc memory access validator: return 0 (success) */
    {
        .name     = "proc_rwmem_validator (xor rax,rax; ret)",
        .category = "A",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0xA8AA10,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "Short-circuits the validator that EPERMs cross-process writes",
    },
    /* #5  KERNEL_INSECURE logger: return 0 so it never records its complaint */
    {
        .name     = "insecure_logger (xor rax,rax; ret)",
        .category = "A",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x5BE550,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "Silences KERNEL_INSECURE anomaly logger (avoid downstream reactions)",
    },
    /* #6  mDBG signal delivery: suspected SIGKILL path.  THE KILLER. */
    {
        .name     = "mDBG_signal_delivery (xor rax,rax; ret)",
        .category = "E",
        .cls      = WK_MUST,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x826E40,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "Prime suspect for a prior loader kill pattern: mDBG debug-signal delivery",
    },
    /* #7  vm_map_protect.  Kept as verify-only (we call it from kekcall) */
    {
        .name     = "vm_map_protect (verify-only)",
        .category = "C",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x373F80,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "VM map protect helper; read-back only to prove we have the right base",
    },
    /* #8  mprotect_check  (already hooked by another live payload; readback-only) */
    {
        .name     = "mprotect_check (already patched, verify-only)",
        .category = "C",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x3741BD,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "Known mprotect RWX fix; expected to be live",
    },
    /* #9  SceGcWatchdog init caller.  NOP the call so watchdog never arms. */
    {
        .name     = "SceGcWatchdog init caller (nop call)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_READ_BACK,
        .offset   = 0x58DE3B,
        .bytes    = NULL,
        .size     = 5,
        .rationale= "NOP-out watchdog init call; LOW confidence, verify-only first",
    },
    /* #10 cpumode_watchdog - resolved 2026-12-27 round-2 research.
     * LEA's "SceCpumodeWatchDog" @ kdata 0x116D509, body calls
     * cpumode_check_invariants + CALL+UD2 panic chain. */
    {
        .name     = "cpumode_watchdog (ret early)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x77A960,
        .bytes    = WK_BYTES_RET0_PAD4,
        .size     = 4,
        .rationale= "Neuters SceCpumodeWatchDog: ret before CALL+UD2 panic chain",
    },
    /* #11 sceSblAuthMgrSmIsLoadable2  (already hooked) */
    {
        .name     = "sceSblAuthMgrSmIsLoadable2 (already hooked, verify-only)",
        .category = "B",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x3DD9A0,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "Known FSELF authorizer hook, should match JMP rel32 pattern",
    },
    /* #12 sceSblServiceMailbox (already hooked) */
    {
        .name     = "sceSblServiceMailbox (already hooked, verify-only)",
        .category = "F",
        .cls      = WK_VERIFY_ONLY,
        .kind     = WK_READ_BACK,
        .offset   = 0x6290C0,
        .bytes    = NULL,
        .size     = 16,
        .rationale= "Known mailbox hook, should match JMP rel32 pattern",
    },
    /* #13 panic() INSECURE callsites - resolved 2026-12-27 round-2.
     * Single "INSECURE" format string has one LEA xref: inside the
     * insecure_logger covered by patch #5.  Logger tail-calls printf,
     * never vpanic.  No new patch required. */
    {
        .name     = "panic_insecure_callsites (resolved, covered by #5)",
        .category = "G",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0,
        .bytes    = NULL,
        .size     = 0,
        .rationale= "Single INSECURE xref is already patched via #5 insecure_logger",
    },
    /* #14 p_canptrace / debug - deferred.
     * No string hints anywhere in the binary; FreeBSD kern_ptrace
     * carries no debug strings.  Would need sysent-table walk
     * (SYS_ptrace index 26 at OFF_SYSENT + 0x30*26 + 8).  Out of
     * scope for a string/xref-based pass. */
    {
        .name     = "p_canptrace_debug (deferred)",
        .category = "I",
        .cls      = WK_LOW,
        .kind     = WK_READ_BACK,
        .offset   = 0,
        .bytes    = NULL,
        .size     = 0,
        .rationale= "Needs sysent walk; deferred to a dedicated research pass",
    },
    /* #15 cpumode_check_invariants - companion to #10.
     * Single caller is cpumode_watchdog itself (0x77A9AE).  State
     * machine validator with two UD2 panic sites (0x77AA38, 0x77ABDC).
     * Returning 0 "ok" early makes both UD2s unreachable. */
    {
        .name     = "cpumode_check_invariants (xor rax,rax; ret)",
        .category = "H",
        .cls      = WK_NICE,
        .kind     = WK_WRITE_BYTES,
        .offset   = 0x77AA40,
        .bytes    = WK_BYTES_XOR_RAX_RET,
        .size     = 3,
        .rationale= "Forces cpumode_check_invariants to return ok; UD2 panic sites dead",
    },
};

#endif
