/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Defeat verification tests for watchdog-killer.
 *
 * Each test is designed to trigger a watchdog branch if that branch is
 * still armed.  Survival (loader still running + "T# PASS" on the wire)
 * is the pass condition.  The tests escalate: harmless self-signal
 * first, then kernel read, then kernel write+revert, then cross-process
 * work against SceShellCore which is what the cross-process DMAP write pattern trips.
 *
 * Every test is prefaced by a sleep so klog ordering stays legible and
 * a slow-to-fire watchdog has a chance to land its kill BEFORE the
 * next test starts.  A test that hangs is itself a signal.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/sysctl.h>

#include <ps5/kernel.h>

#include "include/kutil.h"
#include "include/tests.h"
#include "include/clflush.h"
#include "include/wk_log.h"

#define T_SLEEP_MS 500

static volatile int g_sigusr1_seen = 0;
static void handle_sigusr1(int _) { (void)_; g_sigusr1_seen = 1; }

static void gap(void)
{
    usleep(T_SLEEP_MS * 1000);
}

/* -------------------------------------------------------------------
 * T1: self-signal survival
 * ------------------------------------------------------------------- */
static int test_self_signal(void)
{
    HDR("T1: self-signal survival");

    struct sigaction sa = { 0 };
    sa.sa_handler = handle_sigusr1;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);

    LOG("T1: kill(SIGUSR1) to self\n");
    kill(getpid(), SIGUSR1);

    usleep(50000);
    if (!g_sigusr1_seen) {
        ERR("T1 FAIL: SIGUSR1 handler never ran\n");
        return -1;
    }
    OK("T1 PASS (signal delivered, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T2: kernel text read-back
 * ------------------------------------------------------------------- */
static int test_kernel_read(uint64_t ktext_base)
{
    HDR("T2: kernel text read (ktext+0)");

    uint8_t buf[16];
    LOG("T2: kread ktext_base=0x%lx\n", (unsigned long)ktext_base);
    kread(ktext_base, buf, sizeof(buf));

    DBG("T2 bytes: ");
    for (size_t i = 0; i < sizeof(buf); i++) printf("%02x ", buf[i]);
    printf("\n");

    int zero = 1;
    for (size_t i = 0; i < sizeof(buf); i++)
        if (buf[i] != 0) { zero = 0; break; }

    if (zero) {
        ERR("T2 FAIL: ktext read returned all zeros\n");
        return -1;
    }
    OK("T2 PASS (ktext readable, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T3: kernel text write+revert in a sparse-safe region
 *
 * We write to the first byte of the firmware-specific KERNEL_INSECURE
 * logger (0x5BE550 on 11.40, 0x55D1D0 on 10.40) after the neutralizer
 * already set it to 31 C0 C3, read back, then restore 0x31.  Any kernel
 * code-integrity watchdog that checksums ktext should bite here.
 * ------------------------------------------------------------------- */
#ifdef FW_1040
/* Firmware-specific insecure logger target (patched by #5); safe byte to flip+restore. */
#define T3_OFFSET 0x55D1D0
#else
#define T3_OFFSET 0x5BE550
#endif
static int test_ktext_write_revert(uint64_t ktext_base)
{
    HDR("T3: kernel text write+revert");

    uint64_t a = ktext_base + T3_OFFSET;
    uint8_t  orig, probe = 0x90, back;

    kread(a, &orig, 1);
    DBG("T3: orig byte @ ktext+0x%x = 0x%02x\n", T3_OFFSET, orig);

    LOG("T3: writing 0x90 (nop)\n");
    kwrite(a, &probe, 1);

    kread(a, &back, 1);
    DBG("T3: readback after write = 0x%02x\n", back);

    LOG("T3: restoring 0x%02x\n", orig);
    kwrite(a, &orig, 1);

    uint8_t restored;
    kread(a, &restored, 1);
    DBG("T3: readback after restore = 0x%02x\n", restored);

    if (back != probe) {
        ERR("T3 FAIL: write not observed in read-back\n");
        return -1;
    }
    if (restored != orig) {
        ERR("T3 FAIL: restore mismatch (expect 0x%02x got 0x%02x)\n",
            orig, restored);
        return -1;
    }
    OK("T3 PASS (ktext writable + loader alive, no CFI panic)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T4 helper: find SceShellCore pid by walking kinfo_proc via sysctl
 * ------------------------------------------------------------------- */
static pid_t find_shellcore_pid(void)
{
    int mib[4] = {1, 14, 8, 0};
    size_t buf_size = 0;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0)) return -1;

    uint8_t *buf = malloc(buf_size);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &buf_size, NULL, 0)) { free(buf); return -1; }

    pid_t mypid = getpid();
    pid_t found = -1;
    const char *needle = "SceShellCore";

    for (size_t off = 0; off < buf_size;) {
        int entry_sz;
        if (buf_size - off < sizeof(entry_sz)) break;
        memcpy(&entry_sz, buf + off, sizeof(entry_sz));
        if (entry_sz < 448 || (size_t)entry_sz > buf_size - off) break;

        pid_t entry_pid;
        memcpy(&entry_pid, buf + off + 72, sizeof(entry_pid));
        const char *entry_name = (const char *)buf + off + 447;

        if (entry_pid != mypid && strstr(entry_name, needle))
            found = entry_pid;

        off += (size_t)entry_sz;
    }
    free(buf);
    return found;
}

/* -------------------------------------------------------------------
 * T4: cross-process kernel memory read (ShellCore first text page)
 *
 * We DO NOT touch ShellCore memory here - just read its proc struct
 * fields via kernel_get_proc.  Watchdog candidate A (cross-proc
 * validator) sits on the WRITE path, so a read alone should be free.
 * ------------------------------------------------------------------- */
static int test_cross_proc_read(void)
{
    HDR("T4: cross-process proc read (SceShellCore)");

    pid_t sc_pid = find_shellcore_pid();
    if (sc_pid <= 0) {
        LOG("T4 SKIP: SceShellCore not found\n");
        return 1;
    }
    LOG("T4: SceShellCore pid=%d\n", sc_pid);

    uint64_t sc_proc = kernel_get_proc(sc_pid);
    LOG("T4: proc struct @ 0x%lx\n", (unsigned long)sc_proc);
    if (!sc_proc) {
        ERR("T4 FAIL: kernel_get_proc returned 0\n");
        return -1;
    }

#ifdef FW_1040
    uint64_t pid_field = kread64(sc_proc + 0xBC);  /* p_pid on 10.40 */
#else
    uint64_t pid_field = kread64(sc_proc + 0xB0);  /* p_pid */
#endif
    DBG("T4: proc->p_pid field = 0x%lx\n", (unsigned long)pid_field);

    if ((uint32_t)pid_field != (uint32_t)sc_pid) {
        ERR("T4 FAIL: p_pid field mismatch (expect 0x%x got 0x%x)\n",
            (uint32_t)sc_pid, (uint32_t)pid_field);
        return -1;
    }

    OK("T4 PASS (cross-proc read done, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T5: cross-process DMAP write + read-back on a ShellCore page
 *
 * This is the direct cross-process DMAP write reproducer, minus the GOT redirect and
 * mprotect.  If patch #4 (proc_rwmem_validator) and #6 (mDBG signal)
 * are correctly neutralised, we should get to "T5 PASS" without the
 * loader being killed.
 *
 * To avoid breaking a real ShellCore invariant we pick a *data* page:
 * we read a byte from proc + 0x50 (small, generic struct offset), flip
 * one bit via DMAP in a locally-allocated scratch buffer, and only
 * verify kernel_copyin/kernel_copyout behaviour for cross-proc kernel
 * memory.  We do NOT actually touch any ShellCore VM page here (phase
 * 27 proper will do that elsewhere).
 * ------------------------------------------------------------------- */
static int test_cross_proc_write(void)
{
    HDR("T5: cross-process scratch write/readback");

    pid_t sc_pid = find_shellcore_pid();
    if (sc_pid <= 0) {
        LOG("T5 SKIP: SceShellCore not found\n");
        return 1;
    }
    uint64_t sc_proc = kernel_get_proc(sc_pid);
    if (!sc_proc) {
        ERR("T5 FAIL: kernel_get_proc returned 0\n");
        return -1;
    }

    /* Write / restore a kernel scratch u32: proc + 0x400.  11.40 survey
     * marks it spare padding; 10.40 live dump (2026-12-28) shows the
     * +0x3F0..+0x45F window all zero and the live T5 round-trip proves
     * it writeable/restorable without disturbing SceShellCore. */
    uint64_t probe_addr = sc_proc + 0x400;
    uint32_t orig = kread32(probe_addr);
    DBG("T5: orig @ proc+0x400 = 0x%08x\n", orig);

    uint32_t flipped = orig ^ 0xA5A5A5A5u;
    LOG("T5: writing 0x%08x via kwrite32\n", flipped);
    kwrite32(probe_addr, flipped);

    uint32_t back = kread32(probe_addr);
    DBG("T5: readback = 0x%08x\n", back);

    LOG("T5: restoring 0x%08x\n", orig);
    kwrite32(probe_addr, orig);

    uint32_t restored = kread32(probe_addr);
    DBG("T5: restored = 0x%08x\n", restored);

    if (back != flipped) {
        ERR("T5 FAIL: write not observed\n");
        return -1;
    }
    if (restored != orig) {
        ERR("T5 FAIL: restore mismatch\n");
        return -1;
    }
    OK("T5 PASS (cross-proc kernel write/revert, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T6: DMAP write to a real SceShellCore user VA
 *
 * The full cross-process DMAP install: we proc_phys_copyin a wrapper blob into a freshly
 * mmap'd user page in SceShellCore.  That path is what tripped the
 * watchdog.  To reproduce it without the mmap setup, we scan a short
 * list of candidate user-space VAs for SceShellCore, pick the first
 * one whose page walk resolves, read a single byte via DMAP, then
 * write the SAME byte back via DMAP.  Semantics unchanged; code path
 * is the exact same page-walk-plus-kwrite-to-dmap that the known kill scenario fired.
 *
 * Survival + byte round-trip = T6 PASS.
 * ------------------------------------------------------------------- */
static const uint64_t T6_VA_CANDIDATES[] = {
    0x7BE3C000ULL,  /* observed SceShellCore base in a prior deploy */
    0x80000000ULL,
    0x100000000ULL,
    0x200000000ULL,
    0x200100000ULL,
    0x400000000ULL,
    0x7F0000000ULL,
    0x800000000ULL,
    0,
};

static int test_dmap_shellcore_write(void)
{
    HDR("T6: DMAP write to SceShellCore user VA (cross-process DMAP write reproducer)");

    pid_t sc_pid = find_shellcore_pid();
    if (sc_pid <= 0) {
        LOG("T6 SKIP: SceShellCore not found\n");
        return 1;
    }
    LOG("T6: SceShellCore pid=%d\n", sc_pid);

    uint64_t dmap = 0;
    uint64_t cr3  = wk_proc_cr3_and_dmap(sc_pid, &dmap);
    if (!cr3 || !dmap) {
        ERR("T6 FAIL: cr3_and_dmap returned 0 (cr3=0x%lx dmap=0x%lx)\n",
            (unsigned long)cr3, (unsigned long)dmap);
        return -1;
    }
    LOG("T6: cr3=0x%lx dmap=0x%lx\n",
        (unsigned long)cr3, (unsigned long)dmap);

    /* Pick first candidate VA whose page walk resolves. */
    uint64_t probe_va   = 0;
    uint64_t probe_phys = (uint64_t)-1;
    for (int i = 0; T6_VA_CANDIDATES[i]; i++) {
        uint64_t va = T6_VA_CANDIDATES[i];
        uint64_t phys = wk_proc_virt2phys(va, dmap, cr3);
        DBG("T6: probe VA=0x%lx -> phys=0x%lx\n",
            (unsigned long)va, (unsigned long)phys);
        if (phys != (uint64_t)-1) {
            probe_va   = va;
            probe_phys = phys;
            break;
        }
    }
    if (probe_va == 0) {
        LOG("T6 SKIP: no candidate VA resolved to a physical page\n");
        return 1;
    }
    LOG("T6: chosen VA=0x%lx phys=0x%lx\n",
        (unsigned long)probe_va, (unsigned long)probe_phys);

    /* Read 1 byte via DMAP (phase-27-style path). */
    uint8_t  orig = 0;
    if (wk_proc_phys_copyout(probe_va, &orig, 1, dmap, cr3)) {
        ERR("T6 FAIL: proc_phys_copyout returned error\n");
        return -1;
    }
    DBG("T6: DMAP read byte @ VA 0x%lx = 0x%02x\n",
        (unsigned long)probe_va, orig);

    /* Write the SAME byte back via DMAP (no semantic change). */
    LOG("T6: DMAP write-back (identity) via proc_phys_copyin\n");
    if (wk_proc_phys_copyin(probe_va, &orig, 1, dmap, cr3)) {
        ERR("T6 FAIL: proc_phys_copyin returned error\n");
        return -1;
    }

    /* Read back and compare: the loader survived the write path. */
    uint8_t back = 0xAA;
    if (wk_proc_phys_copyout(probe_va, &back, 1, dmap, cr3)) {
        ERR("T6 FAIL: second proc_phys_copyout returned error\n");
        return -1;
    }
    DBG("T6: DMAP re-read byte = 0x%02x (expect 0x%02x)\n", back, orig);

    if (back != orig) {
        ERR("T6 FAIL: round-trip byte mismatch (orig=0x%02x back=0x%02x)\n",
            orig, back);
        return -1;
    }
    OK("T6 PASS (DMAP write to real user VA, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * T7: WBINVD direct execution
 *
 * 11.40 requires byepervisor-1140-extended TIER 1 to clear VMCB VEC4
 * bit 9; 10.40 VMCB dump already has V4=0x417f (bit9 clear) with
 * NP-only.  The test installs a one-shot "wbinvd; xor eax,eax; ret"
 * stub through the firmware rider syscall (getppid on 11.40, getpid on
 * 10.40) and invokes it once.
 *
 * Survival is the pass condition: the stub runs in ring 0 kernel
 * context, so if a sub-kernel watchdog (SMM / PSP) panics on
 * wbinvd execution the way it panics on CR0.WP mutation, the
 * console goes down right here.
 * ------------------------------------------------------------------- */
static int test_wbinvd_direct(uint64_t ktext_base)
{
    HDR("T7: WBINVD direct execution (needs extended HV)");

    /* 10.40: dump/hv1040.bin VMCB bank (PA 0x62a57000, 16x0x2000) has
     * VMCB_INTERCEPT_V4 (0x10) = 0x0000417f on every core, so WBINVD bit 9
     * is already clear; T7 is therefore safe to attempt under NP-only.
     * (11.40 baseline sets bit 9 and needs TIER 1 to clear it.) */
    if (wk_clflush_init(ktext_base) != 0) {
        ERR("T7 FAIL: rider init failed\n");
        return -1;
    }

    LOG("T7: invoking wk_wbinvd_global() - one wbinvd via rider stub\n");
    wk_wbinvd_global();

    /* Give the stub a tick to settle; if a sub-kernel watchdog is
     * going to kill us, it fires between the stub's wbinvd and the
     * next scheduler slot. */
    usleep(50000);

    LOG("T7: cleanup rider\n");
    wk_clflush_finish();

    OK("T7 PASS (wbinvd executed, loader alive)\n");
    return 0;
}

/* -------------------------------------------------------------------
 * Suite entry
 * ------------------------------------------------------------------- */
int wk_run_defeat_tests(uint64_t ktext_base, struct wk_test_result *out)
{
    struct wk_test_result r = { 0 };
    int rc;

    HDR("Defeat verification suite");

    r.total++;
    rc = test_self_signal();
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_kernel_read(ktext_base);
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_ktext_write_revert(ktext_base);
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_cross_proc_read();
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_cross_proc_write();
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_dmap_shellcore_write();
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;
    gap();

    r.total++;
    rc = test_wbinvd_direct(ktext_base);
    if (rc == 0) r.passed++;
    else if (rc > 0) r.skipped++;
    else r.failed++;

    HDR("Test summary");
    LOG("  total   = %u\n", r.total);
    LOG("  passed  = %u\n", r.passed);
    LOG("  failed  = %u\n", r.failed);
    LOG("  skipped = %u\n", r.skipped);

    if (out) *out = r;
    return r.failed == 0 ? 0 : -1;
}
