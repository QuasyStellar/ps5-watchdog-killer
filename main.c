/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Watchdog Killer - standalone PS5 11.40 payload.
 *
 * Purpose: apply the 14-candidate watchdog neutralizer identified by
 * research, then run a defeat test suite proving the loader can
 * freely read/write kernel memory and reach cross-process writes
 * without being SIGKILL'd.  Once validated here, the patch set lands
 * in HyperStuff proper.
 *
 * Flow:
 *   1.  Sandbox escape (authid + rootvnode + uid=0 + caps)
 *   2.  Pin to core 0
 *   3.  Resolve ktext_base (via ps5-payload-sdk)
 *   4.  Apply all 14 patches (writes verified byte-by-byte)
 *   5.  Run 5 defeat tests
 *   6.  Print final summary
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "include/kutil.h"
#include "include/patches.h"
#include "include/tests.h"
#include "include/clflush.h"
#include "include/wk_log.h"

#define WK_VERSION "1.0"

/* Expected 11.40 firmware (low byte of fw version word is minor bcd) */
#define FW_MASK        0xFFFF0000
#define WK_FW_1140     0x11400000

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    OK("Watchdog Killer v%s\n", WK_VERSION);
    OK("Requires byepervisor-reborn-extended TIER 1 or higher (WBINVD direct).\n");

    uint32_t fw = kernel_get_fw_version();
    OK("Firmware: %x.%02x\n",
       (fw & 0xFF000000) >> 24, (fw & 0x00FF0000) >> 16);
    if ((fw & FW_MASK) != WK_FW_1140) {
        ERR("This build supports PS5 firmware 11.40 only. Aborting.\n");
        return -1;
    }

    /* Step 1: privileges */
    HDR("Step 1: Privilege escalation");
    if (wk_elevate_privileges()) {
        ERR("elevate failed\n");
        return 0;
    }

    /* Step 2: CPU pin */
    HDR("Step 2: Pin to core 0");
    if (wk_pin_to_core0()) {
        ERR("pin failed\n");
        return 0;
    }

    /* Step 3: ktext base */
    HDR("Step 3: Resolve ktext base");
    uint64_t ktext_base = KERNEL_ADDRESS_TEXT_BASE;
    OK("ktext_base = 0x%lx\n", (unsigned long)ktext_base);

    /* Sanity: readable + begins with FreeBSD magic / ELF chunk */
    khexdump("ktext_base[0..16]", ktext_base, 16);

    /* Already applied guard.  Patch #1 writes 0xC3 at ktext+0x4EC9A0
     * (`__ubsan_handle_cfi_check_fail` ret early).  The unpatched
     * prolog is `55 48 89 e5` (push rbp; mov rbp, rsp).  If byte 0
     * is already 0xC3, a previous run has applied the set; re-running
     * would just write the same bytes again, waste syscalls and
     * (importantly) risk partially overlapping the CLFLUSH rider /
     * cpumode companion stubs if any of them were mid-flight when
     * the earlier run exited.  Skip straight to the verification
     * suite in that case. */
    int already_applied = (kread8(ktext_base + 0x4EC9A0) == 0xC3);
    if (already_applied) {
        OK("Guard: patch #1 marker byte is 0xC3 -> watchdog-killer already applied on this boot.\n");
        OK("Skipping patch application; running defeat verification suite only.\n");
    }

    /* Step 4a-c: patch application (skipped if guard above detected a
     * prior run on this boot; each run would otherwise rewrite the
     * same bytes over the live cpumode stubs). */
    struct wk_patch_result pr = { 0 };
    int patch_rc = 0;
    if (!already_applied) {
        HDR("Step 4a: Prime CLFLUSH rider");
        if (wk_clflush_init(ktext_base)) {
            ERR("clflush init failed; patches would not be observable\n");
            return -1;
        }

        patch_rc = wk_apply_all_patches(ktext_base, &pr);
        if (patch_rc) {
            ERR("Some MUST-HAVE patch failed; continuing to tests anyway\n");
        }

        wk_clflush_finish();
    } else {
        HDR("Step 4: patch application skipped (already applied)");
        LOG("Pass counts reported as zero; defeat suite still runs.\n");
    }

    /* Step 5: defeat tests */
    struct wk_test_result tr = { 0 };
    int test_rc = wk_run_defeat_tests(ktext_base, &tr);

    /* Step 6: final banner */
    HDR("Watchdog Killer final report");
    LOG("Patches: total=%u applied=%u verified=%u skipped=%u failed=%u\n",
        pr.total, pr.applied, pr.verified, pr.skipped, pr.failed);
    LOG("Tests:   total=%u passed=%u failed=%u skipped=%u\n",
        tr.total, tr.passed, tr.failed, tr.skipped);

    if (patch_rc == 0 && test_rc == 0 && tr.failed == 0) {
        OK("RESULT: watchdog neutralized + defeat suite PASSED\n");
    } else {
        ERR("RESULT: issues detected - inspect per-step output above\n");
    }

    OK("done\n");
    return 0;
}
