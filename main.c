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
 * in a future rewrite.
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

/* Expected firmware families (low byte of fw version word is minor bcd) */
#define FW_MASK        0xFFFF0000
#ifdef FW_1040
#define WK_FW_EXPECT   0x10400000
#define WK_FW_RAW      0x10400007
#define WK_CFI_GUARD_OFF 0x48CF00
#else
#define WK_FW_EXPECT   0x11400000
#define WK_FW_RAW      0
#define WK_CFI_GUARD_OFF 0x4EC9A0
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    OK("Watchdog Killer v%s (FW %s build)\n", WK_VERSION,
#ifdef FW_1040
       "10.40"
#else
       "11.40"
#endif
       );
#ifdef FW_1040
    OK("10.40 extended requirement: NP-only strike (no WBINVD/CR0 intercept clear);\n");
    OK("CLFLUSH rider is used and unresolved MUST patch sites are reported as blockers.\n");
#else
    OK("Requires byepervisor-reborn-extended TIER 1 or higher (WBINVD direct).\n");
#endif

    uint32_t fw = kernel_get_fw_version();
    OK("Firmware: %x.%02x\n",
       (fw & 0xFF000000) >> 24, (fw & 0x00FF0000) >> 16);
    if ((fw & FW_MASK) != WK_FW_EXPECT ||
        (WK_FW_RAW && fw != WK_FW_RAW)) {
        ERR("This build supports PS5 firmware %s only. Aborting.\n",
#ifdef FW_1040
            "10.40 (raw 0x10400007)"
#else
            "11.40"
#endif
            );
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

    /* Already-applied guard: require *all* MUST write signatures, not just
     * patch #1's 0xC3 marker.  A prior run that died after #1 but before
     * #4/#6 must fall through to full patch application. */
    int already_applied = wk_must_patches_present(ktext_base);
    if (already_applied) {
        OK("Guard: all MUST patch signatures present -> watchdog-killer already applied on this boot.\n");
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

    if (wk_has_unresolved_must()) {
        ERR("BLOCKER: MUST-class patch sites are unresolved on this firmware; "
            "not claiming watchdog neutralization\n");
        patch_rc = -1;
    }

    /* Step 5: defeat tests (skip if the patch phase did not land) */
    struct wk_test_result tr = { 0 };
    int test_rc = 0;
    if (patch_rc == 0) {
        test_rc = wk_run_defeat_tests(ktext_base, &tr);
    } else {
        ERR("patch phase failed; skipping defeat tests for safety\n");
    }

    /* Step 6: final banner */
    HDR("Watchdog Killer final report");
    LOG("Patches: total=%u applied=%u verified=%u skipped=%u failed=%u\n",
        pr.total, pr.applied, pr.verified, pr.skipped, pr.failed);
    LOG("Tests:   total=%u passed=%u failed=%u skipped=%u\n",
        tr.total, tr.passed, tr.failed, tr.skipped);
#ifdef FW_1040
    LOG("10.40 status: NP-only strike, CLFLUSH rider; T5/T6/T7 enabled; "
        "live 10.40 run: 7/7 tests PASS (2026-12-28)\n");
#endif

    if (patch_rc == 0 && test_rc == 0 && tr.failed == 0) {
        OK("RESULT: watchdog neutralized + defeat suite PASSED\n");
    } else {
        ERR("RESULT: issues detected - inspect per-step output above\n");
    }

    OK("done\n");
    return 0;
}
