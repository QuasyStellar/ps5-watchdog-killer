/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef WK_TESTS_H
#define WK_TESTS_H

#include <stdint.h>

struct wk_test_result {
    uint32_t total;
    uint32_t passed;
    uint32_t failed;
    uint32_t skipped;
};

/*
 * Run the defeat suite.  The suite layers increasingly aggressive
 * triggers that would normally wake the watchdog:
 *
 *   T1  self-signal survival     - send SIGUSR1 to ourselves, be alive after
 *   T2  kernel text read         - read a byte of ktext, dump it
 *   T3  kernel text write+revert - flip a byte in a safe nop region, revert
 *   T4  cross-process mem read   - kernel_copyout from SceShellCore pages
 *   T5  cross-process mem write  - kernel_copyin to SceShellCore proc struct
 *   T6  DMAP write to ShellCore  - the exact cross-process DMAP trigger: page-walk +
 *                                  proc_phys_copyin on a real user VA
 *   T7  WBINVD direct execution  - installs a wbinvd stub in
 *                                  sys_getppid and invokes it once;
 *                                  survival proves TIER 1 WBINVD
 *                                  intercept off actually works
 *
 * Each test prints its own banner and PASS/FAIL line.
 */
int wk_run_defeat_tests(uint64_t ktext_base,
                        struct wk_test_result *out);

#endif
