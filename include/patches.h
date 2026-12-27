/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef WK_PATCHES_H
#define WK_PATCHES_H

#include <stdint.h>

struct wk_patch_result {
    uint32_t total;
    uint32_t applied;        /* WK_WRITE_* that wrote bytes          */
    uint32_t verified;       /* WK_READ_BACK matched expected        */
    uint32_t skipped;        /* TBD offsets (0)                      */
    uint32_t failed;         /* mismatches or write errors           */
};

/*
 * Apply the watchdog neutralizer: iterate WK_PATCHES[], print every
 * step (before bytes / after bytes / outcome) and fill in the result
 * counts.  Returns 0 if no MUST-HAVE patch failed.
 */
int wk_apply_all_patches(uint64_t ktext_base,
                         struct wk_patch_result *out);

#endif
